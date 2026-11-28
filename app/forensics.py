"""二层环路取证。

设计要点：
- 同一时刻全局只允许一个取证（一个 VLAN + 一个 MAC）；开查时提交互联口
  两端配对（物理链路）与允许的采集时间极差 max_time_spread。
- 轮询器换表照常进行；每次换表生效后，在同一把库锁内做一次取证评估。
- 评估只使用：开查之后采集、且在该次换表生效时仍处于 TTL 有效期内的
  各交换机当前（最高轮次）表；额外留存的 MAC 表数据只取取证目标的条目。
- 某交换机对目标恰好只有一个学习口、且该口在配对清单中时，才产生一条
  指向链路对端的有向边；多学习口或未配对的口不产生方向。
- 有向图上的环必须经过至少两条不同的物理链路，且环上最早/最晚采集
  时刻之差不超过 max_time_spread，才算成环。
- 只保留首次成环的证据；之后换表打散环、结束取证或服务重启，证据都
  仍可凭取证编号查询，且不被后续上报覆盖。
- 换表被忽略（轮次不新）或上报失败时不写入任何取证数据，不改变证据。
"""

from __future__ import annotations

import time
import uuid
from typing import NamedTuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS forensics (
    id              TEXT PRIMARY KEY,
    vlan            INTEGER NOT NULL,
    mac             TEXT NOT NULL,
    max_time_spread REAL    NOT NULL,
    status          TEXT    NOT NULL,      -- active | loop_found | ended
    started_at      REAL    NOT NULL,
    ended_at        REAL,
    loop_found_at   REAL
);

CREATE TABLE IF NOT EXISTS forensics_pairs (
    forensics_id     TEXT NOT NULL,
    link_id          INTEGER NOT NULL,
    a_switch         TEXT NOT NULL,
    a_port           TEXT NOT NULL,
    b_switch         TEXT NOT NULL,
    b_port           TEXT NOT NULL,
    PRIMARY KEY (forensics_id, link_id)
);

-- 每次被取证采纳的换表留一份只含目标条目的快照（轮次递增才会写入）
CREATE TABLE IF NOT EXISTS forensics_snapshots (
    forensics_id TEXT    NOT NULL,
    switch_id    TEXT    NOT NULL,
    round        INTEGER NOT NULL,
    collected_at REAL    NOT NULL,
    stored_at    REAL    NOT NULL,
    PRIMARY KEY (forensics_id, switch_id, round)
);

CREATE TABLE IF NOT EXISTS forensics_snapshot_ports (
    forensics_id TEXT    NOT NULL,
    switch_id    TEXT    NOT NULL,
    round        INTEGER NOT NULL,
    port         TEXT    NOT NULL,
    PRIMARY KEY (forensics_id, switch_id, round, port)
);

-- 首次成环证据：每个环节一行（环上的一段方向）
CREATE TABLE IF NOT EXISTS forensics_evidence (
    forensics_id   TEXT    NOT NULL,
    hop            INTEGER NOT NULL,
    link_id        INTEGER NOT NULL,
    from_switch    TEXT    NOT NULL,
    from_port      TEXT    NOT NULL,
    to_switch      TEXT    NOT NULL,
    to_port        TEXT    NOT NULL,
    round          INTEGER NOT NULL,
    collected_at   REAL    NOT NULL,
    PRIMARY KEY (forensics_id, hop)
);
"""


class ForensicsError(Exception):
    """取证业务错误。"""


class ForensicsConflict(ForensicsError):
    """已有进行中的取证（同一时刻只允许一个）。"""


class ForensicsNotFound(ForensicsError):
    """取证编号不存在。"""


class Pair(NamedTuple):
    a_switch: str
    a_port: str
    b_switch: str
    b_port: str


class Forensics:
    def __init__(self, conn, lock, ttl: float) -> None:
        self._conn = conn
        self._lock = lock
        self._ttl = float(ttl)
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ------------------------------------------------------------------
    # 开查 / 结束 / 查询
    # ------------------------------------------------------------------
    def start(
        self,
        vlan: int,
        mac: str,
        max_time_spread: float,
        pairs: list[Pair],
        now: float,
    ) -> dict:
        fid = uuid.uuid4().hex
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM forensics WHERE status IN ('active', 'loop_found')"
                " ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if row is not None:
                raise ForensicsConflict(
                    f"已有进行中的取证 {row['id']}，同一时刻只能对一个 VLAN+MAC 取证"
                )
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO forensics (id, vlan, mac, max_time_spread, status,"
                    " started_at) VALUES (?, ?, ?, ?, 'active', ?)",
                    (fid, vlan, mac, float(max_time_spread), now),
                )
                self._conn.executemany(
                    "INSERT INTO forensics_pairs (forensics_id, link_id, a_switch,"
                    " a_port, b_switch, b_port) VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (fid, i, p.a_switch, p.a_port, p.b_switch, p.b_port)
                        for i, p in enumerate(pairs)
                    ],
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return self._load_forensics(fid)

    def end(self, fid: str, now: float) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM forensics WHERE id = ?", (fid,)
            ).fetchone()
            if row is None:
                raise ForensicsNotFound(f"取证编号不存在: {fid}")
            if row["status"] == "ended":
                raise ForensicsConflict("该取证已结束")
            self._conn.execute(
                "UPDATE forensics SET status = 'ended', ended_at = ? WHERE id = ?",
                (now, fid),
            )
            self._conn.commit()
        return self._load_forensics(fid)

    def get(self, fid: str) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM forensics WHERE id = ?", (fid,)
            ).fetchone()
            if row is None:
                raise ForensicsNotFound(f"取证编号不存在: {fid}")
            return self._row_to_dict(row)

    def list_all(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM forensics ORDER BY started_at DESC"
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def active_target(self) -> tuple[int, str] | None:
        """当前取证目标 (vlan, mac)；无进行中的取证时返回 None。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT vlan, mac FROM forensics"
                " WHERE status IN ('active', 'loop_found')"
                " ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            return None if row is None else (row["vlan"], row["mac"])

    # ------------------------------------------------------------------
    # 轮询器换表生效后的钩子：留存目标快照并重判
    # ------------------------------------------------------------------
    def on_table_swapped(
        self,
        switch_id: str,
        round_no: int,
        collected_at: float,
        target_entries: list[tuple[int, str, str]],
        now: float,
    ) -> None:
        """target_entries 仅包含 (vlan, mac, port)，调用方已从整表中筛出。

        换表被忽略或上报失败时不会走到这里，因此不会改变任何取证数据。
        """
        with self._lock:
            f = self._conn.execute(
                "SELECT * FROM forensics WHERE status IN ('active', 'loop_found')"
                " ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if f is None:
                return
            fid = f["id"]

            # 只用开查之后采集的表：开查前采集的表不参与、也不留存
            if collected_at < f["started_at"]:
                return

            ports = sorted({port for _vlan, _mac, port in target_entries})
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO forensics_snapshots (forensics_id, switch_id, round,"
                    " collected_at, stored_at) VALUES (?, ?, ?, ?, ?)"
                    " ON CONFLICT(forensics_id, switch_id, round) DO UPDATE SET"
                    "   collected_at = excluded.collected_at, stored_at = excluded.stored_at",
                    (fid, switch_id, round_no, collected_at, now),
                )
                self._conn.executemany(
                    "INSERT OR IGNORE INTO forensics_snapshot_ports (forensics_id,"
                    " switch_id, round, port) VALUES (?, ?, ?, ?)",
                    [(fid, switch_id, round_no, p) for p in ports],
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            # 已有首次成环证据后不再重判：后续换表不得覆盖证据
            if f["status"] == "loop_found":
                return
            self._evaluate(f, now)

    # ------------------------------------------------------------------
    # 成环判定
    # ------------------------------------------------------------------
    def _evaluate(self, f: sqlite3.Row, now: float) -> None:
        fid = f["id"]
        vlan, mac = f["vlan"], f["mac"]
        cutoff = now - self._ttl

        # 每台交换机当前（最高轮次）表，且换表生效时仍在 TTL 内、且采集于开查后
        current = self._conn.execute(
            "SELECT switch_id, MAX(round) AS round FROM forensics_snapshots"
            " WHERE forensics_id = ? GROUP BY switch_id",
            (fid,),
        ).fetchall()
        valid: dict[str, tuple[int, float, list[str]]] = {}
        for r in current:
            snap = self._conn.execute(
                "SELECT round, collected_at FROM forensics_snapshots"
                " WHERE forensics_id = ? AND switch_id = ? AND round = ?",
                (fid, r["switch_id"], r["round"]),
            ).fetchone()
            if snap["collected_at"] < f["started_at"] or snap["collected_at"] < cutoff:
                continue
            prs = self._conn.execute(
                "SELECT port FROM forensics_snapshot_ports"
                " WHERE forensics_id = ? AND switch_id = ? AND round = ?"
                " ORDER BY port",
                (fid, r["switch_id"], r["round"]),
            ).fetchall()
            valid[r["switch_id"]] = (
                snap["round"],
                snap["collected_at"],
                [p["port"] for p in prs],
            )

        # 开查时提交的链路配对：端口 -> (link_id, 对端 switch, 对端 port)
        pairs = self._conn.execute(
            "SELECT link_id, a_switch, a_port, b_switch, b_port"
            " FROM forensics_pairs WHERE forensics_id = ? ORDER BY link_id",
            (fid,),
        ).fetchall()
        peer: dict[tuple[str, str], tuple[int, str, str]] = {}
        for p in pairs:
            peer[(p["a_switch"], p["a_port"])] = (p["link_id"], p["b_switch"], p["b_port"])
            peer[(p["b_switch"], p["b_port"])] = (p["link_id"], p["a_switch"], p["a_port"])

        # 恰好一个学习口且该口有配对 -> 指向对端的方向；否则该交换机没有出边
        edges: dict[str, tuple[str, str, str, str]] = {}
        for sw, (round_no, _ca, ports) in valid.items():
            if len(ports) != 1:
                continue
            port = ports[0]
            match = peer.get((sw, port))
            if match is None:
                continue
            link_id, to_sw, to_port = match
            edges[sw] = (to_sw, to_port, port, link_id)

        cycle = self._first_cycle(edges)
        if cycle is None:
            return
        # 环至少经过两条不同的物理链路
        link_ids = [edges[sw][3] for sw in cycle]
        if len(set(link_ids)) < 2:
            return
        # 环上最早/最晚采集时间之差须在允许范围内
        times = [valid[sw][1] for sw in cycle]
        if max(times) - min(times) > f["max_time_spread"]:
            return

        self._store_evidence(fid, cycle, edges, valid, now)

    @staticmethod
    def _first_cycle(
        edges: dict[str, tuple[str, str, str, str]]
    ) -> list[str] | None:
        """在有向图上找一个环，返回环上节点（交换机）序列；无环返回 None。

        每个节点最多一条出边，从编号最小的节点开始遍历，保证结果确定。
        """
        for start in sorted(edges):
            seen: dict[str, int] = {}
            path: list[str] = []
            node = start
            while node in edges and node not in seen:
                seen[node] = len(path)
                path.append(node)
                node = edges[node][0]
            if node in seen:
                cyc = path[seen[node]:]
                # 旋转到字典序最小的节点，保证同一环输出稳定
                k = min(range(len(cyc)), key=lambda i: cyc[i])
                return cyc[k:] + cyc[:k]
        return None

    def _store_evidence(
        self,
        fid: str,
        cycle: list[str],
        edges: dict[str, tuple[str, str, str, str]],
        valid: dict[str, tuple[int, float, list[str]]],
        now: float,
    ) -> None:
        existing = self._conn.execute(
            "SELECT 1 FROM forensics_evidence WHERE forensics_id = ? LIMIT 1",
            (fid,),
        ).fetchone()
        if existing is not None:
            return  # 只留首次成环证据
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            for hop, sw in enumerate(cycle):
                to_sw, to_port, from_port, link_id = edges[sw]
                round_no, collected_at, _ports = valid[sw]
                self._conn.execute(
                    "INSERT INTO forensics_evidence (forensics_id, hop, link_id,"
                    " from_switch, from_port, to_switch, to_port, round, collected_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        fid,
                        hop,
                        link_id,
                        sw,
                        from_port,
                        to_sw,
                        to_port,
                        round_no,
                        collected_at,
                    ),
                )
            self._conn.execute(
                "UPDATE forensics SET status = 'loop_found', loop_found_at = ?"
                " WHERE id = ?",
                (now, fid),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    # ------------------------------------------------------------------
    # 序列化
    # ------------------------------------------------------------------
    def _load_forensics(self, fid: str) -> dict:
        row = self._conn.execute(
            "SELECT * FROM forensics WHERE id = ?", (fid,)
        ).fetchone()
        return self._row_to_dict(row)

    def _row_to_dict(self, row: sqlite3.Row) -> dict:
        fid = row["id"]
        pairs = self._conn.execute(
            "SELECT link_id, a_switch, a_port, b_switch, b_port"
            " FROM forensics_pairs WHERE forensics_id = ? ORDER BY link_id",
            (fid,),
        ).fetchall()
        hops = self._conn.execute(
            "SELECT hop, link_id, from_switch, from_port, to_switch, to_port, round,"
            " collected_at FROM forensics_evidence WHERE forensics_id = ?"
            " ORDER BY hop",
            (fid,),
        ).fetchall()
        distinct_links = len({h["link_id"] for h in hops})
        times = [h["collected_at"] for h in hops]
        return {
            "id": row["id"],
            "vlan": row["vlan"],
            "mac": row["mac"],
            "max_time_spread": row["max_time_spread"],
            "status": row["status"],
            "started_at": row["started_at"],
            "ended_at": row["ended_at"],
            "loop_found_at": row["loop_found_at"],
            "pairs": [
                {
                    "link_id": p["link_id"],
                    "a_end": {"switch_id": p["a_switch"], "port": p["a_port"]},
                    "b_end": {"switch_id": p["b_switch"], "port": p["b_port"]},
                }
                for p in pairs
            ],
            "evidence": None
            if not hops
            else {
                "found_at": row["loop_found_at"],
                "distinct_physical_links": distinct_links,
                "time_spread": max(times) - min(times),
                "min_collected_at": min(times),
                "max_collected_at": max(times),
                "segments": [
                    {
                        "hop": h["hop"],
                        "link_id": h["link_id"],
                        "from_end": {
                            "switch_id": h["from_switch"],
                            "port": h["from_port"],
                        },
                        "to_end": {
                            "switch_id": h["to_switch"],
                            "port": h["to_port"],
                        },
                        "round": h["round"],
                        "collected_at": h["collected_at"],
                    }
                    for h in hops
                ],
            },
        }
