"""二层环路取证测试。"""

import time

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

TTL = 300.0
VLAN = 10
MAC = "aa:bb:cc:dd:ee:ff"

# 三台交换机经两条物理链路连成三角：
#   link0: sw1:p1 <-> sw2:p1
#   link1: sw2:p2 <-> sw3:p1
#   （sw3 回 sw1 的方向由 sw3 自身唯一学习口决定，见各用例）
PAIRS = [
    {
        "a_end": {"switch_id": "sw1", "port": "p1"},
        "b_end": {"switch_id": "sw2", "port": "p1"},
    },
    {
        "a_end": {"switch_id": "sw2", "port": "p2"},
        "b_end": {"switch_id": "sw3", "port": "p1"},
    },
    {
        "a_end": {"switch_id": "sw3", "port": "p2"},
        "b_end": {"switch_id": "sw1", "port": "p2"},
    },
]


@pytest.fixture()
def client(tmp_path):
    app = create_app(db_path=str(tmp_path / "test.db"), ttl=TTL)
    with TestClient(app) as c:
        yield c


def upload(client, switch, round_no, ports, collected_at=None, vlan=VLAN, mac=MAC):
    ca = collected_at if collected_at is not None else time.time()
    entries = [{"vlan": vlan, "mac": mac, "port": p} for p in ports]
    return client.put(
        f"/switches/{switch}/mac-table",
        json={"round": round_no, "collected_at": ca, "entries": entries},
    )


def start_forensics(client, max_spread=60.0, pairs=None, vlan=VLAN, mac=MAC):
    return client.post(
        "/forensics",
        json={
            "vlan": vlan,
            "mac": mac,
            "max_time_spread": max_spread,
            "pairs": pairs if pairs is not None else PAIRS,
        },
    )


def make_loop(client, spread=10.0):
    """依次换表形成 sw1->sw2->sw3->sw1 的三角环，返回 (取证编号, 基准时刻)。"""
    r = start_forensics(client, max_spread=spread * 2)
    fid = r.json()["id"]
    t0 = time.time()  # 开查之后的基准时刻：只采纳开查后采集的表
    upload(client, "sw1", 1, ["p1"], collected_at=t0)            # sw1 -> sw2:p1
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + spread / 2)  # sw2 -> sw3:p1
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + spread)   # sw3 -> sw1:p2
    return fid, t0


# ---------------------------------------------------------------- 开查约束

def test_start_forensics_returns_id_and_active(client):
    r = start_forensics(client)
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "active"
    assert body["evidence"] is None
    assert len(body["pairs"]) == 3
    assert body["max_time_spread"] == 60.0


def test_only_one_active_forensics(client):
    assert start_forensics(client).status_code == 201
    r = start_forensics(client, vlan=20, mac="00:11:22:33:44:55")
    assert r.status_code == 409


def test_pair_port_cannot_repeat(client):
    pairs = PAIRS + [
        {
            "a_end": {"switch_id": "sw1", "port": "p1"},  # 已在 link0 出现
            "b_end": {"switch_id": "sw3", "port": "p3"},
        }
    ]
    r = start_forensics(client, pairs=pairs)
    assert r.status_code == 422


def test_pair_ends_must_differ(client):
    pairs = [
        {
            "a_end": {"switch_id": "sw1", "port": "p1"},
            "b_end": {"switch_id": "sw1", "port": "p1"},
        }
    ]
    assert start_forensics(client, pairs=pairs).status_code == 422


def test_need_at_least_one_pair(client):
    r = client.post(
        "/forensics",
        json={"vlan": VLAN, "mac": MAC, "max_time_spread": 10, "pairs": []},
    )
    assert r.status_code == 422


# ---------------------------------------------------------------- 成环取证

def test_loop_evidence_captured_with_segments_rounds_and_times(client):
    fid, t0 = make_loop(client, spread=10.0)
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "loop_found"
    ev = body["evidence"]
    assert ev["distinct_physical_links"] == 3
    assert ev["time_spread"] == pytest.approx(10.0)
    assert ev["min_collected_at"] == pytest.approx(t0)
    assert ev["max_collected_at"] == pytest.approx(t0 + 10.0)

    by_from = {s["from_end"]["switch_id"]: s for s in ev["segments"]}
    assert set(by_from) == {"sw1", "sw2", "sw3"}
    assert by_from["sw1"]["from_end"]["port"] == "p1"
    assert by_from["sw1"]["to_end"] == {"switch_id": "sw2", "port": "p1"}
    assert by_from["sw1"]["round"] == 1
    assert by_from["sw1"]["collected_at"] == pytest.approx(t0)
    assert by_from["sw2"]["to_end"] == {"switch_id": "sw3", "port": "p1"}
    assert by_from["sw3"]["to_end"] == {"switch_id": "sw1", "port": "p2"}
    # 每段都有两端端口、方向采集时间和轮次
    for seg in ev["segments"]:
        assert seg["round"] == 1
        assert t0 - 1e-3 <= seg["collected_at"] <= t0 + 10.0 + 1e-3


def test_no_loop_when_chain_does_not_close(client):
    start_forensics(client)
    t0 = time.time()
    upload(client, "sw1", 1, ["p1"], collected_at=t0)
    upload(client, "sw2", 1, ["p1"], collected_at=t0 + 1)
    # sw3 学在指向 sw2 的口上，方向回指，不构成 sw1...sw3 闭环
    upload(client, "sw3", 1, ["p1"], collected_at=t0 + 2)
    body = client.get("/forensics").json()["forensics"][0]
    assert body["status"] == "active"
    assert body["evidence"] is None


def test_time_spread_out_of_range_no_evidence(client):
    r = start_forensics(client, max_spread=5.0)
    fid = r.json()["id"]
    t0 = time.time()
    upload(client, "sw1", 1, ["p1"], collected_at=t0)
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + 3)
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + 9)  # 极差 9 > 5
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "active"
    assert body["evidence"] is None

    # 新换表把极差拉回范围内（仍在 TTL 内），后续换表可以成环
    upload(client, "sw3", 2, ["p2"], collected_at=t0 + 4)
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "loop_found"
    assert body["evidence"]["time_spread"] == pytest.approx(4.0)


def test_time_spread_boundary_is_inclusive(client):
    r = start_forensics(client, max_spread=10.0)
    fid = r.json()["id"]
    t0 = time.time()
    upload(client, "sw1", 1, ["p1"], collected_at=t0)
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + 5)
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + 10)  # 恰好等于上限
    assert client.get(f"/forensics/{fid}").json()["status"] == "loop_found"


def test_switch_with_multiple_learning_ports_has_no_direction(client):
    fid, t0 = make_loop(client, spread=2.0)
    # 先确认已留证
    assert client.get(f"/forensics/{fid}").json()["status"] == "loop_found"

    # sw1 新一轮同时在两个口学到目标：不再产生方向，环被打散
    upload(client, "sw1", 2, ["p1", "p2"], collected_at=t0 + 20)
    body = client.get(f"/forensics/{fid}").json()
    # 首次证据原样保留
    assert body["status"] == "loop_found"
    assert len(body["evidence"]["segments"]) == 3


def test_unpaired_learning_port_has_no_direction(client):
    start_forensics(client, max_spread=10)
    t0 = time.time()
    upload(client, "sw1", 1, ["Gi9/9/9"], collected_at=t0)  # 未配对口
    upload(client, "sw2", 1, ["p1"], collected_at=t0 + 1)
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + 2)
    body = client.get("/forensics").json()["forensics"][0]
    assert body["status"] == "active" and body["evidence"] is None


def test_loop_must_use_two_distinct_physical_links(client):
    # 两台交换机、一条物理链路：哪怕两端互指也不构成有效环
    pairs = [
        {
            "a_end": {"switch_id": "sw1", "port": "p1"},
            "b_end": {"switch_id": "sw2", "port": "p1"},
        }
    ]
    r = start_forensics(client, max_spread=10, pairs=pairs)
    fid = r.json()["id"]
    t0 = time.time()
    upload(client, "sw1", 1, ["p1"], collected_at=t0)
    upload(client, "sw2", 1, ["p1"], collected_at=t0 + 1)
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "active" and body["evidence"] is None


def test_parallel_links_using_two_physical_links_is_a_loop(client):
    # sw1<->sw2 之间两条链路并行，互指可成 2 节点环，且经过 2 条物理链路
    pairs = [
        {
            "a_end": {"switch_id": "sw1", "port": "p1"},
            "b_end": {"switch_id": "sw2", "port": "p1"},
        },
        {
            "a_end": {"switch_id": "sw1", "port": "p2"},
            "b_end": {"switch_id": "sw2", "port": "p2"},
        },
    ]
    r = start_forensics(client, max_spread=10, pairs=pairs)
    fid = r.json()["id"]
    t0 = time.time()
    upload(client, "sw1", 1, ["p1"], collected_at=t0)       # sw1 -> sw2:p1
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + 1)   # sw2 -> sw1:p2
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "loop_found"
    ev = body["evidence"]
    assert ev["distinct_physical_links"] == 2
    assert len(ev["segments"]) == 2


# ---------------------------------------------------------------- 换表规则

def test_stale_round_ignored_does_not_change_evidence_path(client):
    r = start_forensics(client, max_spread=5.0)
    fid = r.json()["id"]
    t0 = time.time()
    upload(client, "sw1", 1, ["p1"], collected_at=t0)
    # 轮次不前进 -> 被忽略，不换表、不留快照
    stale = upload(client, "sw1", 1, ["p2"], collected_at=t0 + 1)
    assert stale.json()["replaced"] is False
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + 2)
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + 3)
    body = client.get(f"/forensics/{fid}").json()
    # sw1 仍是轮次1、学在 p1，环照常成立；被忽略的上报没有改变方向
    assert body["status"] == "loop_found"
    seg = next(s for s in body["evidence"]["segments"] if s["from_end"]["switch_id"] == "sw1")
    assert seg["from_end"]["port"] == "p1"


def test_pre_start_table_never_used(client):
    t0 = time.time()
    # 开查前的表：即使在 TTL 内也不参与取证
    upload(client, "sw1", 1, ["p1"], collected_at=t0 - 1)
    fid = start_forensics(client, max_spread=10).json()["id"]
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + 1)
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + 2)
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "active" and body["evidence"] is None

    # sw1 开查后重新换表才成环
    upload(client, "sw1", 2, ["p1"], collected_at=t0 + 3)
    assert client.get(f"/forensics/{fid}").json()["status"] == "loop_found"


def test_expired_current_table_excluded(client, monkeypatch):
    # 固定取证评估时钟，构造"某次换表生效时旧表已超期"，无需真实等待
    import app.forensics as forensics_mod

    clock = {"now": 1000.0}
    monkeypatch.setattr(forensics_mod.time, "time", lambda: clock["now"])
    monkeypatch.setattr("app.main.time.time", lambda: clock["now"])

    fid = start_forensics(client, max_spread=100).json()["id"]
    # 三张表都采集于开查后
    upload(client, "sw1", 1, ["p1"], collected_at=1000.0)
    upload(client, "sw2", 1, ["p2"], collected_at=1001.0)

    # 时间推进超过 TTL，sw3 换表生效并触发重判：sw1/sw2 的当前表已超期
    clock["now"] = 1000.0 + TTL + 5
    upload(client, "sw3", 1, ["p2"], collected_at=clock["now"])
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "active" and body["evidence"] is None

    # sw1、sw2 换到评估时点仍有效的新表后成环
    upload(client, "sw1", 2, ["p1"], collected_at=clock["now"])
    upload(client, "sw2", 2, ["p2"], collected_at=clock["now"])
    assert client.get(f"/forensics/{fid}").json()["status"] == "loop_found"


def test_first_loop_evidence_is_frozen_against_later_swaps(client):
    fid, t0 = make_loop(client, spread=2.0)
    first = client.get(f"/forensics/{fid}").json()["evidence"]

    # 后续换表先打散环、再以不同端口重新成环
    upload(client, "sw1", 2, ["p1", "p2"], collected_at=t0 + 20)
    upload(client, "sw2", 2, ["p2"], collected_at=t0 + 21)
    upload(client, "sw3", 2, ["p1"], collected_at=t0 + 22)
    upload(client, "sw1", 3, ["p2"], collected_at=t0 + 23)

    second = client.get(f"/forensics/{fid}").json()["evidence"]
    assert second == first  # 只留首次成环证据


# ---------------------------------------------------------------- 结束与持久化

def test_end_forensics_keeps_evidence_and_allows_new_one(client):
    fid, t0 = make_loop(client, spread=2.0)
    r = client.post(f"/forensics/{fid}/end")
    assert r.status_code == 200 and r.json()["status"] == "ended"

    # 结束前已出现的成环证据仍可凭编号查询
    body = client.get(f"/forensics/{fid}").json()
    assert body["evidence"] is not None
    assert len(body["evidence"]["segments"]) == 3

    # 重复结束 -> 409
    assert client.post(f"/forensics/{fid}/end").status_code == 409
    # 结束后可以新开取证
    assert start_forensics(client).status_code == 201


def test_end_active_forensics_without_loop(client):
    fid = start_forensics(client).json()["id"]
    r = client.post(f"/forensics/{fid}/end")
    assert r.status_code == 200 and r.json()["status"] == "ended"
    assert client.get(f"/forensics/{fid}").json()["evidence"] is None


def test_get_unknown_forensics_404(client):
    assert client.get("/forensics/nope").status_code == 404
    assert client.post("/forensics/nope/end").status_code == 404


def test_evidence_survives_restart(tmp_path):
    db_path = str(tmp_path / "persist.db")
    with TestClient(create_app(db_path=db_path, ttl=TTL)) as c:
        fid, t0 = make_loop(c, spread=2.0)
        assert c.get(f"/forensics/{fid}").json()["status"] == "loop_found"

    # 服务重启：证据与进行中的取证都从 SQLite 恢复
    with TestClient(create_app(db_path=db_path, ttl=TTL)) as c:
        body = c.get(f"/forensics/{fid}").json()
        assert body["status"] == "loop_found"
        ev = body["evidence"]
        assert ev["distinct_physical_links"] == 3
        by_from = {s["from_end"]["switch_id"]: s for s in ev["segments"]}
        assert by_from["sw1"]["to_end"] == {"switch_id": "sw2", "port": "p1"}
        assert by_from["sw1"]["round"] == 1
        assert by_from["sw1"]["collected_at"] == pytest.approx(t0)
        # 重启后同一时刻仍不能再开第二个取证，先结束才能新开
        assert start_forensics(c).status_code == 409
        c.post(f"/forensics/{fid}/end")
        assert start_forensics(c).status_code == 201


def test_only_target_mac_data_retained(client):
    """额外留存的 MAC 表数据仅限取证目标：非目标条目不进取证快照。"""
    fid = start_forensics(client).json()["id"]
    t0 = time.time()
    # 整表里混有别的 VLAN 和别的 MAC
    client.put(
        "/switches/sw1/mac-table",
        json={
            "round": 1,
            "collected_at": t0,
            "entries": [
                {"vlan": VLAN, "mac": MAC, "port": "p1"},
                {"vlan": 20, "mac": MAC, "port": "p1"},
                {"vlan": VLAN, "mac": "00:11:22:33:44:55", "port": "p2"},
            ],
        },
    )
    upload(client, "sw2", 1, ["p2"], collected_at=t0 + 1)
    upload(client, "sw3", 1, ["p2"], collected_at=t0 + 2)
    body = client.get(f"/forensics/{fid}").json()
    # 只按目标的一个学习口 p1 产生方向，环成立；p2（别的 MAC）被忽略
    assert body["status"] == "loop_found"
    seg = next(s for s in body["evidence"]["segments"] if s["from_end"]["switch_id"] == "sw1")
    assert seg["from_end"]["port"] == "p1"


def test_failed_upload_does_not_touch_forensics(client):
    fid = start_forensics(client).json()["id"]
    r = client.put(
        "/switches/sw1/mac-table",
        json={
            "round": 1,
            "collected_at": time.time(),
            "entries": [{"vlan": VLAN, "mac": "zz:zz", "port": "p1"}],
        },
    )
    assert r.status_code == 422
    body = client.get(f"/forensics/{fid}").json()
    assert body["status"] == "active" and body["evidence"] is None
