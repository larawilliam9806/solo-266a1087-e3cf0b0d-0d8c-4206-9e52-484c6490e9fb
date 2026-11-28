"""设备接入口定位服务。

轮询器按轮次上报每台交换机的完整 MAC 表；网管按 VLAN+MAC 查询设备
当前接在哪个交换机端口。互联口不算接入口。

另提供二层环路取证 API：网管对单个 VLAN+MAC 开查，提交互联口两端配对
与允许的采集时间极差；服务在每次换表生效后重判，留住首次成环证据。
"""

from __future__ import annotations

import os
import time

from fastapi import FastAPI, HTTPException, Query

from .db import Database, MacRecord
from .forensics import (
    Forensics,
    ForensicsConflict,
    ForensicsNotFound,
    Pair,
)
from .models import ForensicsIn, InterconnectIn, MacTableIn, normalize_mac

DEFAULT_TTL_SECONDS = 900.0


def create_app(db_path: str | None = None, ttl: float | None = None) -> FastAPI:
    db_path = db_path or os.environ.get("DB_PATH", "locator.db")
    ttl = float(
        ttl
        if ttl is not None
        else os.environ.get("TABLE_TTL_SECONDS", str(DEFAULT_TTL_SECONDS))
    )
    db = Database(db_path)
    forensics = Forensics(db.connection, db.lock, ttl)

    app = FastAPI(title="设备接入口定位服务", version="1.1.0")
    app.state.db = db
    app.state.ttl = ttl
    app.state.forensics = forensics

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    # ---------------- 轮询器：整表上报 ----------------
    @app.put("/switches/{switch_id}/mac-table")
    def put_mac_table(switch_id: str, body: MacTableIn) -> dict:
        switch_id = switch_id.strip()
        if not switch_id:
            raise HTTPException(422, "switch_id 不能为空")
        entries = [MacRecord(e.vlan, e.mac, e.port) for e in body.entries]
        collected_epoch = body.collected_epoch()
        replaced, current_round = db.replace_table(
            switch_id, body.round, collected_epoch, entries
        )
        if replaced:
            # 换表生效后才触发取证；额外留存的数据仅限取证目标条目。
            # 轮询器换表照常进行，不被取证阻塞。
            target = forensics.active_target()
            if target is not None:
                vlan, mac = target
                target_entries = [
                    (e.vlan, e.mac, e.port)
                    for e in entries
                    if e.vlan == vlan and e.mac == mac
                ]
                forensics.on_table_swapped(
                    switch_id, body.round, collected_epoch, target_entries, time.time()
                )
        return {
            "switch_id": switch_id,
            "replaced": replaced,
            "round": current_round,
            "entries": len(entries) if replaced else None,
            "reason": None if replaced else "stale_round",
        }

    @app.get("/switches")
    def list_switches() -> dict:
        return {"ttl_seconds": ttl, "switches": db.list_tables(ttl)}

    # ---------------- 网管：互联口清单整批替换 ----------------
    @app.put("/interconnect-ports")
    def put_interconnect(body: InterconnectIn) -> dict:
        ports = {(p.switch_id, p.port) for p in body.ports}
        version, effective_at = db.replace_interconnect(ports)
        return {
            "version": version,
            "effective_at": effective_at,
            "count": len(ports),
        }

    @app.get("/interconnect-ports")
    def get_interconnect() -> dict:
        return db.get_interconnect()

    # ---------------- 网管：按 VLAN+MAC 定位 ----------------
    @app.get("/locate")
    def locate(
        vlan: int = Query(ge=1, le=4094),
        mac: str = Query(min_length=1),
    ) -> dict:
        try:
            mac_norm = normalize_mac(mac)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        now, candidates = db.locate(vlan, mac_norm, ttl)
        result = {
            "vlan": vlan,
            "mac": mac_norm,
            "evaluated_at": now,
            "status": "not_found",
            "access_port": None,
            "candidates": [],
        }
        if len(candidates) == 1:
            sw, port = candidates[0]
            result["status"] = "located"
            result["access_port"] = {"switch_id": sw, "port": port}
        elif len(candidates) > 1:
            result["status"] = "conflict"
            result["candidates"] = [
                {"switch_id": sw, "port": port} for sw, port in candidates
            ]
        return result

    # ---------------- 网管：二层环路取证 ----------------
    @app.post("/forensics", status_code=201)
    def start_forensics(body: ForensicsIn) -> dict:
        pairs = [
            Pair(
                p.a_end.switch_id,
                p.a_end.port,
                p.b_end.switch_id,
                p.b_end.port,
            )
            for p in body.pairs
        ]
        try:
            return forensics.start(
                body.vlan, body.mac, body.max_time_spread, pairs, time.time()
            )
        except ForensicsConflict as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/forensics")
    def list_forensics() -> dict:
        return {"forensics": forensics.list_all()}

    @app.get("/forensics/{forensics_id}")
    def get_forensics(forensics_id: str) -> dict:
        try:
            return forensics.get(forensics_id)
        except ForensicsNotFound as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/forensics/{forensics_id}/end")
    def end_forensics(forensics_id: str) -> dict:
        try:
            return forensics.end(forensics_id, time.time())
        except ForensicsNotFound as exc:
            raise HTTPException(404, str(exc)) from exc
        except ForensicsConflict as exc:
            raise HTTPException(409, str(exc)) from exc

    return app


app = create_app()
