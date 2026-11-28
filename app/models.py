"""请求/响应模型与 MAC 归一化。"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from pydantic import BaseModel, Field, field_validator

_MAC_HEX = re.compile(r"^[0-9a-fA-F]{12}$")
_MAC_SEP = re.compile(r"[:.\-\s]")


def normalize_mac(raw: str) -> str:
    """接受 aa:bb:cc:dd:ee:ff / aa-bb-cc-dd-ee-ff / aabb.ccdd.eeff / aabbccddeeff，
    统一归一化为小写冒号格式。"""
    s = _MAC_SEP.sub("", raw.strip())
    if not _MAC_HEX.match(s):
        raise ValueError(f"非法 MAC 地址: {raw!r}")
    h = s.lower()
    return ":".join(h[i : i + 2] for i in range(0, 12, 2))


class MacEntryIn(BaseModel):
    vlan: int = Field(ge=1, le=4094)
    mac: str
    port: str = Field(min_length=1, max_length=128)

    @field_validator("mac")
    @classmethod
    def _norm(cls, v: str) -> str:
        return normalize_mac(v)

    @field_validator("port")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("端口名不能为空")
        return v


class MacTableIn(BaseModel):
    """轮询器上报的一台交换机的完整 MAC 表。"""

    round: int = Field(ge=0, description="轮次号，只有更高轮次才会换表")
    collected_at: datetime = Field(description="采集时刻（ISO-8601 或 epoch 秒）")
    entries: list[MacEntryIn] = Field(default_factory=list)

    @field_validator("collected_at")
    @classmethod
    def _assume_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v

    def collected_epoch(self) -> float:
        return self.collected_at.timestamp()


class PortRef(BaseModel):
    switch_id: str = Field(min_length=1, max_length=128)
    port: str = Field(min_length=1, max_length=128)

    @field_validator("switch_id", "port")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("不能为空")
        return v


class InterconnectIn(BaseModel):
    """整批替换后的互联口清单（全量）。"""

    ports: list[PortRef] = Field(default_factory=list)


# ---------------------------------------------------------------- 二层环路取证


class PairIn(BaseModel):
    """一条物理链路的两端配对。"""

    a_end: PortRef
    b_end: PortRef

    @property
    def ends(self) -> tuple[tuple[str, str], tuple[str, str]]:
        return (
            (self.a_end.switch_id, self.a_end.port),
            (self.b_end.switch_id, self.b_end.port),
        )


class ForensicsIn(BaseModel):
    """开查请求：单个 VLAN+MAC、链路配对、允许的采集时间极差。"""

    vlan: int = Field(ge=1, le=4094)
    mac: str
    max_time_spread: float = Field(
        ge=0, description="环上最早/最晚采集时刻之差的上限（秒）"
    )
    pairs: list[PairIn] = Field(min_length=1)

    @field_validator("mac")
    @classmethod
    def _norm_mac(cls, v: str) -> str:
        return normalize_mac(v)

    @field_validator("pairs")
    @classmethod
    def _validate_pairs(cls, v: list[PairIn]) -> list[PairIn]:
        all_ports: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for p in v:
            a, b = p.ends
            if a == b:
                raise ValueError("链路两端不能是同一个端口")
            for end in (a, b):
                if end in seen:
                    raise ValueError(f"端口 {end[0]}:{end[1]} 出现在多条链路配对中")
                seen.add(end)
                all_ports.append(end)
        return v
