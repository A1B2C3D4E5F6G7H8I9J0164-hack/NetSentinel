"""Pydantic schemas for FastAPI REST endpoints."""

from typing import Literal

from pydantic import BaseModel, Field


class BlockIPRequest(BaseModel):
    ip: str
    reason: str = Field(default="Manual operator block")
    ttl_seconds: int = Field(default=300, ge=0, le=86400)


class UnblockIPRequest(BaseModel):
    ip: str


class LaunchAttackRequest(BaseModel):
    attack_type: Literal[
        "syn_flood",
        "port_scan",
        "icmp_flood",
        "udp_flood",
        "arp_spoofing",
        "dns_amplification",
    ]
    target_ip: str = Field(default="172.28.0.20")
    duration_sec: float = Field(default=3.0, ge=0.5, le=15.0)
    triggered_by: str | None = None
