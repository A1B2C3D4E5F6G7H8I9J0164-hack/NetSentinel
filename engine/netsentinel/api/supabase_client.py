"""Lightweight async Supabase PostgREST client for persisting telemetry."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import httpx

from netsentinel.config import settings

logger = logging.getLogger(__name__)


class SupabasePersistence:
    """Persists alerts, blocked IPs, flow summaries, attack runs, and metrics to Supabase."""

    def __init__(
        self,
        url: str = settings.supabase_url,
        service_key: str = settings.supabase_service_role_key,
    ) -> None:
        self.url = url.rstrip("/")
        self.service_key = service_key
        self.enabled = bool(self.url and self.service_key and "your-local" not in self.service_key)

    def _headers(self, prefer: str = "return=minimal") -> dict[str, str]:
        return {
            "apikey": self.service_key,
            "Authorization": f"Bearer {self.service_key}",
            "Content-Type": "application/json",
            "Prefer": prefer,
        }

    async def _post(self, table: str, payload: dict) -> None:
        if not self.enabled:
            return
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.post(
                    f"{self.url}/rest/v1/{table}",
                    headers=self._headers(),
                    json=payload,
                )
                if resp.status_code >= 400:
                    logger.debug("Supabase insert %s failed (%s): %s", table, resp.status_code, resp.text)
        except (httpx.HTTPError, OSError) as exc:
            logger.debug("Supabase unavailable (%s): %s", table, exc)

    async def insert_alert(self, alert_dict: dict) -> None:
        await self._post(
            "alerts",
            {
                "id": alert_dict["id"],
                "attack_type": alert_dict["attack_type"],
                "source_ip": alert_dict["source_ip"],
                "target_ip": alert_dict["target_ip"],
                "severity": alert_dict["severity"],
                "confidence": alert_dict["confidence"],
                "explanation": alert_dict["explanation"],
                "detector": alert_dict["detector"],
                "evidence": alert_dict.get("evidence", {}),
            },
        )

    async def upsert_blocked_ip(self, entry_dict: dict) -> None:
        if not self.enabled:
            return
        payload = {
            "ip": entry_dict["ip"],
            "reason": entry_dict["reason"],
            "blocked_at": datetime.fromtimestamp(entry_dict["blocked_at"], tz=UTC).isoformat(),
            "expires_at": (
                datetime.fromtimestamp(entry_dict["expires_at"], tz=UTC).isoformat()
                if entry_dict.get("expires_at")
                else None
            ),
            "manual": entry_dict["manual"],
            "attack_type": entry_dict.get("attack_type"),
            "backend": entry_dict.get("backend", "iptables"),
            "active": True,
        }
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                await client.post(
                    f"{self.url}/rest/v1/blocked_ips?on_conflict=ip",
                    headers=self._headers("resolution=merge-duplicates,return=minimal"),
                    json=payload,
                )
        except (httpx.HTTPError, OSError) as exc:
            logger.debug("Supabase upsert blocked_ips failed: %s", exc)

    async def mark_unblocked(self, ip: str) -> None:
        if not self.enabled:
            return
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                await client.patch(
                    f"{self.url}/rest/v1/blocked_ips?ip=eq.{ip}",
                    headers=self._headers(),
                    json={"active": False},
                )
        except (httpx.HTTPError, OSError) as exc:
            logger.debug("Supabase mark_unblocked failed: %s", exc)

    async def insert_attack_run(
        self, attack_type: str, target_ip: str, duration_sec: float, triggered_by: str | None = None
    ) -> None:
        payload: dict = {
            "attack_type": attack_type,
            "target_ip": target_ip,
            "duration_sec": duration_sec,
            "status": "launched",
        }
        if triggered_by:
            payload["triggered_by"] = triggered_by
        await self._post("attack_runs", payload)

    async def insert_flow_summary(
        self, total_packets: int, total_bytes: int, active_flows: int, protocol_counts: dict, top_talkers: list
    ) -> None:
        now = datetime.now(tz=UTC).replace(second=0, microsecond=0).isoformat()
        await self._post(
            "flows_summary",
            {
                "bucket_minute": now,
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "active_flows": active_flows,
                "protocol_counts": protocol_counts,
                "top_talkers": top_talkers,
            },
        )
