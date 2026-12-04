"""Mitigation manager handling auto-block, manual block/unblock, and TTL expiry."""

from __future__ import annotations

import time
from dataclasses import dataclass

from netsentinel.config import settings
from netsentinel.detection.models import Alert, Severity

from .firewall import FirewallBackend, detect_firewall_backend, validate_ip

SEVERITY_ORDER = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}
DEFAULT_MIN_SEVERITY = Severity(settings.auto_block_min_severity)


@dataclass(slots=True)
class BlockedIPEntry:
    ip: str
    reason: str
    blocked_at: float
    expires_at: float | None
    manual: bool = False
    attack_type: str | None = None
    backend: str = "dry_run"

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "reason": self.reason,
            "blocked_at": self.blocked_at,
            "expires_at": self.expires_at,
            "manual": self.manual,
            "attack_type": self.attack_type,
            "backend": self.backend,
        }


class MitigationManager:
    """Coordinates IP blocking, protected allowlist, and time-based auto-unblock."""

    def __init__(
        self,
        backend: FirewallBackend | None = None,
        auto_block_enabled: bool = settings.auto_block_enabled,
        min_severity: Severity = DEFAULT_MIN_SEVERITY,
        default_ttl_seconds: int = settings.auto_block_ttl_seconds,
        protected_ips: set[str] | None = None,
    ) -> None:
        self.backend = backend or detect_firewall_backend(settings.firewall_backend)
        self.auto_block_enabled = auto_block_enabled
        self.min_severity = min_severity
        self.default_ttl_seconds = default_ttl_seconds
        if protected_ips is not None:
            self.protected_ips = protected_ips
        else:
            self.protected_ips = {
                ip.strip() for ip in settings.protected_ips.split(",") if ip.strip()
            }
        self._blocked: dict[str, BlockedIPEntry] = {}

    def is_protected(self, ip: str) -> bool:
        try:
            norm = validate_ip(ip)
        except ValueError:
            return True
        return norm in self.protected_ips

    def is_blocked(self, ip: str) -> bool:
        try:
            norm = validate_ip(ip)
        except ValueError:
            return False
        return norm in self._blocked

    def block_ip(
        self,
        ip: str,
        reason: str,
        ttl_seconds: int | None = None,
        manual: bool = False,
        attack_type: str | None = None,
        now: float | None = None,
    ) -> BlockedIPEntry | None:
        """Block an IP address via the configured firewall backend."""
        norm = validate_ip(ip)
        if self.is_protected(norm):
            return None

        ts = now if now is not None else time.time()
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        expires_at = (ts + ttl) if (ttl is not None and ttl > 0) else None

        ok = self.backend.block_ip(norm)
        if not ok:
            return None

        entry = BlockedIPEntry(
            ip=norm,
            reason=reason,
            blocked_at=ts,
            expires_at=expires_at,
            manual=manual,
            attack_type=attack_type,
            backend=self.backend.name,
        )
        self._blocked[norm] = entry
        return entry

    def unblock_ip(self, ip: str) -> bool:
        """Unblock an IP address."""
        norm = validate_ip(ip)
        self.backend.unblock_ip(norm)
        return self._blocked.pop(norm, None) is not None

    def handle_alert(self, alert: Alert, now: float | None = None) -> BlockedIPEntry | None:
        """Auto-block the alert's source IP if policy thresholds are met."""
        if not self.auto_block_enabled:
            return None
        if SEVERITY_ORDER[alert.severity] < SEVERITY_ORDER[self.min_severity]:
            return None
        if self.is_blocked(alert.source_ip):
            return self._blocked.get(alert.source_ip)

        return self.block_ip(
            ip=alert.source_ip,
            reason=f"Auto-blocked on {alert.attack_type.value}: {alert.explanation}",
            ttl_seconds=self.default_ttl_seconds,
            manual=False,
            attack_type=alert.attack_type.value,
            now=now,
        )

    def purge_expired(self, now: float | None = None) -> list[str]:
        """Unblock any IPs whose TTL has elapsed."""
        ts = now if now is not None else time.time()
        expired = [
            ip
            for ip, entry in self._blocked.items()
            if entry.expires_at is not None and ts >= entry.expires_at
        ]
        for ip in expired:
            self.unblock_ip(ip)
        return expired

    def list_blocked(self) -> list[BlockedIPEntry]:
        return sorted(self._blocked.values(), key=lambda e: e.blocked_at, reverse=True)
