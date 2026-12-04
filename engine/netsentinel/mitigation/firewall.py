"""Firewall abstraction layer for Linux (iptables, XDP) and macOS (pfctl)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import ipaddress
import logging
import os
import platform
import shutil
import subprocess

logger = logging.getLogger(__name__)


def validate_ip(ip: str) -> str:
    """Validate and normalize an IP address to prevent shell/command injection."""
    return str(ipaddress.ip_address(ip.strip()))


class FirewallBackend(ABC):
    """Abstract firewall backend for blocking and unblocking IP addresses."""

    name: str = "abstract"

    @abstractmethod
    def block_ip(self, ip: str) -> bool:
        """Block traffic from the given IP address."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> bool:
        """Remove block for the given IP address."""

    @abstractmethod
    def list_blocked_ips(self) -> list[str]:
        """Return currently enforced blocked IPs in the backend."""


class DryRunBackend(FirewallBackend):
    """In-memory firewall backend for unprivileged mode and unit tests."""

    name = "dry_run"

    def __init__(self) -> None:
        self._blocked: set[str] = set()

    def block_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        self._blocked.add(norm)
        return True

    def unblock_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        self._blocked.discard(norm)
        return True

    def list_blocked_ips(self) -> list[str]:
        return sorted(self._blocked)


class IptablesBackend(FirewallBackend):
    """Linux iptables backend using a dedicated NETSENTINEL chain."""

    name = "iptables"
    CHAIN = "NETSENTINEL"

    def __init__(self, dry_run_fallback: bool = True) -> None:
        self.dry_run_fallback = dry_run_fallback
        self._fallback = DryRunBackend()
        self._ensure_chain()

    def _run(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["iptables", *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _ensure_chain(self) -> None:
        if shutil.which("iptables") is None or os.geteuid() != 0:
            return
        res = self._run(["-L", self.CHAIN, "-n"])
        if res.returncode != 0:
            self._run(["-N", self.CHAIN])
            self._run(["-I", "INPUT", "1", "-j", self.CHAIN])
            self._run(["-I", "FORWARD", "1", "-j", self.CHAIN])

    def block_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        if shutil.which("iptables") is None or os.geteuid() != 0:
            if self.dry_run_fallback:
                return self._fallback.block_ip(norm)
            return False

        check = self._run(["-C", self.CHAIN, "-s", norm, "-j", "DROP"])
        if check.returncode == 0:
            return True
        res = self._run(["-A", self.CHAIN, "-s", norm, "-j", "DROP"])
        if res.returncode != 0:
            logger.error("iptables block failed for %s: %s", norm, res.stderr.strip())
            return False
        return True

    def unblock_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        if shutil.which("iptables") is None or os.geteuid() != 0:
            if self.dry_run_fallback:
                return self._fallback.unblock_ip(norm)
            return False

        res = self._run(["-D", self.CHAIN, "-s", norm, "-j", "DROP"])
        return res.returncode == 0

    def list_blocked_ips(self) -> list[str]:
        if shutil.which("iptables") is None or os.geteuid() != 0:
            return self._fallback.list_blocked_ips()
        res = self._run(["-L", self.CHAIN, "-n"])
        if res.returncode != 0:
            return []
        ips: list[str] = []
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "DROP":
                ips.append(parts[3])
        return ips


class PfBackend(FirewallBackend):
    """macOS Packet Filter (pfctl) backend using anchor/table `netsentinel_blocked`."""

    name = "pf"
    ANCHOR = "com.netsentinel"
    TABLE = "netsentinel_blocked"

    def __init__(self, dry_run_fallback: bool = True) -> None:
        self.dry_run_fallback = dry_run_fallback
        self._fallback = DryRunBackend()

    def _run(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["pfctl", *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def block_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        if shutil.which("pfctl") is None or os.geteuid() != 0:
            if self.dry_run_fallback:
                return self._fallback.block_ip(norm)
            return False

        res = self._run(["-a", self.ANCHOR, "-t", self.TABLE, "-T", "add", norm])
        if res.returncode != 0:
            logger.error("pfctl block failed for %s: %s", norm, res.stderr.strip())
            return False
        return True

    def unblock_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        if shutil.which("pfctl") is None or os.geteuid() != 0:
            if self.dry_run_fallback:
                return self._fallback.unblock_ip(norm)
            return False

        res = self._run(["-a", self.ANCHOR, "-t", self.TABLE, "-T", "delete", norm])
        return res.returncode == 0

    def list_blocked_ips(self) -> list[str]:
        if shutil.which("pfctl") is None or os.geteuid() != 0:
            return self._fallback.list_blocked_ips()
        res = self._run(["-a", self.ANCHOR, "-t", self.TABLE, "-T", "show"])
        if res.returncode != 0:
            return []
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]


class XdpBackend(FirewallBackend):
    """Linux eBPF/XDP drop backend manipulating a pinned BPF hash map via bpftool."""

    name = "xdp"

    def __init__(
        self,
        map_path: str = "/sys/fs/bpf/netsentinel_blocked_ips",
        dry_run_fallback: bool = True,
    ) -> None:
        self.map_path = map_path
        self.dry_run_fallback = dry_run_fallback
        self._fallback = DryRunBackend()

    @staticmethod
    def _ip_to_hex_bytes(ip: str) -> list[str]:
        addr = ipaddress.IPv4Address(validate_ip(ip))
        return [f"0x{b:02x}" for b in addr.packed]

    def _available(self) -> bool:
        return (
            platform.system().lower() == "linux"
            and os.geteuid() == 0
            and shutil.which("bpftool") is not None
            and os.path.exists(self.map_path)
        )

    def block_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        if not self._available():
            if self.dry_run_fallback:
                return self._fallback.block_ip(norm)
            return False

        key_bytes = self._ip_to_hex_bytes(norm)
        res = subprocess.run(
            [
                "bpftool",
                "map",
                "update",
                "pinned",
                self.map_path,
                "key",
                *key_bytes,
                "value",
                "0x01",
                "0x00",
                "0x00",
                "0x00",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0

    def unblock_ip(self, ip: str) -> bool:
        norm = validate_ip(ip)
        if not self._available():
            if self.dry_run_fallback:
                return self._fallback.unblock_ip(norm)
            return False

        key_bytes = self._ip_to_hex_bytes(norm)
        res = subprocess.run(
            ["bpftool", "map", "delete", "pinned", self.map_path, "key", *key_bytes],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0

    def list_blocked_ips(self) -> list[str]:
        if not self._available():
            return self._fallback.list_blocked_ips()
        return self._fallback.list_blocked_ips()


def detect_firewall_backend(preferred: str = "auto") -> FirewallBackend:
    """Auto-detect or instantiate the requested OS firewall backend."""
    pref = preferred.lower().strip()
    if pref == "dry_run":
        return DryRunBackend()
    if pref == "iptables":
        return IptablesBackend()
    if pref == "pf":
        return PfBackend()
    if pref == "xdp":
        return XdpBackend()

    system = platform.system().lower()
    if system == "darwin":
        return PfBackend()
    if system == "linux":
        if os.path.exists("/sys/fs/bpf/netsentinel_blocked_ips") and shutil.which("bpftool"):
            return XdpBackend()
        return IptablesBackend()
    return DryRunBackend()
