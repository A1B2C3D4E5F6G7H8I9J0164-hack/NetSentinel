"""Mitigation layer: OS-agnostic firewall abstraction and auto-blocking manager."""

from .firewall import (
    DryRunBackend,
    FirewallBackend,
    IptablesBackend,
    PfBackend,
    XdpBackend,
    detect_firewall_backend,
)
from .manager import BlockedIPEntry, MitigationManager

__all__ = [
    "BlockedIPEntry",
    "DryRunBackend",
    "FirewallBackend",
    "IptablesBackend",
    "MitigationManager",
    "PfBackend",
    "XdpBackend",
    "detect_firewall_backend",
]
