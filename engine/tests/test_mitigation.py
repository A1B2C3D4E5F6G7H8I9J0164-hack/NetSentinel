"""Unit tests for firewall abstraction and mitigation manager."""

import platform

import pytest

from netsentinel.detection.models import Alert, AttackType, Severity
from netsentinel.mitigation import (
    DryRunBackend,
    IptablesBackend,
    MitigationManager,
    PfBackend,
    detect_firewall_backend,
)
from netsentinel.mitigation.firewall import validate_ip


def test_validate_ip_rejects_injection() -> None:
    assert validate_ip(" 172.28.0.10 ") == "172.28.0.10"
    with pytest.raises(ValueError):
        validate_ip("172.28.0.10; rm -rf /")


def test_os_backend_detection() -> None:
    assert isinstance(detect_firewall_backend("dry_run"), DryRunBackend)
    auto = detect_firewall_backend("auto")
    if platform.system().lower() == "darwin":
        assert isinstance(auto, PfBackend)
    elif platform.system().lower() == "linux":
        assert isinstance(auto, IptablesBackend)


def test_mitigation_auto_block_protected_and_ttl_expiry() -> None:
    mgr = MitigationManager(
        backend=DryRunBackend(),
        auto_block_enabled=True,
        min_severity=Severity.HIGH,
        default_ttl_seconds=60,
        protected_ips={"127.0.0.1", "172.28.0.20"},
    )

    # Low severity alert does not auto-block
    low_alert = Alert(
        attack_type=AttackType.PORT_SCAN,
        source_ip="172.28.0.10",
        target_ip="172.28.0.20",
        severity=Severity.LOW,
        confidence=0.6,
        explanation="Low severity probe",
    )
    assert mgr.handle_alert(low_alert, now=100.0) is None
    assert not mgr.is_blocked("172.28.0.10")

    # High severity alert auto-blocks
    high_alert = Alert(
        attack_type=AttackType.SYN_FLOOD,
        source_ip="172.28.0.10",
        target_ip="172.28.0.20",
        severity=Severity.CRITICAL,
        confidence=0.98,
        explanation="SYN flood detected",
    )
    entry = mgr.handle_alert(high_alert, now=100.0)
    assert entry is not None
    assert mgr.is_blocked("172.28.0.10")

    # Protected IP cannot be blocked
    assert mgr.block_ip("172.28.0.20", reason="test", now=100.0) is None
    assert not mgr.is_blocked("172.28.0.20")

    # TTL expiry unblocks
    assert mgr.purge_expired(now=150.0) == []
    assert mgr.purge_expired(now=161.0) == ["172.28.0.10"]
    assert not mgr.is_blocked("172.28.0.10")

    # Manual block and unblock
    assert mgr.block_ip("10.1.2.3", reason="Manual operator block", manual=True, ttl_seconds=0) is not None
    assert mgr.is_blocked("10.1.2.3")
    assert mgr.unblock_ip("10.1.2.3") is True
    assert not mgr.is_blocked("10.1.2.3")
