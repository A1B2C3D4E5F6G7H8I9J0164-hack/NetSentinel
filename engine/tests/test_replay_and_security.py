"""Unit & API tests for PCAP replay mode, health probes, and public-mode 403 security."""

from pathlib import Path

from fastapi.testclient import TestClient

from netsentinel.api.main import app, service
from netsentinel.capture.replay import benchmark_replay_pcaps
from netsentinel.config import settings
from netsentinel.mitigation import DryRunBackend


def test_replay_pcaps_detect_all_six_attacks(tmp_path: Path) -> None:
    pcap_dir = tmp_path / "pcaps"
    out_file = tmp_path / "replay_bench.json"
    res = benchmark_replay_pcaps(pcap_dir, out_file)

    assert res["mode"] == "pcap_replay"
    attacks = {a["attack_type"]: a for a in res["attacks"]}
    assert set(attacks.keys()) == {
        "syn_flood",
        "port_scan",
        "icmp_flood",
        "udp_flood",
        "arp_spoofing",
        "dns_amplification",
    }
    for name, info in attacks.items():
        assert info["detection_latency_ms"] is not None, f"{name} did not fire alert"
        assert info["time_to_block_ms"] is not None, f"{name} did not block"


def test_healthz_readyz_and_public_mode_403(monkeypatch) -> None:
    service.mitigation.backend = DryRunBackend()

    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200
        assert client.get("/api/config").status_code == 200
        assert client.get("/api/trace").status_code == 200

        # Public demo mode must return 403 on write/attack endpoints
        monkeypatch.setattr(settings, "public_demo_mode", True)
        r_atk = client.post("/api/attacks/launch", json={"attack_type": "syn_flood"})
        r_blk = client.post("/api/block", json={"ip": "10.0.0.5"})
        r_unblk = client.post("/api/unblock", json={"ip": "10.0.0.5"})
        assert r_atk.status_code == 403
        assert r_blk.status_code == 403
        assert r_unblk.status_code == 403

        # Local mode with API_WRITE_KEY enforces 401 without key
        monkeypatch.setattr(settings, "public_demo_mode", False)
        monkeypatch.setattr(settings, "api_write_key", "secret-test-key")
        assert client.post("/api/block", json={"ip": "10.0.0.5"}).status_code == 401
        assert (
            client.post(
                "/api/block",
                json={"ip": "10.0.0.5"},
                headers={"X-API-Key": "secret-test-key"},
            ).status_code
            == 200
        )
        client.post(
            "/api/unblock",
            json={"ip": "10.0.0.5"},
            headers={"X-API-Key": "secret-test-key"},
        )
