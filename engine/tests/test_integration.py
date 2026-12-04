"""Integration tests: launch each attack type and assert alerts, auto-blocks, REST, and WebSocket."""

import time
from fastapi.testclient import TestClient

from netsentinel.api.main import app, service
from netsentinel.mitigation import DryRunBackend


def test_integration_all_attacks_rest_and_websocket() -> None:
    # Use DryRunBackend for deterministic unprivileged CI/macOS testing
    service.mitigation.backend = DryRunBackend()

    with TestClient(app) as client:
        # 1. Health & Model metrics
        assert client.get("/health").status_code == 200
        metrics_resp = client.get("/api/model/metrics")
        assert metrics_resp.status_code == 200
        assert 0.80 <= metrics_resp.json()["random_forest"]["f1"] < 0.99
        assert metrics_resp.json()["random_forest"]["false_positive_rate"] < 0.05

        # 2. Launch each attack via simulated injection and verify alert fires
        attack_types = [
            "syn_flood",
            "port_scan",
            "icmp_flood",
            "udp_flood",
            "arp_spoofing",
            "dns_amplification",
        ]
        for atk in attack_types:
            service._inject_simulated_attack(atk, "172.28.0.20")

        alerts = client.get("/api/alerts?limit=100").json()
        fired_types = {a["attack_type"] for a in alerts}
        for atk in attack_types:
            assert atk in fired_types, f"Expected alert for {atk}, got {fired_types}"

        # 3. Verify auto-block engaged for attacker IP
        blocked = client.get("/api/blocked").json()
        assert any(b["ip"] == "172.28.0.10" for b in blocked)

        # 4. Manual block & unblock
        b_resp = client.post("/api/block", json={"ip": "10.99.99.99", "reason": "test", "ttl_seconds": 60})
        assert b_resp.status_code == 200
        u_resp = client.post("/api/unblock", json={"ip": "10.99.99.99"})
        assert u_resp.status_code == 200
        assert u_resp.json()["unblocked"] is True

        # 5. WebSocket live stream
        with client.websocket_connect("/ws/live") as ws:
            msg = ws.receive_json()
            assert "stats" in msg
            assert "topology" in msg
            assert "alerts" in msg
            assert "blocked" in msg
            assert msg["stats"]["total_packets"] > 0
