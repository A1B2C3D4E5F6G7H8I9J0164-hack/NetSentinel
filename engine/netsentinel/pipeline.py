"""Core NetSentinel packet-to-mitigation pipeline."""

from __future__ import annotations

import random
import threading
import time
from collections import Counter, deque
from collections.abc import Callable

from scapy.all import ICMP, IP, TCP, UDP, Ether, Raw  # type: ignore

from netsentinel.config import settings
from netsentinel.detection import Alert, MLDetector, RuleDetector
from netsentinel.flow import FlowTracker
from netsentinel.mitigation import MitigationManager
from netsentinel.parsers import ParsedPacket, parse_packet


class SentinelPipeline:
    """Coordinates parsing -> flow tracking -> rule + ML detection -> mitigation."""

    def __init__(
        self,
        ml_artifacts_dir: str = "ml_artifacts",
        on_alert: Callable[[Alert], None] | None = None,
    ) -> None:
        self.flow_tracker = FlowTracker()
        self.rule_detector = RuleDetector()
        self.ml_detector = MLDetector(artifacts_dir=ml_artifacts_dir)
        self.mitigation = MitigationManager()
        self.on_alert = on_alert

        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts: Counter[str] = Counter()
        self.ip_packet_counts: Counter[str] = Counter()
        self.alerts: deque[Alert] = deque(maxlen=200)
        self._recent_pkt_timestamps: deque[tuple[float, int]] = deque(maxlen=20000)
        self._start_time = time.time()

    def ingest_raw(self, raw_bytes: bytes, timestamp: float | None = None) -> list[Alert]:
        """Parse a raw Ethernet frame and run flow, detection, and mitigation."""
        pkt = parse_packet(raw_bytes, timestamp=timestamp)
        return self.ingest_parsed(pkt)

    def ingest_parsed(self, pkt: ParsedPacket) -> list[Alert]:
        """Process an already-parsed packet through the pipeline."""
        now = pkt.timestamp or time.time()
        with self._lock:
            self.total_packets += 1
            self.total_bytes += pkt.raw_len
            self.protocol_counts[pkt.protocol_name] += 1
            self._recent_pkt_timestamps.append((now, pkt.raw_len))

            if pkt.ipv4 is not None:
                self.ip_packet_counts[pkt.ipv4.src_ip] += 1

            flow = self.flow_tracker.update(pkt)
            triggered = self.rule_detector.evaluate(pkt, self.flow_tracker)

            if flow is not None and flow.packets % 15 == 0:
                ml_alert = self.ml_detector.evaluate_flow(flow)
                if ml_alert is not None:
                    triggered.append(ml_alert)

            for alert in triggered:
                self.alerts.appendleft(alert)
                self.mitigation.handle_alert(alert, now=now)
                if self.on_alert is not None:
                    self.on_alert(alert)

        return triggered

    def generate_benign_tick(self) -> None:
        """Synthesize realistic benign background traffic for simulation mode."""
        clients = ["172.28.0.51", "172.28.0.52", "172.28.0.53"]
        src = random.choice(clients)
        dst = settings.victim_ip
        now = time.time()
        choice = random.random()

        if choice < 0.65:
            # Benign HTTP TCP packet
            pkt = (
                Ether(src="02:42:ac:1c:00:33", dst="02:42:ac:1c:00:14")
                / IP(src=src, dst=dst)
                / TCP(sport=random.randint(40000, 60000), dport=80, flags="PA")
                / Raw(load=b"GET /health HTTP/1.1\r\n")
            )
        elif choice < 0.88:
            # Benign UDP telemetry
            pkt = (
                Ether(src="02:42:ac:1c:00:33", dst="02:42:ac:1c:00:14")
                / IP(src=src, dst=dst)
                / UDP(sport=random.randint(40000, 60000), dport=9000)
                / Raw(load=b"heartbeat")
            )
        else:
            # Benign ICMP ping
            pkt = (
                Ether(src="02:42:ac:1c:00:33", dst="02:42:ac:1c:00:14")
                / IP(src=src, dst=dst)
                / ICMP(type=8, code=0, id=1, seq=random.randint(1, 999))
            )
        self.ingest_raw(bytes(pkt), timestamp=now)

    def get_live_snapshot(self) -> dict:
        """Return real-time telemetry snapshot for WebSocket and REST."""
        now = time.time()
        with self._lock:
            cutoff = now - 1.0
            while self._recent_pkt_timestamps and self._recent_pkt_timestamps[0][0] < cutoff:
                self._recent_pkt_timestamps.popleft()

            pps = len(self._recent_pkt_timestamps)
            bps = sum(sz for _, sz in self._recent_pkt_timestamps)
            active_flows = self.flow_tracker.active_flows(limit=50)
            blocked = self.mitigation.list_blocked()
            blocked_set = {b.ip for b in blocked}

            top_talkers = [
                {"ip": ip, "packets": count}
                for ip, count in self.ip_packet_counts.most_common(6)
            ]

            # Build 3D network topology nodes & edges
            nodes_map: dict[str, dict] = {
                settings.victim_ip: {
                    "id": settings.victim_ip,
                    "label": "Victim Server",
                    "role": "victim",
                    "blocked": False,
                },
                "172.28.0.30": {
                    "id": "172.28.0.30",
                    "label": "NetSentinel Engine",
                    "role": "sentinel",
                    "blocked": False,
                },
            }
            edges: list[dict] = []
            recent_attack_ips = {
                a.source_ip for a in list(self.alerts)[:15] if (now - a.timestamp) < 30.0
            }

            for f in active_flows[:25]:
                for ip in (f.key.src_ip, f.key.dst_ip):
                    if ip not in nodes_map:
                        role = "attacker" if (ip in recent_attack_ips or ip in blocked_set) else "client"
                        nodes_map[ip] = {
                            "id": ip,
                            "label": ip,
                            "role": role,
                            "blocked": ip in blocked_set,
                        }
                edges.append(
                    {
                        "source": f.key.src_ip,
                        "target": f.key.dst_ip,
                        "protocol": f.key.protocol,
                        "packets": f.packets,
                        "malicious": f.key.src_ip in recent_attack_ips or f.key.src_ip in blocked_set,
                    }
                )

            return {
                "timestamp": now,
                "uptime_sec": round(now - self._start_time, 1),
                "pps": pps,
                "bps": bps,
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "active_flows_count": len(self.flow_tracker.flows),
                "half_open_count": len(self.flow_tracker.half_open_connections()),
                "firewall_backend": self.mitigation.backend.name,
                "protocol_breakdown": dict(self.protocol_counts),
                "top_talkers": top_talkers,
                "active_flows": [f.to_dict() for f in active_flows[:20]],
                "recent_alerts": [a.to_dict() for a in list(self.alerts)[:30]],
                "blocked_ips": [b.to_dict() for b in blocked],
                "topology": {
                    "nodes": list(nodes_map.values()),
                    "edges": edges,
                },
            }
