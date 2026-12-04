"""Core NetSentinel runtime service combining capture, parsing, flow tracking,
rule + ML detection, mitigation, and real-time telemetry aggregation.
"""

from __future__ import annotations

import asyncio
from collections import Counter, deque
import logging
from pathlib import Path
import random
import threading
import time

import httpx
from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, Raw, TCP, UDP  # type: ignore

from datetime import datetime, timezone
import json
from netsentinel.capture.replay import PcapReplayer, ensure_sample_pcaps
from netsentinel.capture.sniffer import PacketSniffer
from netsentinel.config import settings
from netsentinel.detection import MLDetector, RuleDetector
from netsentinel.detection.models import Alert
from netsentinel.flow import FlowTracker
from netsentinel.mitigation import DryRunBackend, MitigationManager
from netsentinel.mitigation.xdp.benchmark import run_benchmark
from netsentinel.parsers import ParsedPacket, parse_packet

from .supabase_client import SupabasePersistence

logger = logging.getLogger(__name__)


class NetSentinelService:
    """Thread-safe orchestrator for packet ingestion, detection, and mitigation."""

    def __init__(self, artifacts_dir: str | Path = "ml_artifacts") -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self.flow_tracker = FlowTracker()
        self.rule_detector = RuleDetector()
        self.ml_detector = MLDetector(artifacts_dir=artifacts_dir)
        backend = DryRunBackend() if settings.public_demo_mode else None
        self.mitigation = MitigationManager(backend=backend)
        self.supabase = SupabasePersistence()

        self.sniffer: PacketSniffer | None = None
        self.replayer: PcapReplayer | None = None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._sim_thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts: Counter[str] = Counter()
        self.alerts: deque[dict] = deque(maxlen=200)
        self.trace_rows: deque[dict] = deque(maxlen=40)
        self.block_events: deque[dict] = deque(maxlen=40)
        self.packet_timestamps: deque[tuple[float, int]] = deque(maxlen=20000)
        self.talker_bytes: Counter[str] = Counter()
        self.detection_latencies_ms: deque[float] = deque(maxlen=500)

        self._ws_clients: set[asyncio.Queue] = set()

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def start(self) -> None:
        """Start packet capture, PCAP replay, or simulation traffic generator."""
        self._stop_event.clear()
        if settings.replay_mode or settings.public_demo_mode:
            pcap_path = Path(settings.pcap_dir)
            if not pcap_path.is_absolute():
                pcap_path = self.artifacts_dir.parent / settings.pcap_dir
            self.replayer = PcapReplayer(pcap_path, on_raw_packet=self.ingest_raw_packet)
            self.replayer.start()
        elif not settings.simulation_mode:
            self.sniffer = PacketSniffer(
                interface=settings.capture_interface,
                bpf_filter=settings.capture_bpf_filter,
                on_packet=self.process_parsed_packet,
            )
            self.sniffer.start()
        else:
            self._sim_thread = threading.Thread(
                target=self._background_traffic_loop, name="SimTraffic", daemon=True
            )
            self._sim_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self.replayer is not None:
            self.replayer.stop()
        if self.sniffer is not None:
            self.sniffer.stop()
        if self._sim_thread is not None:
            self._sim_thread.join(timeout=2.0)

    def _background_traffic_loop(self) -> None:
        """Emit realistic benign background traffic in simulation mode."""
        clients = ["172.28.0.41", "172.28.0.42", "172.28.0.43", "172.28.0.44"]
        victim = settings.victim_ip
        seq = 1
        while not self._stop_event.is_set():
            src = random.choice(clients)
            choice = random.random()
            if choice < 0.55:
                pkt = (
                    Ether(src="02:42:ac:1c:00:29", dst="02:42:ac:1c:00:14")
                    / IP(src=src, dst=victim)
                    / TCP(sport=40000 + (seq % 1000), dport=443, flags="PA", seq=seq)
                    / Raw(load=b"GET /api/health HTTP/1.1\r\n")
                )
            elif choice < 0.80:
                pkt = (
                    Ether(src="02:42:ac:1c:00:29", dst="02:42:ac:1c:00:14")
                    / IP(src=src, dst="172.28.0.30")
                    / UDP(sport=50000 + (seq % 1000), dport=53)
                    / DNS(id=seq & 0xFFFF, qr=0, qd=DNSQR(qname="api.netsentinel.local", qtype=1))
                )
            else:
                pkt = (
                    Ether(src="02:42:ac:1c:00:29", dst="02:42:ac:1c:00:14")
                    / IP(src=src, dst=victim)
                    / ICMP(type=8, code=0, id=1, seq=seq & 0xFFFF)
                )
            self.ingest_raw_packet(bytes(pkt))
            seq += 1
            time.sleep(0.05)

    def ingest_raw_packet(self, raw_bytes: bytes, timestamp: float | None = None) -> list[Alert]:
        """Parse raw Ethernet frame and run full detection + mitigation pipeline."""
        parsed = parse_packet(raw_bytes, timestamp=timestamp)
        return self.process_parsed_packet(parsed)

    def process_parsed_packet(self, pkt: ParsedPacket) -> list[Alert]:
        t0 = time.perf_counter()
        alerts: list[Alert] = []

        with self._lock:
            self.total_packets += 1
            self.total_bytes += pkt.raw_len
            self.protocol_counts[pkt.protocol_name] += 1
            self.packet_timestamps.append((pkt.timestamp, pkt.raw_len))
            if pkt.src_ip:
                self.talker_bytes[pkt.src_ip] += pkt.raw_len

            # Record compact trace row for live hero/console trace stream
            ts_str = datetime.fromtimestamp(pkt.timestamp, tz=timezone.utc).strftime("%H:%M:%S.%f")[:-3]
            src_str = f"{pkt.src_ip or pkt.ethernet.src_mac}:{pkt.src_port}" if pkt.src_port else (pkt.src_ip or pkt.ethernet.src_mac)
            dst_str = f"{pkt.dst_ip or pkt.ethernet.dst_mac}:{pkt.dst_port}" if pkt.dst_port else (pkt.dst_ip or pkt.ethernet.dst_mac)
            flags_str = " ".join(pkt.tcp.flag_names()) if pkt.tcp else (
                f"Q {pkt.dns.questions[0].qname}" if (pkt.dns and pkt.dns.questions) else (
                    f"op={pkt.arp.op}" if pkt.arp else f"len={pkt.raw_len}"
                )
            )
            self.trace_rows.appendleft({
                "time": ts_str,
                "proto": pkt.protocol_name,
                "src": src_str,
                "dst": dst_str,
                "flags": flags_str,
            })

            flow = self.flow_tracker.update(pkt)
            rule_alerts = self.rule_detector.evaluate(pkt, self.flow_tracker)
            alerts.extend(rule_alerts)

            if flow is not None and flow.packets % 15 == 0:
                ml_alert = self.ml_detector.evaluate_flow(flow)
                if ml_alert is not None:
                    alerts.append(ml_alert)

            for alert in alerts:
                alert_dict = alert.to_dict()
                self.alerts.appendleft(alert_dict)
                blocked_entry = self.mitigation.handle_alert(alert, now=pkt.timestamp)
                if blocked_entry is not None:
                    self.block_events.appendleft({"timestamp": pkt.timestamp, "ip": blocked_entry.ip})
                self._schedule_persist_alert(alert_dict, blocked_entry.to_dict() if blocked_entry else None)

            self.mitigation.purge_expired(now=pkt.timestamp)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.detection_latencies_ms.append(dt_ms)

        return alerts

    def _schedule_persist_alert(self, alert_dict: dict, blocked_dict: dict | None) -> None:
        if self._loop is None or self._loop.is_closed():
            return
        asyncio.run_coroutine_threadsafe(self.supabase.insert_alert(alert_dict), self._loop)
        if blocked_dict is not None:
            asyncio.run_coroutine_threadsafe(self.supabase.upsert_blocked_ip(blocked_dict), self._loop)

    def get_stats(self) -> dict:
        now = time.time()
        with self._lock:
            cutoff = now - 1.0
            while self.packet_timestamps and self.packet_timestamps[0][0] < now - 10.0:
                self.packet_timestamps.popleft()
            recent = [sz for ts, sz in self.packet_timestamps if ts >= cutoff]
            pps = len(recent)
            bps = sum(recent)
            top_talkers = [
                {"ip": ip, "bytes": b} for ip, b in self.talker_bytes.most_common(6)
            ]
            avg_lat = (
                sum(self.detection_latencies_ms) / len(self.detection_latencies_ms)
                if self.detection_latencies_ms
                else 0.0
            )
            return {
                "timestamp": now,
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "pps": pps,
                "bps": bps,
                "active_flows": len(self.flow_tracker.flows),
                "half_open_tcp": len(self.flow_tracker.half_open_connections()),
                "protocol_counts": dict(self.protocol_counts),
                "top_talkers": top_talkers,
                "blocked_count": len(self.mitigation.list_blocked()),
                "alerts_count": len(self.alerts),
                "firewall_backend": self.mitigation.backend.name,
                "avg_detection_latency_ms": round(avg_lat, 3),
            }

    def get_topology(self) -> dict:
        """Build 3D network topology graph (nodes + edges) from active flows & blocks."""
        with self._lock:
            blocked_set = {e.ip for e in self.mitigation.list_blocked()}
            recent_attackers = {
                a["source_ip"] for a in list(self.alerts)[:15]
            }
            nodes_map: dict[str, dict] = {}
            edges: list[dict] = []

            # Always include core nodes
            nodes_map[settings.victim_ip] = {
                "id": settings.victim_ip,
                "label": "Victim Server",
                "role": "victim",
                "blocked": False,
                "attacking": False,
            }
            nodes_map["172.28.0.30"] = {
                "id": "172.28.0.30",
                "label": "NetSentinel Engine",
                "role": "sentinel",
                "blocked": False,
                "attacking": False,
            }

            for flow in self.flow_tracker.active_flows(limit=40):
                for ip in (flow.key.src_ip, flow.key.dst_ip):
                    if ip not in nodes_map:
                        role = "attacker" if ip in recent_attackers else "client"
                        nodes_map[ip] = {
                            "id": ip,
                            "label": ip,
                            "role": role,
                            "blocked": ip in blocked_set,
                            "attacking": ip in recent_attackers,
                        }
                edges.append(
                    {
                        "source": flow.key.src_ip,
                        "target": flow.key.dst_ip,
                        "protocol": flow.key.protocol,
                        "packets": flow.packets,
                        "malicious": flow.key.src_ip in recent_attackers,
                    }
                )

            return {
                "nodes": list(nodes_map.values()),
                "edges": edges,
            }

    async def launch_attack(
        self, attack_type: str, target_ip: str, duration_sec: float = 3.0, triggered_by: str | None = None
    ) -> dict:
        """Trigger attack in attacker container AND/OR inject local simulation frames."""
        await self.supabase.insert_attack_run(attack_type, target_ip, duration_sec, triggered_by)

        # Try calling the attacker container if running in Docker
        remote_ok = False
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.post(
                    f"{settings.attacker_url}/attack",
                    json={
                        "attack_type": attack_type,
                        "target_ip": target_ip,
                        "duration_sec": duration_sec,
                    },
                )
                remote_ok = resp.status_code == 200
        except Exception:
            remote_ok = False

        # In simulation mode (or when running locally without Docker), inject Scapy frames
        if settings.simulation_mode or not remote_ok:
            threading.Thread(
                target=self._inject_simulated_attack,
                args=(attack_type, target_ip),
                daemon=True,
            ).start()

        return {
            "status": "launched",
            "attack_type": attack_type,
            "target_ip": target_ip,
            "remote_container": remote_ok,
        }

    def _inject_simulated_attack(self, attack_type: str, target_ip: str) -> None:
        src_ip = "172.28.0.10"
        src_mac = "02:42:ac:1c:00:0a"
        dst_mac = "02:42:ac:1c:00:14"
        frames: list[bytes] = []

        if attack_type == "syn_flood":
            for i in range(90):
                frames.append(
                    bytes(
                        Ether(src=src_mac, dst=dst_mac)
                        / IP(src=src_ip, dst=target_ip)
                        / TCP(sport=30000 + i, dport=80, flags="S")
                    )
                )
        elif attack_type == "port_scan":
            for port in range(20, 55):
                frames.append(
                    bytes(
                        Ether(src=src_mac, dst=dst_mac)
                        / IP(src=src_ip, dst=target_ip)
                        / TCP(sport=54321, dport=port, flags="S")
                    )
                )
        elif attack_type == "icmp_flood":
            for i in range(130):
                frames.append(
                    bytes(
                        Ether(src=src_mac, dst=dst_mac)
                        / IP(src=src_ip, dst=target_ip)
                        / ICMP(type=8, code=0, id=0x1337, seq=i)
                    )
                )
        elif attack_type == "udp_flood":
            for i in range(180):
                frames.append(
                    bytes(
                        Ether(src=src_mac, dst=dst_mac)
                        / IP(src=src_ip, dst=target_ip)
                        / UDP(sport=40000 + (i % 500), dport=9000)
                        / Raw(load=b"U" * 200)
                    )
                )
        elif attack_type == "arp_spoofing":
            frames.append(
                bytes(
                    Ether(src="02:42:ac:1c:00:19", dst=dst_mac)
                    / ARP(op=2, hwsrc="02:42:ac:1c:00:19", psrc="172.28.0.25", pdst=target_ip)
                )
            )
            for _ in range(4):
                frames.append(
                    bytes(
                        Ether(src=src_mac, dst=dst_mac)
                        / ARP(op=2, hwsrc=src_mac, psrc="172.28.0.25", pdst=target_ip)
                    )
                )
        elif attack_type == "dns_amplification":
            for i in range(8):
                frames.append(
                    bytes(
                        Ether(src=dst_mac, dst=src_mac)
                        / IP(src=target_ip, dst=src_ip)
                        / UDP(sport=51000 + i, dport=53)
                        / DNS(id=0x2000 + i, qr=0, qd=DNSQR(qname="isc.org", qtype=255))
                    )
                )
                frames.append(
                    bytes(
                        Ether(src=src_mac, dst=dst_mac)
                        / IP(src=src_ip, dst=target_ip)
                        / UDP(sport=53, dport=51000 + i)
                        / DNS(
                            id=0x2000 + i,
                            qr=1,
                            qd=DNSQR(qname="isc.org", qtype=255),
                            an=DNSRR(rrname="isc.org", type="TXT", rdata="Z" * 600),
                        )
                    )
                )

        for raw in frames:
            self.ingest_raw_packet(raw)
            time.sleep(0.004)

    def get_benchmarks(self) -> dict:
        replay_path = self.artifacts_dir / "replay_benchmarks.json"
        replay_data = json.loads(replay_path.read_text()) if replay_path.exists() else {}
        return {
            "xdp": run_benchmark(),
            "replay": replay_data,
        }
