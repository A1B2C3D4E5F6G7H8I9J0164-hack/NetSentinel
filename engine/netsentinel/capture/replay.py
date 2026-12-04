"""PCAP replay mode: streams recorded .pcap files through the real detection pipeline."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path

from scapy.all import (  # type: ignore
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
    rdpcap,
    wrpcap,
)
from scapy.error import Scapy_Exception

logger = logging.getLogger(__name__)

PCAP_NAMES = [
    "benign.pcap",
    "syn_flood.pcap",
    "port_scan.pcap",
    "icmp_flood.pcap",
    "udp_flood.pcap",
    "arp_spoofing.pcap",
    "dns_amplification.pcap",
]


def ensure_sample_pcaps(pcap_dir: str | Path) -> Path:
    """Generate deterministic .pcap files for benign traffic and all 6 attacks if missing."""
    out = Path(pcap_dir)
    out.mkdir(parents=True, exist_ok=True)
    src_mac = "02:42:ac:1c:00:0a"
    dst_mac = "02:42:ac:1c:00:14"
    atk_ip = "172.28.0.10"
    vic_ip = "172.28.0.20"

    if not (out / "benign.pcap").exists():
        pkts = []
        for i in range(40):
            pkts.append(
                Ether(src="02:42:ac:1c:00:29", dst=dst_mac)
                / IP(src=f"172.28.0.{41 + (i % 4)}", dst=vic_ip)
                / TCP(sport=42000 + i, dport=443, flags="PA", seq=100 + i)
                / Raw(load=b"GET /health HTTP/1.1\r\n")
            )
            pkts.append(
                Ether(src="02:42:ac:1c:00:29", dst=dst_mac)
                / IP(src=f"172.28.0.{41 + (i % 4)}", dst="172.28.0.30")
                / UDP(sport=53000 + i, dport=53)
                / DNS(id=0x100 + i, qr=0, qd=DNSQR(qname="api.local", qtype=1))
            )
        wrpcap(str(out / "benign.pcap"), pkts)

    if not (out / "syn_flood.pcap").exists():
        pkts = [
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=atk_ip, dst=vic_ip)
            / TCP(sport=30000 + i, dport=80, flags="S", seq=1000 + i)
            for i in range(80)
        ]
        wrpcap(str(out / "syn_flood.pcap"), pkts)

    if not (out / "port_scan.pcap").exists():
        pkts = [
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=atk_ip, dst=vic_ip)
            / TCP(sport=54321, dport=port, flags="S")
            for port in range(20, 55)
        ]
        wrpcap(str(out / "port_scan.pcap"), pkts)

    if not (out / "icmp_flood.pcap").exists():
        pkts = [
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=atk_ip, dst=vic_ip)
            / ICMP(type=8, code=0, id=0x1337, seq=i)
            for i in range(120)
        ]
        wrpcap(str(out / "icmp_flood.pcap"), pkts)

    if not (out / "udp_flood.pcap").exists():
        pkts = [
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=atk_ip, dst=vic_ip)
            / UDP(sport=40000 + i, dport=9000)
            / Raw(load=b"U" * 180)
            for i in range(170)
        ]
        wrpcap(str(out / "udp_flood.pcap"), pkts)

    if not (out / "arp_spoofing.pcap").exists():
        pkts = [
            Ether(src="02:42:ac:1c:00:19", dst=dst_mac)
            / ARP(op=2, hwsrc="02:42:ac:1c:00:19", psrc="172.28.0.25", pdst=vic_ip)
        ] + [
            Ether(src=src_mac, dst=dst_mac)
            / ARP(op=2, hwsrc=src_mac, psrc="172.28.0.25", pdst=vic_ip)
            for _ in range(4)
        ]
        wrpcap(str(out / "arp_spoofing.pcap"), pkts)

    if not (out / "dns_amplification.pcap").exists():
        pkts = []
        for i in range(8):
            pkts.append(
                Ether(src=dst_mac, dst=src_mac)
                / IP(src=vic_ip, dst=atk_ip)
                / UDP(sport=51000 + i, dport=53)
                / DNS(id=0x2000 + i, qr=0, qd=DNSQR(qname="isc.org", qtype=255))
            )
            pkts.append(
                Ether(src=src_mac, dst=dst_mac)
                / IP(src=atk_ip, dst=vic_ip)
                / UDP(sport=53, dport=51000 + i)
                / DNS(
                    id=0x2000 + i,
                    qr=1,
                    qd=DNSQR(qname="isc.org", qtype=255),
                    an=DNSRR(rrname="isc.org", type="TXT", rdata="Z" * 600),
                )
            )
        wrpcap(str(out / "dns_amplification.pcap"), pkts)

    return out


class PcapReplayer:
    """Continuously streams recorded .pcap files at paced real-time speed."""

    def __init__(
        self,
        pcap_dir: str | Path,
        on_raw_packet: Callable[[bytes], object],
        pace_sec: float = 0.04,
    ) -> None:
        self.pcap_dir = ensure_sample_pcaps(pcap_dir)
        self.on_raw_packet = on_raw_packet
        self.pace_sec = pace_sec
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="PcapReplayer", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        idx = 0
        while not self._stop_event.is_set():
            fname = PCAP_NAMES[idx % len(PCAP_NAMES)]
            idx += 1
            fpath = self.pcap_dir / fname
            try:
                pkts = rdpcap(str(fpath))
            except (OSError, EOFError, Scapy_Exception) as exc:
                logger.warning("Failed reading %s: %s", fpath, exc)
                time.sleep(1.0)
                continue

            is_attack = fname != "benign.pcap"
            delay = 0.005 if is_attack else self.pace_sec
            for pkt in pkts:
                if self._stop_event.is_set():
                    break
                self.on_raw_packet(bytes(pkt))
                time.sleep(delay)
            time.sleep(0.6)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def benchmark_replay_pcaps(pcap_dir: str | Path, out_file: str | Path) -> dict:
    """Measure per-attack detection latency & time-to-block from real .pcap replay."""
    from netsentinel.detection import RuleDetector
    from netsentinel.flow import FlowTracker
    from netsentinel.mitigation import DryRunBackend, MitigationManager
    from netsentinel.parsers import parse_packet

    pdir = ensure_sample_pcaps(pcap_dir)
    results: list[dict] = []

    for fname in PCAP_NAMES:
        if fname == "benign.pcap":
            continue
        attack_name = fname.replace(".pcap", "")
        tracker = FlowTracker()
        detector = RuleDetector()
        mitigation = MitigationManager(backend=DryRunBackend())
        pkts = rdpcap(str(pdir / fname))

        t0 = time.perf_counter()
        detect_ms: float | None = None
        block_ms: float | None = None

        for pkt in pkts:
            parsed = parse_packet(bytes(pkt))
            tracker.update(parsed)
            alerts = detector.evaluate(parsed, tracker)
            for alert in alerts:
                if alert.attack_type.value == attack_name and detect_ms is None:
                    detect_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                entry = mitigation.handle_alert(alert)
                if entry is not None and block_ms is None:
                    block_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        results.append(
            {
                "attack_type": attack_name,
                "packets_replayed": len(pkts),
                "detection_latency_ms": detect_ms,
                "time_to_block_ms": block_ms,
            }
        )

    payload = {"mode": "pcap_replay", "attacks": results, "measured_at": time.time()}
    Path(out_file).parent.mkdir(parents=True, exist_ok=True)
    Path(out_file).write_text(json.dumps(payload, indent=2))
    return payload
