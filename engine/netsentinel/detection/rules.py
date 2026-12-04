"""Rule-based intrusion and DDoS detectors."""

import time
from collections import defaultdict, deque

from netsentinel.config import settings
from netsentinel.flow.tracker import FlowTracker
from netsentinel.parsers.packet import ParsedPacket

from .models import Alert, AttackType, Severity


class RuleDetector:
    """Sliding-window protocol-level rule detector for 6 attack types."""

    def __init__(
        self,
        syn_threshold: int = settings.syn_flood_threshold,
        syn_window: float = settings.syn_flood_window_sec,
        scan_threshold: int = settings.port_scan_threshold,
        scan_window: float = settings.port_scan_window_sec,
        icmp_threshold: int = settings.icmp_flood_threshold,
        icmp_window: float = settings.icmp_flood_window_sec,
        udp_threshold: int = settings.udp_flood_threshold,
        udp_window: float = settings.udp_flood_window_sec,
        dns_min_bytes: int = settings.dns_amp_min_response_bytes,
        dns_ratio: float = settings.dns_amp_ratio_threshold,
        cooldown_sec: float = 10.0,
    ) -> None:
        self.syn_threshold = syn_threshold
        self.syn_window = syn_window
        self.scan_threshold = scan_threshold
        self.scan_window = scan_window
        self.icmp_threshold = icmp_threshold
        self.icmp_window = icmp_window
        self.udp_threshold = udp_threshold
        self.udp_window = udp_window
        self.dns_min_bytes = dns_min_bytes
        self.dns_ratio = dns_ratio
        self.cooldown_sec = cooldown_sec

        # Sliding windows keyed by (src_ip, dst_ip)
        self._syn_events: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._scan_events: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._icmp_events: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._udp_events: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._dns_resp_events: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._dns_query_sizes: dict[tuple[str, int], int] = {}

        # IP -> MAC table for ARP spoofing detection
        self._arp_table: dict[str, str] = {}

        # Cooldown tracker: (attack_type, src_ip, dst_ip) -> last_alert_ts
        self._last_alert: dict[tuple[str, str, str], float] = {}

    def _in_cooldown(self, attack_type: AttackType, src: str, dst: str, now: float) -> bool:
        key = (attack_type.value, src, dst)
        last = self._last_alert.get(key)
        if last is not None and (now - last) < self.cooldown_sec:
            return True
        self._last_alert[key] = now
        return False

    @staticmethod
    def _prune_ts(dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] < cutoff:
            dq.popleft()

    @staticmethod
    def _prune_pairs(dq: deque[tuple[float, int]], cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def evaluate(
        self, pkt: ParsedPacket, flow_tracker: FlowTracker | None = None
    ) -> list[Alert]:
        """Evaluate a parsed packet against all detection rules."""
        alerts: list[Alert] = []
        now = pkt.timestamp or time.time()

        # 1. ARP Spoofing
        if pkt.arp is not None:
            arp = pkt.arp
            prev_mac = self._arp_table.get(arp.spa)
            if prev_mac is None:
                if arp.sha != "00:00:00:00:00:00" and arp.spa != "0.0.0.0":
                    self._arp_table[arp.spa] = arp.sha
            elif (
                prev_mac != arp.sha
                and arp.sha != "00:00:00:00:00:00"
                and not self._in_cooldown(AttackType.ARP_SPOOFING, arp.sha, arp.spa, now)
            ):
                alerts.append(
                        Alert(
                            attack_type=AttackType.ARP_SPOOFING,
                            source_ip=arp.spa,
                            target_ip=arp.tpa,
                            severity=Severity.CRITICAL,
                            confidence=0.98,
                            detector="rule",
                            timestamp=now,
                            explanation=(
                                f"ARP spoofing detected for IP {arp.spa}: MAC address changed "
                                f"from {prev_mac} to {arp.sha} (op={arp.op})."
                            ),
                            evidence={
                                "ip": arp.spa,
                                "previous_mac": prev_mac,
                                "new_mac": arp.sha,
                                "arp_op": arp.op,
                            },
                        )
                    )
            return alerts

        if pkt.ipv4 is None:
            return alerts

        src = pkt.ipv4.src_ip
        dst = pkt.ipv4.dst_ip
        pair = (src, dst)

        # 2. TCP rules: SYN flood + Port scan
        if pkt.tcp is not None:
            tcp = pkt.tcp
            if tcp.syn and not tcp.ack_flag:
                dq = self._syn_events[pair]
                dq.append(now)
                self._prune_ts(dq, now - self.syn_window)
                if len(dq) >= self.syn_threshold and not self._in_cooldown(
                    AttackType.SYN_FLOOD, src, dst, now
                ):
                    half_open = (
                        len(flow_tracker.half_open_connections()) if flow_tracker else 0
                    )
                    rate = len(dq) / max(self.syn_window, 0.1)
                    alerts.append(
                            Alert(
                                attack_type=AttackType.SYN_FLOOD,
                                source_ip=src,
                                target_ip=dst,
                                severity=Severity.CRITICAL,
                                confidence=min(0.99, 0.80 + (len(dq) / (self.syn_threshold * 5))),
                                detector="rule",
                                timestamp=now,
                                explanation=(
                                    f"SYN flood from {src} targeting {dst}: {len(dq)} SYN packets "
                                    f"observed in {self.syn_window:.1f}s ({rate:.1f} SYN/s), "
                                    f"{half_open} half-open TCP connections."
                                ),
                                evidence={
                                    "syn_count": len(dq),
                                    "window_sec": self.syn_window,
                                    "syn_rate_pps": round(rate, 2),
                                    "half_open_connections": half_open,
                                    "dst_port": tcp.dst_port,
                                },
                            )
                        )

            # Port scan: track distinct destination ports contacted by src -> dst
            scan_dq = self._scan_events[pair]
            scan_dq.append((now, tcp.dst_port))
            self._prune_pairs(scan_dq, now - self.scan_window)
            distinct_ports = {p for _, p in scan_dq}
            if len(distinct_ports) >= self.scan_threshold and not self._in_cooldown(
                AttackType.PORT_SCAN, src, dst, now
            ):
                sample_ports = sorted(distinct_ports)[:10]
                alerts.append(
                        Alert(
                            attack_type=AttackType.PORT_SCAN,
                            source_ip=src,
                            target_ip=dst,
                            severity=Severity.HIGH,
                            confidence=min(0.97, 0.78 + len(distinct_ports) / 100.0),
                            detector="rule",
                            timestamp=now,
                            explanation=(
                                f"Port scan from {src} against {dst}: probed {len(distinct_ports)} "
                                f"distinct TCP ports in {self.scan_window:.1f}s "
                                f"(sample: {sample_ports})."
                            ),
                            evidence={
                                "distinct_ports": len(distinct_ports),
                                "window_sec": self.scan_window,
                                "sample_ports": sample_ports,
                            },
                        )
                    )

        # 3. ICMP flood
        if pkt.icmp is not None:
            dq = self._icmp_events[pair]
            dq.append(now)
            self._prune_ts(dq, now - self.icmp_window)
            if len(dq) >= self.icmp_threshold and not self._in_cooldown(
                AttackType.ICMP_FLOOD, src, dst, now
            ):
                rate = len(dq) / max(self.icmp_window, 0.1)
                alerts.append(
                        Alert(
                            attack_type=AttackType.ICMP_FLOOD,
                            source_ip=src,
                            target_ip=dst,
                            severity=Severity.HIGH,
                            confidence=0.93,
                            detector="rule",
                            timestamp=now,
                            explanation=(
                                f"ICMP flood from {src} to {dst}: {len(dq)} ICMP packets "
                                f"in {self.icmp_window:.1f}s ({rate:.1f} pkt/s)."
                            ),
                            evidence={
                                "icmp_count": len(dq),
                                "window_sec": self.icmp_window,
                                "icmp_rate_pps": round(rate, 2),
                                "icmp_type": pkt.icmp.type,
                            },
                        )
                    )

        # 4. UDP flood & 5. DNS amplification
        if pkt.udp is not None:
            dq = self._udp_events[pair]
            dq.append(now)
            self._prune_ts(dq, now - self.udp_window)
            if len(dq) >= self.udp_threshold and not self._in_cooldown(
                AttackType.UDP_FLOOD, src, dst, now
            ):
                rate = len(dq) / max(self.udp_window, 0.1)
                alerts.append(
                        Alert(
                            attack_type=AttackType.UDP_FLOOD,
                            source_ip=src,
                            target_ip=dst,
                            severity=Severity.HIGH,
                            confidence=0.92,
                            detector="rule",
                            timestamp=now,
                            explanation=(
                                f"UDP flood from {src} to {dst}:{pkt.udp.dst_port}: "
                                f"{len(dq)} UDP datagrams in {self.udp_window:.1f}s ({rate:.1f} pkt/s)."
                            ),
                            evidence={
                                "udp_count": len(dq),
                                "window_sec": self.udp_window,
                                "udp_rate_pps": round(rate, 2),
                                "dst_port": pkt.udp.dst_port,
                            },
                        )
                    )

            if pkt.dns is not None:
                if not pkt.dns.is_response:
                    self._dns_query_sizes[(src, pkt.dns.tx_id)] = pkt.raw_len
                else:
                    q_size = self._dns_query_sizes.pop((dst, pkt.dns.tx_id), 64)
                    amp_ratio = pkt.raw_len / max(q_size, 1)
                    if pkt.raw_len >= self.dns_min_bytes or amp_ratio >= self.dns_ratio:
                        resp_dq = self._dns_resp_events[pair]
                        resp_dq.append((now, pkt.raw_len))
                        self._prune_pairs(resp_dq, now - 5.0)
                        if (
                            len(resp_dq) >= 3 or amp_ratio >= self.dns_ratio * 2
                        ) and not self._in_cooldown(
                            AttackType.DNS_AMPLIFICATION, src, dst, now
                        ):
                            total_bytes = sum(sz for _, sz in resp_dq)
                            alerts.append(
                                    Alert(
                                        attack_type=AttackType.DNS_AMPLIFICATION,
                                        source_ip=src,
                                        target_ip=dst,
                                        severity=Severity.CRITICAL,
                                        confidence=0.94,
                                        detector="rule",
                                        timestamp=now,
                                        explanation=(
                                            f"DNS amplification detected from {src} to {dst}: "
                                            f"{pkt.raw_len}-byte DNS response ({amp_ratio:.1f}x query size, "
                                            f"{len(resp_dq)} large responses / {total_bytes} bytes in 5s)."
                                        ),
                                        evidence={
                                            "response_bytes": pkt.raw_len,
                                            "query_bytes": q_size,
                                            "amplification_ratio": round(amp_ratio, 2),
                                            "burst_count": len(resp_dq),
                                        },
                                    )
                                )

        return alerts
