"""5-tuple flow tracking with per-flow statistical features."""

import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import NamedTuple

from netsentinel.parsers.packet import ParsedPacket

from .tcp_state import TCPConnectionStateMachine, TCPState


class FlowKey(NamedTuple):
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str


def canonical_conn_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
) -> tuple[str, int, str, int, str]:
    """Bidirectional canonical key for pairing client/server TCP state."""
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a <= b:
        return (src_ip, src_port, dst_ip, dst_port, protocol)
    return (dst_ip, dst_port, src_ip, src_port, protocol)


@dataclass(slots=True)
class FlowRecord:
    key: FlowKey
    start_time: float
    last_time: float
    packets: int = 0
    bytes: int = 0
    bwd_packets: int = 0
    bwd_bytes: int = 0
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    inter_arrival_times: deque[float] = field(default_factory=lambda: deque(maxlen=256))
    packet_sizes: deque[int] = field(default_factory=lambda: deque(maxlen=256))
    bwd_packet_sizes: deque[int] = field(default_factory=lambda: deque(maxlen=256))
    tcp_state: TCPState | None = None

    @property
    def duration(self) -> float:
        return max(0.0, self.last_time - self.start_time)

    @property
    def iat_mean(self) -> float:
        if not self.inter_arrival_times:
            return 0.0
        return sum(self.inter_arrival_times) / len(self.inter_arrival_times)

    @property
    def iat_std(self) -> float:
        n = len(self.inter_arrival_times)
        if n < 2:
            return 0.0
        mean = self.iat_mean
        var = sum((x - mean) ** 2 for x in self.inter_arrival_times) / n
        return math.sqrt(var)

    @property
    def iat_min(self) -> float:
        return min(self.inter_arrival_times) if self.inter_arrival_times else 0.0

    @property
    def iat_max(self) -> float:
        return max(self.inter_arrival_times) if self.inter_arrival_times else 0.0

    @property
    def pkt_len_mean(self) -> float:
        if not self.packet_sizes:
            return 0.0
        return sum(self.packet_sizes) / len(self.packet_sizes)

    @property
    def pkt_len_std(self) -> float:
        n = len(self.packet_sizes)
        if n < 2:
            return 0.0
        mean = self.pkt_len_mean
        var = sum((x - mean) ** 2 for x in self.packet_sizes) / n
        return math.sqrt(var)

    @property
    def pps(self) -> float:
        dur = self.duration
        if dur <= 0.0:
            return float(self.packets)
        return self.packets / dur

    @property
    def bps(self) -> float:
        dur = self.duration
        if dur <= 0.0:
            return float(self.bytes)
        return self.bytes / dur

    @property
    def bwd_pkt_len_mean(self) -> float:
        if not self.bwd_packet_sizes:
            return 0.0
        return sum(self.bwd_packet_sizes) / len(self.bwd_packet_sizes)

    @property
    def avg_pkt_size(self) -> float:
        total_pkts = self.packets + self.bwd_packets
        if total_pkts == 0:
            return 0.0
        return (self.bytes + self.bwd_bytes) / total_pkts

    def to_feature_vector(self) -> list[float]:
        """Return 18-element CIC-IDS2017-aligned bidirectional flow feature vector."""
        dur_us = self.duration * 1e6
        iat_mean_us = self.iat_mean * 1e6
        iat_std_us = self.iat_std * 1e6
        return [
            dur_us,
            float(self.packets),
            float(self.bwd_packets),
            float(self.bytes),
            float(self.bwd_bytes),
            self.pkt_len_mean,
            self.pkt_len_std,
            self.bwd_pkt_len_mean,
            self.pps,
            self.bps,
            iat_mean_us,
            iat_std_us,
            float(self.syn_count),
            float(self.ack_count),
            float(self.fin_count),
            float(self.rst_count),
            float(self.psh_count),
            self.avg_pkt_size,
        ]

    def to_dict(self) -> dict:
        return {
            "src_ip": self.key.src_ip,
            "src_port": self.key.src_port,
            "dst_ip": self.key.dst_ip,
            "dst_port": self.key.dst_port,
            "protocol": self.key.protocol,
            "packets": self.packets,
            "bytes": self.bytes,
            "duration": round(self.duration, 4),
            "iat_mean": round(self.iat_mean, 6),
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "fin_count": self.fin_count,
            "rst_count": self.rst_count,
            "tcp_state": self.tcp_state.value if self.tcp_state else None,
        }


class FlowTracker:
    """Tracks active 5-tuple flows and TCP connection state machines."""

    def __init__(self, flow_timeout: float = 60.0, max_flows: int = 10000) -> None:
        self.flow_timeout = flow_timeout
        self.max_flows = max_flows
        self.flows: dict[FlowKey, FlowRecord] = {}
        self.tcp_connections: dict[tuple[str, int, str, int, str], TCPConnectionStateMachine] = {}

    def update(self, pkt: ParsedPacket) -> FlowRecord | None:
        """Ingest a ParsedPacket and update its flow + TCP state machine."""
        if pkt.ipv4 is None:
            return None

        src_ip = pkt.ipv4.src_ip
        dst_ip = pkt.ipv4.dst_ip
        src_port = pkt.src_port or 0
        dst_port = pkt.dst_port or 0
        proto = pkt.protocol_name

        key = FlowKey(src_ip, src_port, dst_ip, dst_port, proto)
        flow = self.flows.get(key)
        ts = pkt.timestamp

        if flow is None:
            if len(self.flows) >= self.max_flows:
                self.evict_expired(ts)
            flow = FlowRecord(key=key, start_time=ts, last_time=ts)
            self.flows[key] = flow
        else:
            iat = max(0.0, ts - flow.last_time)
            flow.inter_arrival_times.append(iat)
            flow.last_time = ts

        flow.packets += 1
        flow.bytes += pkt.raw_len
        flow.packet_sizes.append(pkt.raw_len)

        # Also update reverse flow's backward counters if it exists
        rev_key = FlowKey(dst_ip, dst_port, src_ip, src_port, proto)
        rev_flow = self.flows.get(rev_key)
        if rev_flow is not None:
            rev_flow.bwd_packets += 1
            rev_flow.bwd_bytes += pkt.raw_len
            rev_flow.bwd_packet_sizes.append(pkt.raw_len)

        if pkt.tcp is not None:
            if pkt.tcp.syn:
                flow.syn_count += 1
            if pkt.tcp.ack_flag:
                flow.ack_count += 1
            if pkt.tcp.fin:
                flow.fin_count += 1
            if pkt.tcp.rst:
                flow.rst_count += 1
            if pkt.tcp.psh:
                flow.psh_count += 1
            if pkt.tcp.urg:
                flow.urg_count += 1

            ckey = canonical_conn_key(src_ip, src_port, dst_ip, dst_port, "TCP")
            conn = self.tcp_connections.get(ckey)
            if conn is None:
                conn = TCPConnectionStateMachine(
                    initiator_ip=src_ip,
                    initiator_port=src_port,
                    responder_ip=dst_ip,
                    responder_port=dst_port,
                    created_at=ts,
                    last_updated=ts,
                )
                self.tcp_connections[ckey] = conn
            flow.tcp_state = conn.update(src_ip, pkt.tcp, ts)

        return flow

    def half_open_connections(self) -> list[TCPConnectionStateMachine]:
        """Return all TCP connections currently in SYN_SENT or SYN_RECEIVED."""
        return [c for c in self.tcp_connections.values() if c.is_half_open]

    def evict_expired(self, now: float | None = None) -> int:
        """Remove flows and TCP connections idle beyond flow_timeout."""
        ts = now if now is not None else time.time()
        expired_flows = [
            k for k, v in self.flows.items() if (ts - v.last_time) > self.flow_timeout
        ]
        for flow_key in expired_flows:
            del self.flows[flow_key]

        expired_conns = [
            k
            for k, v in self.tcp_connections.items()
            if (ts - v.last_updated) > self.flow_timeout
        ]
        for conn_key in expired_conns:
            del self.tcp_connections[conn_key]

        return len(expired_flows)

    def active_flows(self, limit: int = 100) -> list[FlowRecord]:
        return sorted(self.flows.values(), key=lambda f: f.last_time, reverse=True)[:limit]
