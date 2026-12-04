"""Unit tests for 5-tuple flow tracking and TCP state machine."""

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from netsentinel.flow import FlowKey, FlowTracker, TCPState
from netsentinel.parsers import parse_packet


def _make_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, flags: str, ts: float, payload: bytes = b""):
    pkt = Ether() / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags=flags)
    if payload:
        pkt = pkt / Raw(payload)
    return parse_packet(bytes(pkt), timestamp=ts)


def test_tcp_handshake_and_teardown_state_machine():
    tracker = FlowTracker()
    c_ip, s_ip = "10.0.0.1", "10.0.0.2"
    c_port, s_port = 50000, 80

    # 1. SYN
    f1 = tracker.update(_make_tcp(c_ip, s_ip, c_port, s_port, "S", 1.0))
    assert f1 is not None
    assert f1.tcp_state == TCPState.SYN_SENT
    assert len(tracker.half_open_connections()) == 1

    # 2. SYN-ACK
    f2 = tracker.update(_make_tcp(s_ip, c_ip, s_port, c_port, "SA", 1.01))
    assert f2 is not None
    assert f2.tcp_state == TCPState.SYN_RECEIVED
    assert len(tracker.half_open_connections()) == 1

    # 3. ACK -> ESTABLISHED
    f3 = tracker.update(_make_tcp(c_ip, s_ip, c_port, s_port, "A", 1.02))
    assert f3 is not None
    assert f3.tcp_state == TCPState.ESTABLISHED
    assert len(tracker.half_open_connections()) == 0

    # 4. Data + FIN/ACK
    tracker.update(_make_tcp(c_ip, s_ip, c_port, s_port, "PA", 1.10, b"hello"))
    f4 = tracker.update(_make_tcp(c_ip, s_ip, c_port, s_port, "FA", 1.20))
    assert f4 is not None
    assert f4.tcp_state == TCPState.FIN_WAIT

    f5 = tracker.update(_make_tcp(s_ip, c_ip, s_port, c_port, "FA", 1.25))
    assert f5 is not None
    assert f5.tcp_state == TCPState.CLOSED

    # Verify per-flow features on client->server 5-tuple
    c_flow = tracker.flows[FlowKey(c_ip, c_port, s_ip, s_port, "TCP")]
    assert c_flow.packets == 4
    assert c_flow.syn_count == 1
    assert c_flow.ack_count == 3
    assert c_flow.fin_count == 1
    assert c_flow.psh_count == 1
    assert abs(c_flow.duration - 0.20) < 1e-6
    assert len(c_flow.inter_arrival_times) == 3
    assert len(c_flow.to_feature_vector()) == 18


def test_tcp_reset_state():
    tracker = FlowTracker()
    tracker.update(_make_tcp("10.0.0.1", "10.0.0.2", 12345, 22, "S", 2.0))
    f = tracker.update(_make_tcp("10.0.0.2", "10.0.0.1", 22, 12345, "RA", 2.005))
    assert f is not None
    assert f.tcp_state == TCPState.RESET
    assert len(tracker.half_open_connections()) == 0
