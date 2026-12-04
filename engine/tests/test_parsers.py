"""Unit tests verifying custom raw-byte parsers against Scapy."""

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw

from netsentinel.parsers import (
    parse_arp,
    parse_dns,
    parse_ethernet,
    parse_icmp,
    parse_ipv4,
    parse_packet,
    parse_tcp,
    parse_udp,
)


def test_ethernet_matches_scapy():
    frame = Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66", type=0x0800) / Raw(b"hello")
    raw = bytes(frame)
    eth, payload = parse_ethernet(raw)

    assert eth.src_mac == frame[Ether].src
    assert eth.dst_mac == frame[Ether].dst
    assert eth.ethertype == frame[Ether].type
    assert eth.vlan_id is None
    assert payload == b"hello"


def test_ethernet_vlan_matches_scapy():
    frame = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / Dot1Q(vlan=42)
        / IP(src="10.0.0.1", dst="10.0.0.2")
    )
    raw = bytes(frame)
    eth, payload = parse_ethernet(raw)

    assert eth.vlan_id == 42
    assert eth.ethertype == 0x0800
    ip_hdr, _ = parse_ipv4(payload)
    assert ip_hdr.src_ip == "10.0.0.1"
    assert ip_hdr.dst_ip == "10.0.0.2"


def test_arp_matches_scapy():
    frame = Ether(src="de:ad:be:ef:00:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        hwsrc="de:ad:be:ef:00:01",
        psrc="192.168.1.50",
        hwdst="aa:bb:cc:dd:ee:ff",
        pdst="192.168.1.1",
    )
    parsed = parse_packet(bytes(frame))

    assert parsed.protocol_name == "ARP"
    assert parsed.arp is not None
    assert parsed.arp.op == frame[ARP].op
    assert parsed.arp.sha == frame[ARP].hwsrc
    assert parsed.arp.spa == frame[ARP].psrc
    assert parsed.arp.tha == frame[ARP].hwdst
    assert parsed.arp.tpa == frame[ARP].pdst

    arp_only = parse_arp(bytes(frame[ARP]))
    assert arp_only == parsed.arp


def test_ipv4_and_tcp_match_scapy():
    frame = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src="172.20.0.10", dst="172.20.0.20", ttl=48, id=1337, flags="DF")
        / TCP(sport=54321, dport=443, seq=1000, ack=2000, flags="PA", window=65535)
        / Raw(b"GET / HTTP/1.1\r\n")
    )
    parsed = parse_packet(bytes(frame))

    assert parsed.protocol_name == "TCP"
    assert parsed.ipv4 is not None
    assert parsed.ipv4.src_ip == frame[IP].src
    assert parsed.ipv4.dst_ip == frame[IP].dst
    assert parsed.ipv4.ttl == frame[IP].ttl
    assert parsed.ipv4.identification == frame[IP].id
    assert parsed.ipv4.protocol == 6

    assert parsed.tcp is not None
    assert parsed.tcp.src_port == frame[TCP].sport
    assert parsed.tcp.dst_port == frame[TCP].dport
    assert parsed.tcp.seq == frame[TCP].seq
    assert parsed.tcp.ack == frame[TCP].ack
    assert parsed.tcp.psh is True
    assert parsed.tcp.ack_flag is True
    assert parsed.tcp.syn is False
    assert parsed.tcp.window == frame[TCP].window
    assert parsed.payload == b"GET / HTTP/1.1\r\n"

    tcp_only, tcp_pl = parse_tcp(bytes(frame[TCP]))
    assert tcp_only == parsed.tcp
    assert tcp_pl == b"GET / HTTP/1.1\r\n"


def test_udp_and_icmp_match_scapy():
    udp_frame = (
        Ether()
        / IP(src="10.1.1.1", dst="10.1.1.2")
        / UDP(sport=40000, dport=9000)
        / Raw(b"ping-udp")
    )
    parsed_udp = parse_packet(bytes(udp_frame))
    assert parsed_udp.protocol_name == "UDP"
    assert parsed_udp.udp is not None
    assert parsed_udp.udp.src_port == udp_frame[UDP].sport
    assert parsed_udp.udp.dst_port == udp_frame[UDP].dport
    assert parsed_udp.payload == b"ping-udp"

    udp_only, udp_pl = parse_udp(bytes(udp_frame[UDP]))
    assert udp_only == parsed_udp.udp
    assert udp_pl == b"ping-udp"

    icmp_frame = (
        Ether()
        / IP(src="10.1.1.1", dst="10.1.1.2")
        / ICMP(type=8, code=0, id=0x1234, seq=7)
        / Raw(b"echo-data")
    )
    parsed_icmp = parse_packet(bytes(icmp_frame))
    assert parsed_icmp.protocol_name == "ICMP"
    assert parsed_icmp.icmp is not None
    assert parsed_icmp.icmp.type == icmp_frame[ICMP].type
    assert parsed_icmp.icmp.code == icmp_frame[ICMP].code
    assert parsed_icmp.icmp.identifier == icmp_frame[ICMP].id
    assert parsed_icmp.icmp.sequence == icmp_frame[ICMP].seq
    assert parsed_icmp.payload == b"echo-data"

    icmp_only, icmp_pl = parse_icmp(bytes(icmp_frame[ICMP]))
    assert icmp_only == parsed_icmp.icmp
    assert icmp_pl == b"echo-data"


def test_dns_query_and_response_with_compression_match_scapy():
    dns_resp = (
        Ether()
        / IP(src="8.8.8.8", dst="172.20.0.10")
        / UDP(sport=53, dport=53530)
        / DNS(
            id=0xABCD,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="api.netsentinel.local", qtype="A"),
            an=DNSRR(rrname="api.netsentinel.local", type="A", ttl=300, rdata="172.20.0.5"),
        )
    )
    parsed = parse_packet(bytes(dns_resp))
    assert parsed.protocol_name == "DNS"
    assert parsed.dns is not None
    assert parsed.dns.tx_id == 0xABCD
    assert parsed.dns.is_response is True
    assert parsed.dns.qdcount == 1
    assert parsed.dns.ancount == 1
    assert parsed.dns.questions[0].qname == "api.netsentinel.local"
    assert parsed.dns.answers[0].rdata == "172.20.0.5"
    assert parsed.dns.answers[0].ttl == 300

    dns_only = parse_dns(bytes(dns_resp[DNS]))
    assert dns_only.tx_id == parsed.dns.tx_id
    assert dns_only.answers[0].rdata == "172.20.0.5"
