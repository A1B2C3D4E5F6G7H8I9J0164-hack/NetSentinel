"""Unified packet parser dispatching from raw Ethernet bytes."""

import time
from dataclasses import dataclass

from .arp import ARPHeader, parse_arp
from .dns import DNSMessage, parse_dns
from .ethernet import ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader, parse_ethernet
from .icmp import ICMPHeader, parse_icmp
from .ipv4 import IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPv4Header, parse_ipv4
from .tcp import TCPHeader, parse_tcp
from .udp import UDPHeader, parse_udp


@dataclass(slots=True)
class ParsedPacket:
    timestamp: float
    raw_len: int
    ethernet: EthernetHeader
    arp: ARPHeader | None = None
    ipv4: IPv4Header | None = None
    tcp: TCPHeader | None = None
    udp: UDPHeader | None = None
    icmp: ICMPHeader | None = None
    dns: DNSMessage | None = None
    payload: bytes = b""
    protocol_name: str = "ETH"

    @property
    def src_ip(self) -> str | None:
        if self.ipv4 is not None:
            return self.ipv4.src_ip
        if self.arp is not None:
            return self.arp.spa
        return None

    @property
    def dst_ip(self) -> str | None:
        if self.ipv4 is not None:
            return self.ipv4.dst_ip
        if self.arp is not None:
            return self.arp.tpa
        return None

    @property
    def src_port(self) -> int | None:
        if self.tcp is not None:
            return self.tcp.src_port
        if self.udp is not None:
            return self.udp.src_port
        return None

    @property
    def dst_port(self) -> int | None:
        if self.tcp is not None:
            return self.tcp.dst_port
        if self.udp is not None:
            return self.udp.dst_port
        return None


def parse_packet(raw_bytes: bytes, timestamp: float | None = None) -> ParsedPacket:
    """Parse a raw Ethernet frame into structured protocol headers."""
    ts = timestamp if timestamp is not None else time.time()
    eth, eth_payload = parse_ethernet(raw_bytes)
    pkt = ParsedPacket(
        timestamp=ts,
        raw_len=len(raw_bytes),
        ethernet=eth,
        payload=eth_payload,
    )

    if eth.ethertype == ETHERTYPE_ARP:
        pkt.arp = parse_arp(eth_payload)
        pkt.protocol_name = "ARP"
        pkt.payload = b""
        return pkt

    if eth.ethertype == ETHERTYPE_IPV4:
        ip_hdr, ip_payload = parse_ipv4(eth_payload)
        pkt.ipv4 = ip_hdr
        pkt.payload = ip_payload

        if ip_hdr.protocol == IP_PROTO_TCP:
            tcp_hdr, tcp_payload = parse_tcp(ip_payload)
            pkt.tcp = tcp_hdr
            pkt.payload = tcp_payload
            pkt.protocol_name = "TCP"
            return pkt

        if ip_hdr.protocol == IP_PROTO_UDP:
            udp_hdr, udp_payload = parse_udp(ip_payload)
            pkt.udp = udp_hdr
            pkt.payload = udp_payload
            pkt.protocol_name = "UDP"
            if (udp_hdr.src_port == 53 or udp_hdr.dst_port == 53) and len(udp_payload) >= 12:
                try:
                    pkt.dns = parse_dns(udp_payload)
                    pkt.protocol_name = "DNS"
                except ValueError:
                    pass
            return pkt

        if ip_hdr.protocol == IP_PROTO_ICMP:
            icmp_hdr, icmp_payload = parse_icmp(ip_payload)
            pkt.icmp = icmp_hdr
            pkt.payload = icmp_payload
            pkt.protocol_name = "ICMP"
            return pkt

        pkt.protocol_name = f"IP({ip_hdr.protocol})"
        return pkt

    pkt.protocol_name = f"ETH(0x{eth.ethertype:04x})"
    return pkt
