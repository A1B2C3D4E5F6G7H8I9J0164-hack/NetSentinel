"""ARP (Address Resolution Protocol) raw-byte parser."""

import socket
import struct
from dataclasses import dataclass

from .ethernet import format_mac

ARP_OP_REQUEST = 1
ARP_OP_REPLY = 2


@dataclass(slots=True, frozen=True)
class ARPHeader:
    htype: int
    ptype: int
    hlen: int
    plen: int
    op: int
    sha: str
    spa: str
    tha: str
    tpa: str


def parse_arp(data: bytes) -> ARPHeader:
    """Parse an ARP packet (Ethernet + IPv4) from raw bytes."""
    if len(data) < 28:
        raise ValueError(f"ARP packet too short: {len(data)} bytes (need >= 28)")

    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", data[:8])
    if hlen != 6 or plen != 4:
        raise ValueError(f"Unsupported ARP address lengths: hlen={hlen}, plen={plen}")

    sha_raw, spa_raw, tha_raw, tpa_raw = struct.unpack("!6s4s6s4s", data[8:28])
    return ARPHeader(
        htype=htype,
        ptype=ptype,
        hlen=hlen,
        plen=plen,
        op=op,
        sha=format_mac(sha_raw),
        spa=socket.inet_ntoa(spa_raw),
        tha=format_mac(tha_raw),
        tpa=socket.inet_ntoa(tpa_raw),
    )
