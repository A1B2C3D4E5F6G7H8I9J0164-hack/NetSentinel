"""Ethernet II (and optional 802.1Q VLAN) raw-byte parser."""

import struct
from dataclasses import dataclass

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_IPV6 = 0x86DD


def format_mac(raw: bytes) -> str:
    """Format 6 raw bytes as colon-separated lowercase MAC address."""
    return ":".join(f"{b:02x}" for b in raw)


@dataclass(slots=True, frozen=True)
class EthernetHeader:
    dst_mac: str
    src_mac: str
    ethertype: int
    vlan_id: int | None = None
    header_len: int = 14


def parse_ethernet(data: bytes) -> tuple[EthernetHeader, bytes]:
    """Parse an Ethernet II frame from raw bytes."""
    if len(data) < 14:
        raise ValueError(f"Ethernet frame too short: {len(data)} bytes (need >= 14)")

    dst_raw, src_raw, ethertype = struct.unpack("!6s6sH", data[:14])
    offset = 14
    vlan_id: int | None = None

    if ethertype == ETHERTYPE_VLAN:
        if len(data) < 18:
            raise ValueError(f"802.1Q Ethernet frame too short: {len(data)} bytes (need >= 18)")
        tci, ethertype = struct.unpack("!HH", data[14:18])
        vlan_id = tci & 0x0FFF
        offset = 18

    header = EthernetHeader(
        dst_mac=format_mac(dst_raw),
        src_mac=format_mac(src_raw),
        ethertype=ethertype,
        vlan_id=vlan_id,
        header_len=offset,
    )
    return header, data[offset:]
