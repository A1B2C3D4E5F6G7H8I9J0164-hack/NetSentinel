"""IPv4 raw-byte parser."""

import socket
import struct
from dataclasses import dataclass

IP_PROTO_ICMP = 1
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17


@dataclass(slots=True, frozen=True)
class IPv4Header:
    version: int
    ihl: int
    tos: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    checksum: int
    src_ip: str
    dst_ip: str
    options: bytes = b""


def parse_ipv4(data: bytes) -> tuple[IPv4Header, bytes]:
    """Parse an IPv4 packet from raw bytes and return (header, payload)."""
    if len(data) < 20:
        raise ValueError(f"IPv4 packet too short: {len(data)} bytes (need >= 20)")

    ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, checksum, src_raw, dst_raw = (
        struct.unpack("!BBHHHBBH4s4s", data[:20])
    )
    version = ver_ihl >> 4
    ihl = ver_ihl & 0x0F
    if version != 4:
        raise ValueError(f"Not an IPv4 packet: version={version}")
    header_len = ihl * 4
    if header_len < 20:
        raise ValueError(f"Invalid IPv4 IHL: {ihl}")
    if len(data) < header_len:
        raise ValueError(f"IPv4 packet truncated before options end: {len(data)} < {header_len}")

    flags = (flags_frag >> 13) & 0x07
    fragment_offset = flags_frag & 0x1FFF
    options = data[20:header_len]

    # Respect total_length if present to strip Ethernet trailing padding
    end = min(len(data), total_len) if total_len >= header_len else len(data)
    payload = data[header_len:end]

    header = IPv4Header(
        version=version,
        ihl=ihl,
        tos=tos,
        total_length=total_len,
        identification=ident,
        flags=flags,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=proto,
        checksum=checksum,
        src_ip=socket.inet_ntoa(src_raw),
        dst_ip=socket.inet_ntoa(dst_raw),
        options=options,
    )
    return header, payload
