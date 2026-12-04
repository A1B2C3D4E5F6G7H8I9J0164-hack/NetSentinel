"""UDP raw-byte parser."""

from dataclasses import dataclass
import struct


@dataclass(slots=True, frozen=True)
class UDPHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int


def parse_udp(data: bytes) -> tuple[UDPHeader, bytes]:
    """Parse a UDP datagram from raw bytes and return (header, payload)."""
    if len(data) < 8:
        raise ValueError(f"UDP datagram too short: {len(data)} bytes (need >= 8)")

    src_port, dst_port, length, checksum = struct.unpack("!HHHH", data[:8])
    end = min(len(data), length) if length >= 8 else len(data)
    header = UDPHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
    )
    return header, data[8:end]
