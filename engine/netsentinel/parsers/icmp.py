"""ICMP raw-byte parser."""

from dataclasses import dataclass
import struct

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11


@dataclass(slots=True, frozen=True)
class ICMPHeader:
    type: int
    code: int
    checksum: int
    identifier: int | None
    sequence: int | None
    rest_of_header: bytes


def parse_icmp(data: bytes) -> tuple[ICMPHeader, bytes]:
    """Parse an ICMP message from raw bytes and return (header, payload)."""
    if len(data) < 8:
        raise ValueError(f"ICMP message too short: {len(data)} bytes (need >= 8)")

    icmp_type, code, checksum = struct.unpack("!BBH", data[:4])
    rest = data[4:8]
    identifier: int | None = None
    sequence: int | None = None
    if icmp_type in (ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST):
        identifier, sequence = struct.unpack("!HH", rest)

    header = ICMPHeader(
        type=icmp_type,
        code=code,
        checksum=checksum,
        identifier=identifier,
        sequence=sequence,
        rest_of_header=rest,
    )
    return header, data[8:]
