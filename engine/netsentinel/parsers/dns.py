"""DNS (RFC 1035) raw-byte parser with name compression support."""

import socket
import struct
from dataclasses import dataclass, field


@dataclass(slots=True, frozen=True)
class DNSQuestion:
    qname: str
    qtype: int
    qclass: int


@dataclass(slots=True, frozen=True)
class DNSRecord:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: str


@dataclass(slots=True, frozen=True)
class DNSMessage:
    tx_id: int
    flags: int
    is_response: bool
    opcode: int
    rcode: int
    qdcount: int
    ancount: int
    nscount: int
    arcount: int
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name with RFC 1035 pointer compression."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen_offsets: set[int] = set()

    while offset < len(data):
        if offset in seen_offsets:
            raise ValueError("DNS name compression loop detected")
        seen_offsets.add(offset)

        length = data[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if (length & 0xC0) != 0:
            raise ValueError(f"Invalid DNS label length prefix: 0x{length:02x}")

        offset += 1
        if offset + length > len(data):
            raise ValueError("Truncated DNS label")
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
        if not jumped:
            next_offset = offset

    return ".".join(labels), next_offset


def _format_rdata(rtype: int, rdata: bytes, full_msg: bytes, rdata_offset: int) -> str:
    if rtype == 1 and len(rdata) == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and len(rdata) == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):  # NS, CNAME, PTR
        try:
            name, _ = _decode_name(full_msg, rdata_offset)
            return name
        except ValueError:
            return rdata.hex()
    return rdata.hex()


def parse_dns(data: bytes) -> DNSMessage:
    """Parse a DNS message from raw UDP/TCP payload bytes."""
    if len(data) < 12:
        raise ValueError(f"DNS message too short: {len(data)} bytes (need >= 12)")

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    is_response = bool((flags >> 15) & 0x01)
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x0F

    offset = 12
    questions: list[DNSQuestion] = []
    for _ in range(qdcount):
        if offset >= len(data):
            break
        qname, offset = _decode_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("Truncated DNS question")
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        questions.append(DNSQuestion(qname=qname, qtype=qtype, qclass=qclass))

    answers: list[DNSRecord] = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("Truncated DNS resource record")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise ValueError("Truncated DNS rdata")
        rdata_raw = data[offset : offset + rdlength]
        rdata_str = _format_rdata(rtype, rdata_raw, data, offset)
        offset += rdlength
        answers.append(
            DNSRecord(name=name, rtype=rtype, rclass=rclass, ttl=ttl, rdata=rdata_str)
        )

    return DNSMessage(
        tx_id=tx_id,
        flags=flags,
        is_response=is_response,
        opcode=opcode,
        rcode=rcode,
        qdcount=qdcount,
        ancount=ancount,
        nscount=nscount,
        arcount=arcount,
        questions=questions,
        answers=answers,
    )
