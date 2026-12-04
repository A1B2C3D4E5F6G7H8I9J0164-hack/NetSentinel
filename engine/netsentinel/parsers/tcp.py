"""TCP raw-byte parser."""

import struct
from dataclasses import dataclass

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80


@dataclass(slots=True, frozen=True)
class TCPHeader:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    data_offset: int
    flags: int
    window: int
    checksum: int
    urgent_ptr: int
    options: bytes = b""

    @property
    def syn(self) -> bool:
        return bool(self.flags & TCP_SYN)

    @property
    def ack_flag(self) -> bool:
        return bool(self.flags & TCP_ACK)

    @property
    def fin(self) -> bool:
        return bool(self.flags & TCP_FIN)

    @property
    def rst(self) -> bool:
        return bool(self.flags & TCP_RST)

    @property
    def psh(self) -> bool:
        return bool(self.flags & TCP_PSH)

    @property
    def urg(self) -> bool:
        return bool(self.flags & TCP_URG)

    def flag_names(self) -> list[str]:
        names = []
        if self.fin:
            names.append("FIN")
        if self.syn:
            names.append("SYN")
        if self.rst:
            names.append("RST")
        if self.psh:
            names.append("PSH")
        if self.ack_flag:
            names.append("ACK")
        if self.urg:
            names.append("URG")
        if self.flags & TCP_ECE:
            names.append("ECE")
        if self.flags & TCP_CWR:
            names.append("CWR")
        return names


def parse_tcp(data: bytes) -> tuple[TCPHeader, bytes]:
    """Parse a TCP segment from raw bytes and return (header, payload)."""
    if len(data) < 20:
        raise ValueError(f"TCP segment too short: {len(data)} bytes (need >= 20)")

    src_port, dst_port, seq, ack, offset_res, flags, window, checksum, urg_ptr = (
        struct.unpack("!HHIIBBHHH", data[:20])
    )
    data_offset = (offset_res >> 4) * 4
    if data_offset < 20:
        raise ValueError(f"Invalid TCP data offset: {data_offset}")
    if len(data) < data_offset:
        raise ValueError(f"TCP segment truncated before options end: {len(data)} < {data_offset}")

    options = data[20:data_offset]
    header = TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        data_offset=data_offset,
        flags=flags,
        window=window,
        checksum=checksum,
        urgent_ptr=urg_ptr,
        options=options,
    )
    return header, data[data_offset:]
