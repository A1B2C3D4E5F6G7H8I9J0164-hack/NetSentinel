"""Per-connection TCP state machine and half-open tracking."""

from dataclasses import dataclass
from enum import Enum

from netsentinel.parsers.tcp import TCPHeader


class TCPState(str, Enum):
    NEW = "NEW"
    SYN_SENT = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT = "FIN_WAIT"
    CLOSED = "CLOSED"
    RESET = "RESET"


@dataclass(slots=True)
class TCPConnectionStateMachine:
    """Tracks TCP handshake and teardown state for a bidirectional connection."""

    initiator_ip: str
    initiator_port: int
    responder_ip: str
    responder_port: int
    state: TCPState = TCPState.NEW
    syn_seen: bool = False
    syn_ack_seen: bool = False
    ack_seen: bool = False
    fin_count: int = 0
    rst_seen: bool = False
    created_at: float = 0.0
    last_updated: float = 0.0

    @property
    def is_half_open(self) -> bool:
        return self.state in (TCPState.SYN_SENT, TCPState.SYN_RECEIVED)

    def update(self, src_ip: str, tcp: TCPHeader, timestamp: float) -> TCPState:
        """Advance TCP state based on observed segment flags."""
        if self.created_at == 0.0:
            self.created_at = timestamp
        self.last_updated = timestamp

        if tcp.rst:
            self.rst_seen = True
            self.state = TCPState.RESET
            return self.state

        if tcp.syn and not tcp.ack_flag:
            self.syn_seen = True
            if self.state == TCPState.NEW:
                self.state = TCPState.SYN_SENT
            return self.state

        if tcp.syn and tcp.ack_flag:
            self.syn_ack_seen = True
            if self.state in (TCPState.NEW, TCPState.SYN_SENT):
                self.state = TCPState.SYN_RECEIVED
            return self.state

        if tcp.fin:
            self.fin_count += 1
            if self.fin_count >= 2:
                self.state = TCPState.CLOSED
            else:
                self.state = TCPState.FIN_WAIT
            return self.state

        if tcp.ack_flag:
            self.ack_seen = True
            if self.state == TCPState.SYN_RECEIVED and src_ip == self.initiator_ip:
                self.state = TCPState.ESTABLISHED
            elif self.state == TCPState.FIN_WAIT and self.fin_count >= 2:
                self.state = TCPState.CLOSED
            elif self.state == TCPState.NEW:
                # Mid-stream capture of an already established connection
                self.state = TCPState.ESTABLISHED
            return self.state

        return self.state
