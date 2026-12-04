"""Live Scapy/libpcap sniffer that feeds raw bytes into our custom parsers."""

from __future__ import annotations

import logging
import platform
import threading
from collections.abc import Callable
from typing import Any

from netsentinel.parsers.packet import ParsedPacket, parse_packet

logger = logging.getLogger(__name__)


class PacketSniffer:
    """Captures raw Ethernet frames via Scapy/libpcap and invokes a callback."""

    def __init__(
        self,
        interface: str | None = None,
        bpf_filter: str = "",
        on_packet: Callable[[ParsedPacket], Any] | None = None,
    ) -> None:
        self.interface = interface or self._default_interface()
        self.bpf_filter = bpf_filter
        self.on_packet = on_packet
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.packets_captured = 0
        self.parse_errors = 0

    @staticmethod
    def _default_interface() -> str:
        system = platform.system().lower()
        if system == "darwin":
            return "en0"
        return "eth0"

    def _handle_raw(self, pkt: object) -> None:
        try:
            raw_bytes = bytes(pkt)  # type: ignore[call-overload]
            parsed = parse_packet(raw_bytes)
            self.packets_captured += 1
            if self.on_packet is not None:
                self.on_packet(parsed)
        except (ValueError, TypeError) as exc:
            self.parse_errors += 1
            logger.debug("Packet parse error: %s", exc)

    def start(self) -> None:
        """Start background packet capture thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="PacketSniffer", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            from scapy.all import conf, sniff  # type: ignore

            # On macOS, libpcap/BPF is used automatically when use_pcap=True
            if platform.system().lower() == "darwin":
                conf.use_pcap = True

            sniff(
                iface=self.interface,
                filter=self.bpf_filter or None,
                prn=self._handle_raw,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except PermissionError:
            logger.warning(
                "Insufficient permissions to sniff on %s (run with sudo or CAP_NET_RAW). "
                "Running in passive/simulator mode.",
                self.interface,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            logger.warning("Sniffer stopped (%s): %s", self.interface, exc)

    def stop(self) -> None:
        """Signal the capture thread to stop."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
