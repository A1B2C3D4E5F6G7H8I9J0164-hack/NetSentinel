"""Lightweight HTTP + UDP target service for the sandboxed victim container."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import threading


class VictimHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"service":"netsentinel-victim","status":"healthy"}')

    def log_message(self, format: str, *args) -> None:
        return


def udp_echo_server(port: int = 9000) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    while True:
        data, addr = sock.recvfrom(4096)
        sock.sendto(data[:64], addr)


if __name__ == "__main__":
    threading.Thread(target=udp_echo_server, daemon=True).start()
    HTTPServer(("0.0.0.0", 80), VictimHandler).serve_forever()
