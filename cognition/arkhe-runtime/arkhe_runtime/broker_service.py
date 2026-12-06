"""Read-only view of the simulated broker.

The process binds one port, answers health and telemetry, and writes those
facts to the log. It does not call the learning step. A later write would
need a separate approval bound to that exact operation.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from arkhe_runtime.orchestrator import AgenticCognitiveCycle

LOG = logging.getLogger("arkhe.broker")

DEFAULT_TELEMETRY = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}


class BrokerService(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, port: int, cycle: AgenticCognitiveCycle, telemetry: dict):
        self.cycle = cycle
        self.telemetry = dict(telemetry)
        super().__init__(("127.0.0.1", port), _Handler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send({"status": "ok", "mode": "read-only", "port": self.server.port})
            return
        if self.path == "/telemetry":
            decision = self.server.cycle.decide(self.server.telemetry, mutate=False)
            self._send(
                {
                    "mode": "read-only",
                    "telemetry": self.server.telemetry,
                    "anchor": decision["anchor"],
                    "action": decision["action"],
                    "saturation": decision["saturation"],
                }
            )
            return
        self.send_error(404)

    def do_POST(self) -> None:
        LOG.info("rejected write path=%s port=%s", self.path, self.server.port)
        self.send_error(405)

    def _send(self, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        LOG.info("request port=%s " + fmt, self.server.port, *args)


def bind_service(
    port: int,
    telemetry: dict | None = None,
    cycle: AgenticCognitiveCycle | None = None,
) -> BrokerService:
    service = BrokerService(port, cycle or AgenticCognitiveCycle(), telemetry or DEFAULT_TELEMETRY)
    LOG.info("listening host=127.0.0.1 port=%s mode=read-only", service.port)
    return service


def probe(host: str, port: int, timeout: float = 0.5) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            LOG.info("probe connected host=%s port=%s", host, port)
            return "connected"
    except OSError as exc:
        LOG.info("probe failed host=%s port=%s error=%s", host, port, exc)
        return "failed"


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    parser = argparse.ArgumentParser(description="Read-only simulated broker")
    parser.add_argument("--port", type=int, default=int(os.environ.get("ARKHE_BROKER_PORT", "8765")))
    args = parser.parse_args()
    try:
        service = bind_service(args.port)
    except OSError as exc:
        LOG.info("bind failed port=%s error=%s", args.port, exc)
        raise
    service.serve_forever()


if __name__ == "__main__":
    main()
