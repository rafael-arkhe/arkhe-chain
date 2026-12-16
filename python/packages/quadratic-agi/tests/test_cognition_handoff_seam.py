"""Teste de costura (passo 2/4) para entrega HTTP de decisões via `POST /v1/cognition/handoff`."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from quadratic_agi.governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceError,
)


def _start_handoff_server(
    expected_token: str,
) -> tuple[ThreadingHTTPServer, str, list[dict[str, Any]]]:
    received: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            auth = self.headers.get("Authorization", "")
            received.append(
                {
                    "path": self.path,
                    "authorization": auth,
                    "body": json.loads(raw) if raw else {},
                }
            )
            if self.path != "/v1/cognition/handoff" or auth != f"Bearer {expected_token}":
                payload = json.dumps({"code": "AUTH_REQUIRED"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            payload = json.dumps(
                {
                    "status": "admitted",
                    "record_hash": "e" * 64,
                    "worker_digest": "e" * 64,
                    "execution_id": "exec-seam-1",
                    "intent_digest": "f" * 64,
                    "causal_envelopes": ["e" * 64],
                    "formal_verdict": "OK",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}", received


def test_cognition_handoff_http_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """Teste de consumidor: falha se a integração HTTP `/v1/cognition/handoff` for removida."""
    token = "static-runtime-token-seam-0123456789"
    server, base_url, received = _start_handoff_server(expected_token=token)
    try:
        monkeypatch.setenv("ARKHE_RUNTIME_URL", base_url)
        monkeypatch.setenv("ARKHE_API_TOKEN", token)
        monkeypatch.delenv("ARKHE_RUNTIME_DIR", raising=False)

        cfg = CognitionBridgeConfig.from_env(runtime_id="quadratic-agi-seam")
        assert cfg.runtime_url == base_url
        assert cfg.runtime_token == token

        client = CognitionBridgeClient(cfg)
        decision = client.query_cognition(
            {
                "cpu_usage": 22.0,
                "network_latency": 12.0,
                "active_connections": 4.0,
                "memory_usage": 31.0,
            },
            external_goal="validar handoff HTTP",
        )
        assert decision.fallback_used is False
        assert decision.l4_gate_allowed is True
        assert decision.anchor == "NOMINAL_ACTIVE"
        assert len(received) == 1
        assert received[0]["path"] == "/v1/cognition/handoff"
        assert received[0]["authorization"] == f"Bearer {token}"
    finally:
        server.shutdown()
        server.server_close()

    # Fail-closed se o endpoint HTTP estiver inacessível (mesmo se fallback determinístico estiver ligado).
    monkeypatch.setenv("ARKHE_RUNTIME_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("ARKHE_API_TOKEN", token)
    unreachable_client = CognitionBridgeClient(
        CognitionBridgeConfig.from_env(runtime_id="quadratic-agi-down")
    )
    with pytest.raises(GovernanceError):
        unreachable_client.query_cognition(
            {
                "cpu_usage": 20.0,
                "network_latency": 10.0,
                "active_connections": 2.0,
                "memory_usage": 25.0,
            },
            external_goal="falhar fechado quando offline",
        )
