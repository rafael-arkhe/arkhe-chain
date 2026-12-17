"""Teste de costura do consumidor `CognitionBridgeClient` com `HttpRuntimeBridge`."""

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
    HttpRuntimeBridge,
    verify_delegated_runtime_token,
)

DELEGATION_KEY = b"governance-seam-delegation-secret-32b"


def _start_runtime_http_server(
    captured: list[dict[str, Any]],
    *,
    fail_status: int | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
            try:
                claims = verify_delegated_runtime_token(token, signing_key=DELEGATION_KEY)
            except GovernanceError as exc:
                body = json.dumps({"error": str(exc)}).encode()
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            captured.append(
                {
                    "path": self.path,
                    "actor": claims["tenant_id"],
                    "payload": payload,
                }
            )

            if fail_status is not None:
                body = json.dumps({"error": "runtime indisponivel"}).encode()
                self.send_response(fail_status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/v1/work":
                response = {
                    "accepted": True,
                    "request_id": "req-seam-001",
                    "action": "MAINTAIN_STEADY_STATE",
                    "anchor": "NOMINAL_ACTIVE",
                    "saturation": 0.25,
                    "prediction_error": 0.02,
                    "horizon": 4,
                    "l4_gate": {"allowed": True},
                }
                status = 200
            elif self.path == "/v1/cognition/handoff":
                response = {
                    "accepted": True,
                    "handoff_id": "handoff-seam-001",
                    "action": "MAINTAIN_STEADY_STATE",
                    "anchor": "NOMINAL_ACTIVE",
                    "saturation": 0.22,
                    "prediction_error": 0.01,
                    "horizon": 3,
                    "l4_gate": {"allowed": True},
                }
                status = 200
            else:
                response = {"error": f"rota desconhecida: {self.path}"}
                status = 404

            body = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_governance_http_runtime_bridge_roundtrip() -> None:
    """Consumidor `CognitionBridgeClient` deve enviar /v1/work e /v1/cognition/handoff via HTTP autenticado."""
    captured: list[dict[str, Any]] = []
    server, base_url = _start_runtime_http_server(captured)
    try:
        config = CognitionBridgeConfig(
            runtime_id="quadratic-agi-seam",
            runtime_url=base_url,
            delegation_key=DELEGATION_KEY.decode("ascii"),
            actor="tenant-quadratic-seam",
            allow_deterministic_fallback=False,
        )
        client = CognitionBridgeClient(config)

        decision = client.query_cognition(
            {
                "cpu_usage": 24.0,
                "network_latency": 12.0,
                "active_connections": 3.0,
                "memory_usage": 31.0,
            },
            external_goal="verify:seam",
        )
        assert decision.anchor == "NOMINAL_ACTIVE"
        assert decision.action == "MAINTAIN_STEADY_STATE"
        assert decision.fallback_used is False
        assert decision.l4_gate_allowed is True
        assert decision.prediction_error == pytest.approx(0.02)

        handoff = client.handoff_cognition(
            goal="escalate:seam",
            context={"checkpoint_digest": "a" * 64},
            capability="analyze",
        )
        assert handoff["accepted"] is True
        assert handoff["handoff_id"] == "handoff-seam-001"

        assert [entry["path"] for entry in captured] == ["/v1/work", "/v1/cognition/handoff"]
        assert all(entry["actor"] == "tenant-quadratic-seam" for entry in captured)
    finally:
        server.shutdown()
        server.server_close()


def test_governance_http_runtime_bridge_fails_closed_on_runtime_error() -> None:
    """Consumidor deve falhar fechado quando o arkhe-runtime HTTP retornar erro 503."""
    captured: list[dict[str, Any]] = []
    server, base_url = _start_runtime_http_server(captured, fail_status=503)
    try:
        bridge = HttpRuntimeBridge(
            base_url=base_url,
            delegation_key=DELEGATION_KEY,
            actor="tenant-quadratic-outage",
        )
        client = CognitionBridgeClient(
            CognitionBridgeConfig(
                runtime_id="quadratic-agi-outage",
                allow_deterministic_fallback=False,
            ),
            runtime_bridge=bridge,
        )
        with pytest.raises(GovernanceError):
            client.query_cognition({"cpu_usage": 20.0}, external_goal="verify:outage")
    finally:
        server.shutdown()
        server.server_close()


def test_governance_rejects_unconfigured_subprocess_bridge_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sem HttpRuntimeBridge configurado, query_cognition deve falhar fechado sem chamar subprocesso."""
    monkeypatch.delenv("ARKHE_ALLOW_TEST_SUBPROCESS_WORKER", raising=False)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="quadratic-agi-prod",
            runtime_dir="/tmp",
            allow_deterministic_fallback=False,
        )
    )
    with pytest.raises(GovernanceError, match="FAIL_CLOSED"):
        client.query_cognition({"cpu_usage": 15.0}, external_goal="verify:prod")
