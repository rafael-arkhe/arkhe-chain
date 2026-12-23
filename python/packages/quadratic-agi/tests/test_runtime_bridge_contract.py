"""Teste de contrato parametrizado para `RuntimeBridge` (fake vs `HttpRuntimeBridge` real)."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from quadratic_agi.governance import (
    GovernanceError,
    HttpRuntimeBridge,
    RuntimeBridge,
    verify_delegated_runtime_token,
)

DELEGATION_KEY = b"contract-test-delegation-secret-32b"


class FakeRuntimeBridge:
    """Implementação em memória do contrato `RuntimeBridge` para paridade em testes."""

    def __init__(self, *, available: bool = True) -> None:
        self.available = available

    def submit_work(
        self,
        telemetry: Mapping[str, float],
        *,
        external_goal: str | None = None,
        capability: str = "simulate",
        actor: str | None = None,
    ) -> dict[str, Any]:
        if not self.available:
            raise GovernanceError("FAIL_CLOSED: fake runtime indisponível")
        return {
            "record_hash": "aa" * 32,
            "intent_digest": "bb" * 32,
            "worker_digest": "cc" * 32,
            "formal_verdict": "OK",
            "goal": external_goal or "default",
            "capability": capability,
            "actor": actor or "quadratic-agi",
        }

    def submit_cognition_handoff(
        self,
        worker_record: Mapping[str, Any],
        *,
        actor: str | None = None,
    ) -> dict[str, Any]:
        if not self.available:
            raise GovernanceError("FAIL_CLOSED: fake runtime indisponível")
        return {
            "status": "admitted",
            "record_hash": "dd" * 32,
            "worker_digest": "dd" * 32,
            "execution_id": str(worker_record.get("execution_id", "")),
            "intent_digest": "ee" * 32,
            "causal_envelopes": ["dd" * 32],
        }


def _start_live_runtime_http_server(
    delegation_key: bytes,
) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
                return
            token = auth.removeprefix("Bearer ").strip()
            try:
                claims = verify_delegated_runtime_token(token, delegation_key)
            except GovernanceError:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
                return

            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))

            if self.path == "/v1/work":
                if body.get("intent", {}).get("requested_by") != claims["tenant_id"]:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"code":"ACTOR_MISMATCH"}')
                    return
                resp = {
                    "record_hash": "aa" * 32,
                    "intent_digest": "bb" * 32,
                    "worker_digest": "cc" * 32,
                    "formal_verdict": "OK",
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(resp).encode("utf-8"))
                return

            if self.path == "/v1/cognition/handoff":
                rec = body.get("worker_record", {})
                resp = {
                    "status": "admitted",
                    "record_hash": "dd" * 32,
                    "worker_digest": "dd" * 32,
                    "execution_id": rec.get("execution_id", ""),
                    "intent_digest": "ee" * 32,
                    "causal_envelopes": ["dd" * 32],
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(resp).encode("utf-8"))
                return

            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


@pytest.fixture(params=["fake", "http"])
def runtime_bridge(request: pytest.FixtureRequest) -> Iterator[RuntimeBridge]:
    if request.param == "fake":
        yield FakeRuntimeBridge(available=True)
        return
    server, base_url = _start_live_runtime_http_server(DELEGATION_KEY)
    try:
        yield HttpRuntimeBridge(
            base_url,
            delegation_key=DELEGATION_KEY,
            actor="quadratic-agi-operator",
        )
    finally:
        server.shutdown()
        server.server_close()


def test_runtime_bridge_work_and_handoff_contract(runtime_bridge: RuntimeBridge) -> None:
    work_resp = runtime_bridge.submit_work(
        {
            "cpu_usage": 22.0,
            "network_latency": 12.0,
            "active_connections": 2.0,
            "memory_usage": 31.0,
        },
        external_goal="verify:contract",
        capability="simulate",
    )
    assert work_resp["formal_verdict"] == "OK"
    assert len(work_resp["record_hash"]) == 64

    handoff_resp = runtime_bridge.submit_cognition_handoff(
        {
            "module_id": "quadratic-agi-rsi",
            "module_version": "0.1.0",
            "input_digest": "11" * 32,
            "output_digest": "22" * 32,
            "evidence_refs": ["11" * 32, "22" * 32],
            "execution_id": "exec-contract-1",
        }
    )
    assert handoff_resp["status"] == "admitted"
    assert handoff_resp["execution_id"] == "exec-contract-1"


def test_http_runtime_bridge_fails_closed_on_invalid_key_or_outage() -> None:
    server, base_url = _start_live_runtime_http_server(DELEGATION_KEY)
    try:
        bad_bridge = HttpRuntimeBridge(base_url, delegation_key=b"wrong-delegation-key")
        with pytest.raises(GovernanceError, match="HTTP 401"):
            bad_bridge.submit_work({"cpu_usage": 10.0}, external_goal="unauthorized")
    finally:
        server.shutdown()
        server.server_close()

    # Após encerrar o servidor, deve falhar fechado
    down_bridge = HttpRuntimeBridge(base_url, delegation_key=DELEGATION_KEY, timeout_secs=1.0)
    with pytest.raises(GovernanceError, match="indisponível"):
        down_bridge.submit_work({"cpu_usage": 10.0}, external_goal="outage")


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://example.com",
        "https://user:secret@example.com",
    ],
)
def test_http_runtime_bridge_rejects_unsafe_egress_urls(unsafe_url: str) -> None:
    """Consumidor deve falhar fechado em URLs inseguras/SSRF via `arkhe_runtime.http_egress`."""
    with pytest.raises(GovernanceError, match="FAIL_CLOSED"):
        HttpRuntimeBridge(unsafe_url, delegation_key=DELEGATION_KEY)


def test_http_runtime_bridge_blocks_redirects_and_oversized_responses() -> None:
    """Consumidor deve bloquear redirecionamento 302 e resposta acima do limite de bytes."""
    from arkhe_runtime.http_egress import DEFAULT_MAX_RESPONSE_BYTES

    redirect_hits: list[str] = []

    class EgressTrapHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/redirect/v1/work":
                self.send_response(302)
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{self.server.server_port}/should-not-follow",  # type: ignore[attr-defined]
                )
                self.end_headers()
                return
            if self.path == "/should-not-follow":
                redirect_hits.append(self.path)
                body = b'{"formal_verdict":"OK","record_hash":"' + (b"a" * 64) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/oversized/v1/work":
                body = b'{"pad":"' + (b"x" * (DEFAULT_MAX_RESPONSE_BYTES + 64)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), EgressTrapHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    base = f"http://{host}:{port}"
    try:
        redirect_bridge = HttpRuntimeBridge(f"{base}/redirect", delegation_key=DELEGATION_KEY)
        with pytest.raises(GovernanceError, match="302"):
            redirect_bridge.submit_work({"cpu_usage": 10.0}, external_goal="redirect-trap")
        assert redirect_hits == []

        oversized_bridge = HttpRuntimeBridge(f"{base}/oversized", delegation_key=DELEGATION_KEY)
        with pytest.raises(GovernanceError, match="limite máximo"):
            oversized_bridge.submit_work({"cpu_usage": 10.0}, external_goal="oversized-trap")
    finally:
        server.shutdown()
        server.server_close()
