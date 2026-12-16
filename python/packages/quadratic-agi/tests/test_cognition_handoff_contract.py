"""Teste de contrato (passo 1/4) para o cliente HTTP de handoff cognitivo (`/v1/cognition/handoff`)."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from quadratic_agi.governance import (
    CognitionHandoffHttpClient,
    GovernanceError,
)


def _start_mock_runtime(
    expected_token: str,
    status_code: int = 200,
    response_body: dict[str, Any] | None = None,
) -> tuple[ThreadingHTTPServer, str, list[dict[str, Any]]]:
    captured: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            auth = self.headers.get("Authorization", "")
            captured.append(
                {
                    "path": self.path,
                    "authorization": auth,
                    "body": json.loads(raw) if raw else {},
                }
            )
            if auth != f"Bearer {expected_token}":
                payload = json.dumps({"code": "AUTH_REQUIRED"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            body = response_body or {
                "status": "admitted",
                "record_hash": "a" * 64,
                "worker_digest": "a" * 64,
                "execution_id": "exec-contract-1",
                "intent_digest": "b" * 64,
                "causal_envelopes": ["a" * 64],
            }
            payload = json.dumps(body).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}", captured


def test_cognition_handoff_http_contract_sends_static_bearer_and_validates_payload() -> None:
    token = "static-private-network-token-0123456789"
    server, base_url, captured = _start_mock_runtime(expected_token=token)
    try:
        client = CognitionHandoffHttpClient(base_url=base_url, bearer_token=token, timeout_secs=2.0)
        input_digest = hashlib.sha256(b"input").hexdigest()
        output_digest = hashlib.sha256(b"output").hexdigest()
        eval_ref = hashlib.sha256(b"eval").hexdigest()
        rollback_ref = hashlib.sha256(b"rollback").hexdigest()

        result = client.submit_handoff(
            module_id="quadratic-agi",
            module_version="0.1.0",
            input_digest=input_digest,
            output_digest=output_digest,
            evidence_refs=[eval_ref, rollback_ref],
            execution_id="exec-contract-1",
            confidence_bps=9500,
        )
        assert result["status"] == "admitted"
        assert len(captured) == 1
        assert captured[0]["path"] == "/v1/cognition/handoff"
        assert captured[0]["authorization"] == f"Bearer {token}"
        assert captured[0]["body"]["worker_record"]["module_id"] == "quadratic-agi"
        assert len(captured[0]["body"]["worker_record"]["evidence_refs"]) == 2
    finally:
        server.shutdown()
        server.server_close()


def test_cognition_handoff_http_contract_fails_closed_on_401_and_unreachable() -> None:
    server, base_url, _ = _start_mock_runtime(expected_token="expected-secret-token")
    try:
        bad_client = CognitionHandoffHttpClient(
            base_url=base_url, bearer_token="wrong-token", timeout_secs=2.0
        )
        with pytest.raises(GovernanceError, match="HTTP 401"):
            bad_client.submit_handoff(
                module_id="quadratic-agi",
                module_version="0.1.0",
                input_digest="a" * 64,
                output_digest="b" * 64,
                evidence_refs=["c" * 64, "d" * 64],
                execution_id="exec-contract-401",
            )
    finally:
        server.shutdown()
        server.server_close()

    unreachable = CognitionHandoffHttpClient(
        base_url="http://127.0.0.1:1", bearer_token="any-token", timeout_secs=0.5
    )
    with pytest.raises(GovernanceError, match="inacessível|falhou"):
        unreachable.submit_handoff(
            module_id="quadratic-agi",
            module_version="0.1.0",
            input_digest="a" * 64,
            output_digest="b" * 64,
            evidence_refs=["c" * 64, "d" * 64],
            execution_id="exec-contract-down",
        )
