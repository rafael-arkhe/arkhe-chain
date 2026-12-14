"""Testes unitários do cliente HTTP de handoff ``arkhe_chain_handoff.py``."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_chain_handoff  # noqa: E402


def _sample_record() -> dict[str, Any]:
    return arkhe_chain_handoff.build_worker_execution_record(
        baseline_ref="1" * 64,
        candidate_ref="2" * 64,
        evaluation_ref="3" * 64,
        rollback_ref="4" * 64,
        confidence_bps=8500,
    )


def _start_mock_runtime(
    *,
    expected_token: str | None = "secret-token",
    status_code: int = 200,
) -> tuple[HTTPServer, str, list[dict[str, Any]]]:
    received: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            auth = self.headers.get("Authorization")
            received.append(
                {
                    "path": self.path,
                    "auth": auth,
                    "body": json.loads(raw.decode("utf-8")),
                }
            )
            if expected_token is not None and auth != f"Bearer {expected_token}":
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"code": "AUTH_REQUIRED"}).encode("utf-8"))
                return

            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            body = json.dumps(
                {
                    "status": "admitted",
                    "record_hash": "a" * 64,
                    "causal_envelopes": ["a" * 64, "b" * 64],
                }
            ).encode("utf-8")
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}", received


class TestHandoffHttpClient(unittest.TestCase):
    def test_submit_worker_execution_record_posts_to_cognition_handoff(self) -> None:
        server, url, received = _start_mock_runtime(expected_token="tok-123")
        try:
            record = _sample_record()
            resp = arkhe_chain_handoff.submit_worker_execution_record(
                record,
                url,
                token="tok-123",
            )
            self.assertEqual(resp["status"], "admitted")
            self.assertEqual(resp["record_hash"], "a" * 64)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["path"], "/v1/cognition/handoff")
            self.assertEqual(received[0]["auth"], "Bearer tok-123")
            self.assertEqual(received[0]["body"]["execution_id"], record["execution_id"])
        finally:
            server.shutdown()
            server.server_close()

    def test_submit_worker_execution_record_fails_closed_on_invalid_record(self) -> None:
        server, url, received = _start_mock_runtime(expected_token=None)
        try:
            bad_record = _sample_record()
            bad_record["evidence_refs"] = ["3" * 64]
            with self.assertRaises(arkhe_chain_handoff.HandoffValidationError):
                arkhe_chain_handoff.submit_worker_execution_record(bad_record, url)
            self.assertEqual(received, [])
        finally:
            server.shutdown()
            server.server_close()

    def test_submit_worker_execution_record_raises_on_http_401(self) -> None:
        server, url, _ = _start_mock_runtime(expected_token="expected")
        try:
            with self.assertRaisesRegex(
                arkhe_chain_handoff.HandoffSubmissionError,
                "HTTP 401",
            ):
                arkhe_chain_handoff.submit_worker_execution_record(
                    _sample_record(),
                    url,
                    token="wrong",
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_main_submits_exported_file(self) -> None:
        server, url, received = _start_mock_runtime(expected_token="cli-token")
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                record_file = Path(tmpdir) / "handoff.json"
                arkhe_chain_handoff.write_worker_execution_record(
                    record_file,
                    _sample_record(),
                )
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = arkhe_chain_handoff.main(
                        [
                            "--record",
                            str(record_file),
                            "--runtime-url",
                            url,
                            "--token",
                            "cli-token",
                        ]
                    )
                self.assertEqual(exit_code, 0)
                out = json.loads(stdout.getvalue())
                self.assertEqual(out["status"], "admitted")
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["path"], "/v1/cognition/handoff")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
