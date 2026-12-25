"""Testes unitários do cliente HTTP de handoff ``arkhe_chain_handoff.py``."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from arkhe_rsi_jax import arkhe_chain_handoff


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

        # Vetores de URL fail-closed: file://, http remoto, link-local/metadados e credenciais
        invalid_urls = (
            "file:///etc/passwd",
            "http://remote.example",
            "https://169.254.169.254",
            "https://[fe80::1]",
            "https://metadata.google.internal",
            "https://user:pass@runtime.example",
        )
        for bad_url in invalid_urls:
            with self.assertRaisesRegex(
                arkhe_chain_handoff.HandoffSubmissionError,
                "FAIL_CLOSED",
            ):
                arkhe_chain_handoff.submit_worker_execution_record(
                    record,
                    bad_url,
                    token="tok-123",
                    timeout_secs=0.5,
                )

        # Redirecionamento HTTP 302 deve falhar fechado sem vazar Authorization
        leaked_headers: list[str | None] = []

        class TargetHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _respond(self) -> None:
                leaked_headers.append(self.headers.get("Authorization"))
                body = json.dumps({"status": "admitted", "record_hash": "a" * 64}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._respond()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self._respond()

        target_server = HTTPServer(("127.0.0.1", 0), TargetHandler)
        target_host, target_port = target_server.server_address
        target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
        target_thread.start()
        target_url = f"http://{target_host}:{target_port}/v1/cognition/handoff"

        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(302)
                self.send_header("Location", target_url)
                self.end_headers()

        redirect_server = HTTPServer(("127.0.0.1", 0), RedirectHandler)
        redirect_host, redirect_port = redirect_server.server_address
        redirect_thread = threading.Thread(target=redirect_server.serve_forever, daemon=True)
        redirect_thread.start()
        try:
            with self.assertRaisesRegex(
                arkhe_chain_handoff.HandoffSubmissionError,
                "302",
            ):
                arkhe_chain_handoff.submit_worker_execution_record(
                    record,
                    f"http://{redirect_host}:{redirect_port}",
                    token="secret-should-not-leak",
                )
            self.assertEqual(leaked_headers, [])
        finally:
            redirect_server.shutdown()
            redirect_server.server_close()
            target_server.shutdown()
            target_server.server_close()

        # Payload > 2 MiB deve falhar fechado sem consumir memória ilimitada
        oversized_body = json.dumps(
            {
                "status": "admitted",
                "record_hash": "a" * 64,
                "pad": "x" * (arkhe_chain_handoff.MAX_HANDOFF_RESPONSE_BYTES + 64),
            }
        ).encode("utf-8")

        class OversizedHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized_body)))
                self.end_headers()
                self.wfile.write(oversized_body)

        oversized_server = HTTPServer(("127.0.0.1", 0), OversizedHandler)
        oversized_host, oversized_port = oversized_server.server_address
        oversized_thread = threading.Thread(target=oversized_server.serve_forever, daemon=True)
        oversized_thread.start()
        try:
            with self.assertRaisesRegex(
                arkhe_chain_handoff.HandoffSubmissionError,
                "limite|bytes|FAIL_CLOSED",
            ):
                arkhe_chain_handoff.submit_worker_execution_record(
                    record,
                    f"http://{oversized_host}:{oversized_port}",
                    token="tok-123",
                )
        finally:
            oversized_server.shutdown()
            oversized_server.server_close()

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

    def test_submit_worker_execution_record_rejects_unsafe_egress_urls(self) -> None:
        record = _sample_record()
        unsafe_urls = (
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://example.com",
            "https://user:secret@example.com",
        )
        for bad_url in unsafe_urls:
            with self.subTest(url=bad_url):
                with self.assertRaisesRegex(
                    arkhe_chain_handoff.HandoffSubmissionError,
                    "FAIL_CLOSED",
                ):
                    arkhe_chain_handoff.submit_worker_execution_record(record, bad_url)

    def test_submit_worker_execution_record_blocks_redirects_and_oversized_responses(self) -> None:
        from arkhe_runtime.http_egress import DEFAULT_MAX_RESPONSE_BYTES

        redirect_hits: list[str] = []

        class EgressTrapHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                del format, args

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path == "/redirect/v1/cognition/handoff":
                    self.send_response(302)
                    self.send_header(
                        "Location",
                        f"http://127.0.0.1:{self.server.server_port}/should-not-follow",  # type: ignore[attr-defined]
                    )
                    self.end_headers()
                    return
                if self.path == "/should-not-follow":
                    redirect_hits.append(self.path)
                    body = b'{"status":"admitted"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/oversized/v1/cognition/handoff":
                    body = b'{"pad":"' + (b"x" * (DEFAULT_MAX_RESPONSE_BYTES + 64)) + b'"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        server = HTTPServer(("127.0.0.1", 0), EgressTrapHandler)
        host, port = server.server_address
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://{host}:{port}"
        try:
            record = _sample_record()
            with self.assertRaisesRegex(
                arkhe_chain_handoff.HandoffSubmissionError,
                "302",
            ):
                arkhe_chain_handoff.submit_worker_execution_record(record, f"{base}/redirect")
            self.assertEqual(redirect_hits, [])

            with self.assertRaisesRegex(
                arkhe_chain_handoff.HandoffSubmissionError,
                "limite máximo",
            ):
                arkhe_chain_handoff.submit_worker_execution_record(record, f"{base}/oversized")
        finally:
            server.shutdown()
            server.server_close()


def test_load_worker_execution_record_rejects_duplicate_keys_nan_and_unknown_fields() -> None:
    """load_and_validate_worker_execution_record rejeita duplicatas, colisão NFC, NaN e campos extras."""
    valid_record = _sample_record()
    valid_json = json.dumps(valid_record, sort_keys=True)
    assert valid_json.startswith("{") and valid_json.endswith("}")
    inner = valid_json[1:-1]

    bad_cases = (
        ("duplicate_key", f'{{"module_id":"tampered",{inner}}}'),
        ("nfc_collision", f'{{"caf\\u00e9":1,"cafe\\u0301":2,{inner}}}'),
        ("nan_constant", f'{{"confidence_bps":NaN,{inner}}}'),
        ("infinity_constant", f'{{"confidence_bps":Infinity,{inner}}}'),
        ("unknown_field", f'{{"unexpected_extra_field":"forged",{inner}}}'),
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-handoff-strict-") as tmpdir:
        for case_name, raw_json in bad_cases:
            bad_path = Path(tmpdir) / f"{case_name}.json"
            bad_path.write_text(raw_json, encoding="utf-8")
            try:
                arkhe_chain_handoff.load_and_validate_worker_execution_record(bad_path)
            except arkhe_chain_handoff.HandoffValidationError:
                continue
            raise AssertionError(
                f"load_and_validate_worker_execution_record deveria rejeitar caso {case_name!r}"
            )


if __name__ == "__main__":
    unittest.main()
