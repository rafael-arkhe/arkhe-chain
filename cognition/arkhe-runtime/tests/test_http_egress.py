"""Testes unitários do contrato de transporte HTTP fail-closed `arkhe_runtime.http_egress`."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from arkhe_runtime.http_egress import (
    DEFAULT_MAX_RESPONSE_BYTES,
    FailClosedHttpJsonTransport,
    HttpEgressError,
    HttpJsonTransport,
    HttpStatusError,
    HttpTransportUnavailableError,
    fetch_bounded_json,
    post_bounded_json_object,
    validate_egress_url,
)


def _start_test_server() -> tuple[HTTPServer, str, list[dict[str, Any]], list[str]]:
    received: list[dict[str, Any]] = []
    redirect_hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "raw": raw,
                }
            )
            if self.path == "/ok":
                body = json.dumps({"status": "admitted", "ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/redirect":
                self.send_response(302)
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{self.server.server_port}/should-not-follow",  # type: ignore[attr-defined]
                )
                self.end_headers()
                return

            if self.path == "/should-not-follow":
                redirect_hits.append(self.path)
                body = b'{"status":"should-not-happen"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/oversized":
                body = b'{"pad":"' + (b"x" * (DEFAULT_MAX_RESPONSE_BYTES + 64)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/unauthorized":
                body = b'{"code":"AUTH_REQUIRED"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/non-json":
                body = b"not-json"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/json-array":
                body = b"[1, 2, 3]"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/dup-keys":
                body = b'{"status":"admitted","status":"rejected"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/nfc-collision":
                body = '{"caf\\u00e9":1,"cafe\\u0301":2}'.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/nan-response":
                body = b'{"score": NaN}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/inf-response":
                body = b'{"score": Infinity}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            routes: dict[str, bytes] = {
                "/ok": b'{"status":"admitted","ok":true}',
                "/dup-keys": b'{"a":1,"a":2}',
                "/nfc-collision": '{"caf\\u00e9":1,"cafe\\u0301":2}'.encode("utf-8"),
                "/nan": b'{"metric": NaN}',
                "/inf": b'{"metric": Infinity}',
                "/neg-inf": b'{"metric": -Infinity}',
            }
            if self.path in routes:
                body = routes[self.path]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}", received, redirect_hits


def test_http_json_transport_protocol_and_roundtrip() -> None:
    transport = FailClosedHttpJsonTransport()
    assert isinstance(transport, HttpJsonTransport)

    server, base_url, received, _ = _start_test_server()
    try:
        resp_dict = transport.post_json_object(
            f"{base_url}/ok",
            {"b": 2, "a": 1},
            headers={"Authorization": "Bearer tok-abc"},
            timeout_secs=5.0,
        )
        assert resp_dict == {"status": "admitted", "ok": True}
        assert received[0]["auth"] == "Bearer tok-abc"
        assert received[0]["raw"] == b'{"a":1,"b":2}'

        raw_payload = b'{"canonical":true}'
        resp_bytes = post_bounded_json_object(
            f"{base_url}/ok",
            raw_payload,
            timeout_secs=5.0,
        )
        assert resp_bytes["ok"] is True
        assert received[1]["raw"] == raw_payload
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://example.com/v1/work",
        "https://user:secret@example.com/v1/work",
    ],
)
def test_validate_and_post_reject_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
        validate_egress_url(bad_url)
    with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
        post_bounded_json_object(bad_url, {"ping": True})


def test_post_bounded_json_object_blocks_redirects_oversized_and_bad_responses() -> None:
    server, base_url, _, redirect_hits = _start_test_server()
    try:
        with pytest.raises(HttpEgressError, match="302"):
            post_bounded_json_object(f"{base_url}/redirect", {"ping": True}, timeout_secs=2.0)
        assert redirect_hits == []

        with pytest.raises(HttpEgressError, match="limite máximo"):
            post_bounded_json_object(f"{base_url}/oversized", {"ping": True}, timeout_secs=2.0)

        with pytest.raises(HttpStatusError) as exc_info:
            post_bounded_json_object(f"{base_url}/unauthorized", {"ping": True}, timeout_secs=2.0)
        assert exc_info.value.status_code == 401
        assert "AUTH_REQUIRED" in exc_info.value.detail

        with pytest.raises(HttpEgressError, match="JSON inválida"):
            post_bounded_json_object(f"{base_url}/non-json", {"ping": True}, timeout_secs=2.0)

        with pytest.raises(HttpEgressError, match="não é objeto JSON"):
            post_bounded_json_object(f"{base_url}/json-array", {"ping": True}, timeout_secs=2.0)
    finally:
        server.shutdown()
        server.server_close()

    with pytest.raises(HttpTransportUnavailableError, match="FAIL_CLOSED"):
        post_bounded_json_object(f"{base_url}/ok", {"ping": True}, timeout_secs=1.0)


def test_fetch_bounded_json_rejects_duplicate_keys_and_nan() -> None:
    """Contrato F0.1: fetch_bounded_json rejeita chaves duplicadas, colisão NFC e NaN/Infinity."""
    server, base_url, _, _ = _start_test_server()
    try:
        assert fetch_bounded_json(f"{base_url}/ok", timeout_secs=2.0) == {
            "status": "admitted",
            "ok": True,
        }
        for bad_path in ("/dup-keys", "/nfc-collision", "/nan", "/inf", "/neg-inf"):
            with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
                fetch_bounded_json(f"{base_url}{bad_path}", timeout_secs=2.0)
    finally:
        server.shutdown()
        server.server_close()


def test_post_bounded_json_object_rejects_nan_request_and_duplicate_key_response() -> None:
    """Contrato F0.1: post_bounded_json_object rejeita NaN/Inf na requisição e resposta ambígua."""
    server, base_url, received, _ = _start_test_server()
    try:
        for bad_value in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
                post_bounded_json_object(
                    f"{base_url}/ok",
                    {"metric": bad_value},
                    timeout_secs=2.0,
                )
        # Rejeição deve ocorrer antes de qualquer envio de rede.
        assert received == []

        for bad_path in ("/dup-keys", "/nfc-collision", "/nan-response", "/inf-response"):
            with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
                post_bounded_json_object(
                    f"{base_url}{bad_path}",
                    {"ping": True},
                    timeout_secs=2.0,
                )
    finally:
        server.shutdown()
        server.server_close()

