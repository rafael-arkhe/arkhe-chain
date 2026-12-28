"""Testes de integração e contrato fail-closed de egress para `ClusterConfig` e `ClusterClient`."""

from __future__ import annotations

import base64
import json
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from arkhe_validators import cluster_client, governance_validators
from arkhe_validators.cluster_client import (
    MAX_CLUSTER_RESPONSE_BYTES,
    MAX_CLUSTER_STREAM_BYTES,
    ClusterClient,
    ClusterConfig,
    ClusterError,
)


@contextmanager
def _local_http_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> Iterator[tuple[HTTPServer, str]]:
    """Sobe um `HTTPServer` local em 127.0.0.1 com porta efêmera para testes herméticos."""
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _ok_completion_body() -> bytes:
    return json.dumps(
        {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
        }
    ).encode("utf-8")


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:169.254.169.254]/v1",
        "https://[fd00:ec2::254]/v1",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@evil.example",
        "https://secret@api.clusterprotocol.ai",
        "http://api.clusterprotocol.ai",
        "file:///etc/passwd",
        "ftp://api.clusterprotocol.ai/v1",
        "https://127.0.0.1:8080",
        "https://localhost:8080",
        "https://[::1]:8080",
        "https://10.0.0.1/v1",
        "https://172.16.0.1/v1",
        "https://192.168.1.10/v1",
        "https://100.64.0.1/v1",
        "https://[fc00::1]/v1",
        "https://0.0.0.0/v1",
        "https://224.0.0.1/v1",
        "https://api.clusterprotocol.ai\r\nX-Injected: 1",
        "",
    ],
)
def test_cluster_config_rejects_unsafe_endpoint_urls_by_default(bad_url: str) -> None:
    """Rejeita IMDSv1/v2, userinfo, HTTP sem TLS, faixas privadas/CGNAT/ULA e esquemas inválidos."""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        ClusterConfig(base_url=bad_url)


@pytest.mark.parametrize(
    "imds_url",
    [
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:169.254.169.254]/v1",
        "https://[fd00:ec2::254]/v1",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@127.0.0.1:8080",
        "http://api.clusterprotocol.ai",
    ],
)
def test_cluster_config_never_allows_imds_userinfo_or_public_http_even_with_opt_in(
    imds_url: str,
) -> None:
    """Mesmo com `allow_private_endpoints=True`, IMDS, userinfo e HTTP público continuam bloqueados."""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        ClusterConfig(base_url=imds_url, allow_private_endpoints=True)


def test_cluster_config_allows_private_or_loopback_with_explicit_opt_in() -> None:
    """Com `allow_private_endpoints=True`, loopback e VPC controlada são aceitos."""
    cfg_loopback = ClusterConfig(base_url="http://127.0.0.1:8080/", allow_private_endpoints=True)
    assert cfg_loopback.base_url == "http://127.0.0.1:8080"

    cfg_vpc = ClusterConfig(base_url="https://10.20.30.40:8443/", allow_private_endpoints=True)
    assert cfg_vpc.base_url == "https://10.20.30.40:8443"


@pytest.mark.parametrize(
    ("resolved_ip", "family", "allow_private"),
    [
        ("169.254.169.254", socket.AF_INET, False),
        ("169.254.169.254", socket.AF_INET, True),
        ("fd00:ec2::254", socket.AF_INET6, False),
        ("fd00:ec2::254", socket.AF_INET6, True),
        ("10.0.0.5", socket.AF_INET, False),
        ("100.64.0.10", socket.AF_INET, False),
        ("fc00::42", socket.AF_INET6, False),
        ("127.0.0.1", socket.AF_INET, False),
    ],
)
def test_dns_rebinding_resolution_is_blocked_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    resolved_ip: str,
    family: int,
    allow_private: bool,
) -> None:
    """Bloqueia DNS rebinding que resolve domínio público para IMDS ou faixas privadas/CGNAT/ULA."""

    def fake_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        del host, args, kwargs
        sockaddr: tuple[Any, ...] = (
            (resolved_ip, int(port or 443), 0, 0)
            if family == socket.AF_INET6
            else (resolved_ip, int(port or 443))
        )
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        ClusterConfig._validate_endpoint_url(
            "https://rebind.clusterprotocol.test/v1/chat/completions",
            allow_private_endpoints=allow_private,
            resolve_dns=True,
        )


def test_http_proxy_env_does_not_intercept_bearer_or_x_payment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`HTTP_PROXY`/`HTTPS_PROXY` não intercepta `Authorization: Bearer` nem `X-PAYMENT`."""
    monkeypatch.setattr(
        governance_validators,
        "validate_cluster_response",
        lambda *_args: True,
    )

    proxy_hits: list[dict[str, str]] = []
    target_headers: list[dict[str, str]] = []

    class TrapProxyHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            proxy_hits.append(dict(self.headers.items()))
            self.send_response(500)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    class TargetHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            captured = {k.lower(): v for k, v in self.headers.items()}
            target_headers.append(captured)

            if "authorization" in captured or "x-payment" in captured:
                body = _ok_completion_body()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            payment_b64 = base64.b64encode(json.dumps({"amount": "0.003"}).encode()).decode()
            body = b'{"error":"payment required"}'
            self.send_response(402)
            self.send_header("payment-required", payment_b64)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    with (
        _local_http_server(TrapProxyHandler) as (_, proxy_url),
        _local_http_server(TargetHandler) as (_, target_url),
    ):
        monkeypatch.setenv("HTTP_PROXY", proxy_url)
        monkeypatch.setenv("HTTPS_PROXY", proxy_url)
        monkeypatch.setenv("http_proxy", proxy_url)
        monkeypatch.setenv("https_proxy", proxy_url)

        # Fluxo 1: Authorization: Bearer
        bearer_client = ClusterClient(
            ClusterConfig(
                base_url=target_url,
                api_key="sk-secret-bearer-token",
                max_retries=1,
                allow_private_endpoints=True,
            )
        )
        assert bearer_client._session.trust_env is False
        res_bearer = bearer_client.chat_completion([{"role": "user", "content": "ping"}])
        assert res_bearer["choices"][0]["message"]["content"] == "ok"

        # Fluxo 2: X-PAYMENT (x402)
        x402_client = ClusterClient(
            ClusterConfig(
                base_url=target_url,
                use_x402=True,
                x402_payment_header="signed-x402-proof",
                max_retries=1,
                allow_private_endpoints=True,
            )
        )
        assert x402_client._session.trust_env is False
        res_x402 = x402_client.chat_completion([{"role": "user", "content": "ping"}])
        assert res_x402["choices"][0]["message"]["content"] == "ok"

    assert proxy_hits == [], f"Proxy de ambiente interceptou credenciais: {proxy_hits}"
    assert any(h.get("authorization") == "Bearer sk-secret-bearer-token" for h in target_headers)
    assert any(h.get("x-payment") == "signed-x402-proof" for h in target_headers)


def test_http_302_redirect_is_blocked_without_following() -> None:
    """Resposta HTTP 302 é bloqueada em modo fail-closed sem seguir o destino do redirect."""
    redirect_target_hits: list[str] = []

    class RedirectTargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            redirect_target_hits.append(f"GET {self.path}")
            self.send_response(200)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            redirect_target_hits.append(f"POST {self.path}")
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    with _local_http_server(RedirectTargetHandler) as (_, sink_url):

        class RedirectingHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(302)
                self.send_header("Location", f"{sink_url}/steal-credentials")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                del format, args

        with _local_http_server(RedirectingHandler) as (_, redirect_url):
            client_bearer = ClusterClient(
                ClusterConfig(
                    base_url=redirect_url,
                    api_key="sk-do-not-leak",
                    max_retries=1,
                    allow_private_endpoints=True,
                )
            )
            res = client_bearer.chat_completion([{"role": "user", "content": "hi"}])
            assert res["error"] == "HTTP_302"

            client_x402 = ClusterClient(
                ClusterConfig(
                    base_url=redirect_url,
                    use_x402=True,
                    x402_payment_header="x402-do-not-leak",
                    max_retries=1,
                    allow_private_endpoints=True,
                )
            )
            res_x402 = client_x402.chat_completion([{"role": "user", "content": "hi"}])
            assert res_x402["error"] == "HTTP_302"

            with pytest.raises(ClusterError) as exc_info:
                list(client_bearer.stream_chunks([{"role": "user", "content": "hi"}]))
            assert exc_info.value.status_code == 302

    assert redirect_target_hits == [], (
        f"Cliente seguiu redirecionamento 302 indevidamente: {redirect_target_hits}"
    )


def test_oversized_json_payload_fails_before_loading_into_memory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Payload JSON acima de `MAX_CLUSTER_RESPONSE_BYTES` falha com HTTP 413 antes de carregar em memória."""
    # Reduz o limite no teste para validar corte incremental em O(B) sem alocar gigabytes.
    small_limit = 4096
    monkeypatch.setattr(cluster_client, "MAX_CLUSTER_RESPONSE_BYTES", small_limit)

    bytes_sent_by_server = {"count": 0}

    class OversizedJsonHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            # Envia resposta sem Content-Length (streaming) muito acima do limite
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            chunk = b"a" * 2048
            try:
                self.wfile.write(b'{"choices":[{"message":{"content":"')
                for _ in range(256):  # até 512 KiB se não fosse cortado
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    bytes_sent_by_server["count"] += len(chunk)
                self.wfile.write(b'"}}]}')
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    with _local_http_server(OversizedJsonHandler) as (_, server_url):
        client = ClusterClient(
            ClusterConfig(
                base_url=server_url,
                api_key="sk-test",
                max_retries=1,
                allow_private_endpoints=True,
            )
        )
        res = client.chat_completion([{"role": "user", "content": "overflow"}])
        assert res["error"] == "HTTP_413"
        assert "limite" in res["details"].lower()


def test_oversized_sse_stream_fails_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stream SSE acima de `MAX_CLUSTER_STREAM_BYTES` (inclusive sem quebra de linha) falha com 413."""
    small_stream_limit = 4096
    monkeypatch.setattr(cluster_client, "MAX_CLUSTER_STREAM_BYTES", small_stream_limit)

    class FloodSseHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                # Flood sem `\n` para garantir que `iter_lines()` não estoure memória
                for _ in range(64):
                    self.wfile.write(b"data: " + (b"x" * 1024))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    with _local_http_server(FloodSseHandler) as (_, server_url):
        client = ClusterClient(
            ClusterConfig(
                base_url=server_url,
                api_key="sk-test",
                max_retries=1,
                allow_private_endpoints=True,
            )
        )
        with pytest.raises(ClusterError) as exc_info:
            list(client.stream_chunks([{"role": "user", "content": "flood"}]))
        assert exc_info.value.status_code == 413


def test_default_limits_are_strictly_positive_constants() -> None:
    """Constantes canônicas de limite de bytes estão expostas e dentro de limites seguros."""
    assert isinstance(MAX_CLUSTER_RESPONSE_BYTES, int)
    assert MAX_CLUSTER_RESPONSE_BYTES > 0
    assert isinstance(MAX_CLUSTER_STREAM_BYTES, int)
    assert MAX_CLUSTER_STREAM_BYTES >= MAX_CLUSTER_RESPONSE_BYTES


def test_valid_sse_stream_and_content_length_fast_fail() -> None:
    """Valida streaming SSE nominal até `[DONE]` e rejeição imediata por `Content-Length` acima do limite."""

    class SseAndHeaderLimitHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            req = json.loads(raw.decode("utf-8"))
            if req.get("stream"):
                payload = (
                    'data: {"choices":[{"delta":{"content":"olá "}}]}\n\n'
                    'data: {"choices":[{"delta":{"content":"mundo"}}]}\n\n'
                    "data: [DONE]\n\n"
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            # Anuncia Content-Length muito acima do limite configurado
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(MAX_CLUSTER_RESPONSE_BYTES + 1024))
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    with _local_http_server(SseAndHeaderLimitHandler) as (_, server_url):
        client = ClusterClient(
            ClusterConfig(
                base_url=server_url,
                api_key="sk-test",
                max_retries=1,
                allow_private_endpoints=True,
            )
        )
        chunks = list(client.stream_chunks([{"role": "user", "content": "diga olá"}]))
        assert "".join(chunks) == "olá mundo"

        res = client.chat_completion([{"role": "user", "content": "header-overflow"}])
        assert res["error"] == "HTTP_413"
        assert "Content-Length" in res["details"]
