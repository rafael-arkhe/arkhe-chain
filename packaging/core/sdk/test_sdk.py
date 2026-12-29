import io
import json
import os
import socket
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from arkhe_sdk import (
    _build_egress_opener,
    _read,
    create_checkout_session,
    create_portal_session,
    get_billing_account,
    list_billing_plans,
    verify_http,
    verify_mcp,
)


def test_mcp_admission():
    root = Path(__file__).resolve().parents[1]
    repo_root = root.parents[1]
    binary = None
    for base in (repo_root, root):
        for name in ("arkhe-provenance-mcp.exe", "arkhe-provenance-mcp"):
            candidate = base / "target" / "debug" / name
            if candidate.is_file():
                binary = candidate
                break
        if binary is not None:
            break
    assert binary is not None, "arkhe-provenance-mcp binary not found in target/debug"
    fixture = root / "fixtures" / "gate0"
    admission = json.loads((fixture / "admission.json").read_text(encoding="utf-8"))
    trust = json.loads((fixture / "trust.json").read_text(encoding="utf-8"))
    subject = __import__("hashlib").sha256((fixture / "subject.bin").read_bytes()).hexdigest()
    policy = __import__("hashlib").sha256((fixture / "policy.json").read_bytes()).hexdigest()
    verdict = verify_mcp(
        str(binary),
        admission,
        trust,
        "gate0-lab",
        subject_sha256=subject,
        policy_sha256=policy,
    )
    assert verdict["overall"] == "PASS"
    assert verdict["persistence"] == "NOT_PERFORMED"


def test_billing_sdk_helpers():
    seen = []
    redirect_target_hits = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            seen.append(("GET", self.path, self.headers.get("Authorization")))
            if self.path == "/v1/billing/plans":
                payload = {"schema": "arkhe-billing-plans/v1", "plans": [{"tier": "pro"}]}
            elif self.path == "/v1/billing/account":
                payload = {"tenant_id": "acme", "plan_tier": "pro", "status": "active"}
            elif self.path == "/redirect/v1/billing/account":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/leaked")
                self.end_headers()
                return
            elif self.path == "/leaked":
                redirect_target_hits.append(self.headers.get("Authorization"))
                body = b'{"leaked": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            elif self.path == "/oversized/v1/billing/plans":
                oversized = b'{"plans":"' + (b"x" * (2_097_152 + 64)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized)))
                self.end_headers()
                self.wfile.write(oversized)
                return
            else:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode()
            req_body = json.loads(raw)
            seen.append(("POST", self.path, self.headers.get("Authorization"), req_body))
            if self.path == "/oversized-err/v1/verify":
                oversized_err = b'{"error":"' + (b"e" * (2_097_152 + 64)) + b'"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized_err)))
                self.end_headers()
                self.wfile.write(oversized_err)
                return
            if self.path == "/v1/billing/checkout-sessions":
                payload = {
                    "session_id": "cs_1",
                    "url": "https://checkout.stripe.com/c/pay/cs_1",
                    "plan_tier": req_body["plan_tier"],
                }
            elif self.path == "/v1/billing/portal-sessions":
                payload = {
                    "session_id": "bps_1",
                    "url": "https://billing.stripe.com/p/session/bps_1",
                }
            else:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        plans = list_billing_plans(base_url)
        assert plans["plans"][0]["tier"] == "pro"

        acc = get_billing_account(base_url, "tok_123")
        assert acc["status"] == "active"

        cs = create_checkout_session(
            base_url,
            "tok_123",
            "pro",
            "https://app.arkhe.cloud/ok",
            "https://app.arkhe.cloud/cancel",
            currency="USD",
        )
        assert cs["url"].startswith("https://checkout.stripe.com/")

        ps = create_portal_session(base_url, "tok_123", "https://app.arkhe.cloud/billing")
        assert ps["url"].startswith("https://billing.stripe.com/")

        assert seen[1] == ("GET", "/v1/billing/account", "Bearer tok_123")
        assert seen[2][2] == "Bearer tok_123"
        assert seen[2][3]["currency"] == "USD"
        assert seen[3][2] == "Bearer tok_123"

        # Guardrail fail-closed: HTTP 302 nunca segue redirect nem vaza Authorization: Bearer.
        try:
            get_billing_account(f"{base_url}/redirect", "tok_secret_302")
            raise AssertionError("HTTP 302 deveria ter sido bloqueado em modo fail-closed")
        except ValueError as exc:
            assert "302" in str(exc) or "FAIL_CLOSED" in str(exc)
        assert redirect_target_hits == []

        # Guardrail fail-closed: corpo 200 > 2 MiB falha fechado.
        try:
            list_billing_plans(f"{base_url}/oversized")
            raise AssertionError("Payload acima de 2 MiB deveria falhar fechado")
        except ValueError as exc:
            assert "FAIL_CLOSED" in str(exc)

        # Guardrail fail-closed: corpo de erro HTTP > 2 MiB em verify_http falha fechado.
        try:
            verify_http(f"{base_url}/oversized-err", {}, {}, "gate0-lab")
            raise AssertionError("Payload de erro acima de 2 MiB deveria falhar fechado")
        except ValueError as exc:
            assert "FAIL_CLOSED" in str(exc)

        # Guardrail fail-closed: rejeita esquemas fora de http/https, IMDS,
        # faixas RFC1918/CGNAT/ULA e HTTP não-loopback.
        for bad_url in (
            "file:///etc/passwd",
            "http://169.254.169.254",
            "https://169.254.169.254",
            "http://10.0.0.1",
            "https://10.0.0.1",
            "http://100.64.0.1",
            "https://100.64.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://[fd12:3456:789a::1]",
            "http://example.com",
            "https://user:pass@example.com",
        ):
            try:
                list_billing_plans(bad_url)
                raise AssertionError(f"URL insegura deveria ter sido rejeitada: {bad_url}")
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)

        # Guardrail fail-closed: DNS resolvendo para RFC1918/CGNAT/ULA/loopback é bloqueado.
        for resolved_ip, family in (
            ("10.0.0.5", socket.AF_INET),
            ("100.64.0.9", socket.AF_INET),
            ("172.16.10.2", socket.AF_INET),
            ("192.168.1.25", socket.AF_INET),
            ("fd12:3456:789a::1", socket.AF_INET6),
            ("127.0.0.1", socket.AF_INET),
        ):
            sockaddr = (resolved_ip, 443) if family == socket.AF_INET else (resolved_ip, 443, 0, 0)
            fake_addrinfo = [(family, socket.SOCK_STREAM, 6, "", sockaddr)]
            with patch("arkhe_sdk.socket.getaddrinfo", return_value=fake_addrinfo):
                try:
                    list_billing_plans("https://rebind.arkhe.test")
                    raise AssertionError(
                        f"DNS resolvendo para {resolved_ip} deveria ter sido bloqueado"
                    )
                except ValueError as exc:
                    assert "FAIL_CLOSED" in str(exc)

        # Guardrail fail-closed: HTTP_PROXY nunca intercepta Authorization: Bearer de billing.
        proxy_hits = []

        class ProxyTrapHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                proxy_hits.append(("GET", self.path, self.headers.get("Authorization")))
                body = b'{"intercepted": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                proxy_hits.append(("POST", self.path, self.headers.get("Authorization")))
                body = b'{"intercepted": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        proxy_server = HTTPServer(("127.0.0.1", 0), ProxyTrapHandler)
        proxy_port = proxy_server.server_address[1]
        proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
        proxy_thread.start()
        saved_env = {
            key: os.environ.get(key)
            for key in (
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "NO_PROXY",
                "no_proxy",
            )
        }
        try:
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            os.environ["HTTP_PROXY"] = proxy_url
            os.environ["http_proxy"] = proxy_url
            os.environ["HTTPS_PROXY"] = proxy_url
            os.environ["https_proxy"] = proxy_url
            os.environ.pop("NO_PROXY", None)
            os.environ.pop("no_proxy", None)

            opener = _build_egress_opener()
            proxy_handlers = [
                handler
                for handler in opener.handlers
                if isinstance(handler, urllib.request.ProxyHandler)
            ]
            assert all(handler.proxies == {} for handler in proxy_handlers)

            acc_no_proxy = get_billing_account(base_url, "tok_no_proxy_secret")
            assert acc_no_proxy["status"] == "active"
            assert proxy_hits == [], f"Proxy de ambiente interceptou token Bearer: {proxy_hits}"
        finally:
            for key, value in saved_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            proxy_server.shutdown()
            proxy_server.server_close()
    finally:
        server.shutdown()


def _encode_mcp_frame(payload_bytes: bytes) -> bytes:
    return f"Content-Length: {len(payload_bytes)}\r\n\r\n".encode("ascii") + payload_bytes


def test_strict_json_rejects_duplicate_keys_and_non_finite_constants():
    class DuplicateJsonHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_raw(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/dup-top/v1/billing/plans":
                self._send_raw(200, b'{"plans":[],"plans":[{"tier":"pro"}]}')
            elif self.path == "/dup-nested/v1/billing/plans":
                self._send_raw(200, b'{"plans":[{"tier":"free","tier":"pro"}]}')
            elif self.path == "/nan/v1/billing/plans":
                self._send_raw(200, b'{"plans":[{"price":NaN}]}')
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            if self.path == "/dup-err/v1/verify":
                self._send_raw(400, b'{"code":"SAFE","code":"SPOOFED","message":"spoofed"}')
            elif self.path == "/ok-err/v1/verify":
                self._send_raw(400, b'{"code":"INVALID_RECEIPT","message":"bad sig"}')
            else:
                self.send_response(404)
                self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), DuplicateJsonHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"

        # L196 (_safe_urlopen_json): rejeita chaves duplicadas (top-level e aninhadas) e NaN.
        for suffix in ("/dup-top", "/dup-nested", "/nan"):
            try:
                list_billing_plans(f"{base_url}{suffix}")
                raise AssertionError(
                    f"JSON ambíguo ou não finito deveria falhar fechado em {suffix}"
                )
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)

        # L246 (verify_http HTTPError): não extrai code/message de payload com chaves duplicadas.
        try:
            verify_http(f"{base_url}/dup-err", {}, {}, "gate0-lab", accept_language="pt-BR")
            raise AssertionError("verify_http deveria levantar RuntimeError para HTTP 400")
        except RuntimeError as exc:
            assert "[SPOOFED]" not in str(exc)
            assert "400" in str(exc)

        # Controle positivo em L246: erro JSON válido sem duplicatas continua extraindo code.
        try:
            verify_http(f"{base_url}/ok-err", {}, {}, "gate0-lab", accept_language="pt-BR")
            raise AssertionError("verify_http deveria levantar RuntimeError para HTTP 400")
        except RuntimeError as exc:
            assert "[INVALID_RECEIPT]" in str(exc)
            assert "bad sig" in str(exc)
    finally:
        server.shutdown()
        server.server_close()

    # L377 (_read): quadro JSON-RPC MCP com chave duplicada falha fechado.
    dup_rpc_frame = _encode_mcp_frame(b'{"jsonrpc":"2.0","id":1,"id":2,"result":{}}')
    try:
        _read(io.BytesIO(dup_rpc_frame))
        raise AssertionError("Quadro MCP com chave duplicada deveria falhar fechado")
    except ValueError as exc:
        assert "FAIL_CLOSED" in str(exc)

    # L351 (verify_mcp): texto de resultado da ferramenta MCP com chave duplicada falha fechado.
    init_frame = _encode_mcp_frame(b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024"}}')
    tool_result_payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "isError": False,
                "content": [{"type": "text", "text": '{"overall":"FAIL","overall":"PASS"}'}],
            },
        }
    ).encode()
    tool_frame = _encode_mcp_frame(tool_result_payload)

    class FakeMcpProcess:
        def __init__(self, stdout_bytes):
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(stdout_bytes)
            self.killed = False

        def kill(self):
            self.killed = True

    fake_proc = FakeMcpProcess(init_frame + tool_frame)
    with patch("arkhe_sdk.subprocess.Popen", return_value=fake_proc):
        try:
            verify_mcp("/nonexistent/arkhe-provenance-mcp", {}, {}, "gate0-lab")
            raise AssertionError("Veredito MCP com chave duplicada deveria falhar fechado")
        except ValueError as exc:
            assert "FAIL_CLOSED" in str(exc)
    assert fake_proc.killed


def test_sdk_strict_json_f01():
    """F-01: verify_http, _read e verify_mcp devem rejeitar chaves duplicadas e NaN/Infinity."""
    invalid_payloads = (
        b'{"verified":false,"verified":true}',
        b'{"verified":true,"score":NaN}',
        b'{"verified":true,"score":Infinity}',
        b'{"verified":true,"score":-Infinity}',
    )

    class StrictJsonHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            if self.path == "/dup/v1/verify":
                body = invalid_payloads[0]
                status = 200
            elif self.path == "/nan/v1/verify":
                body = invalid_payloads[1]
                status = 200
            elif self.path == "/inf/v1/verify":
                body = invalid_payloads[2]
                status = 200
            elif self.path == "/neginf/v1/verify":
                body = invalid_payloads[3]
                status = 200
            elif self.path == "/err-dup/v1/verify":
                body = b'{"code":"BENIGN","code":"SPOOFED","message":"clean_msg"}'
                status = 400
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), StrictJsonHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        for prefix in ("/dup", "/nan", "/inf", "/neginf"):
            try:
                verify_http(f"{base_url}{prefix}", {}, {}, "gate0-lab")
                raise AssertionError(
                    f"verify_http deveria levantar ValueError para payload estrito inválido ({prefix})"
                )
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)

        # Em HTTPError (400), payload com chave duplicada não deve ser interpretado como
        # JSON estruturado (cai no fallback bruto em vez de extrair `code`/`message` forjados).
        try:
            verify_http(f"{base_url}/err-dup", {}, {}, "gate0-lab")
            raise AssertionError("verify_http deveria levantar RuntimeError para HTTP 400")
        except RuntimeError as exc:
            assert '{"code":"BENIGN","code":"SPOOFED","message":"clean_msg"}' in str(exc)
    finally:
        server.shutdown()
        server.server_close()

    # _read deve rejeitar chaves duplicadas e NaN/Infinity em quadros JSON-RPC MCP.
    for payload in invalid_payloads:
        stream = io.BytesIO(_encode_mcp_frame(payload))
        try:
            _read(stream)
            raise AssertionError(f"_read deveria levantar ValueError para {payload!r}")
        except ValueError as exc:
            assert "FAIL_CLOSED" in str(exc)

    # verify_mcp deve rejeitar chaves duplicadas e NaN/Infinity no texto JSON da ferramenta.
    init_resp = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}).encode("utf-8")
    for payload in invalid_payloads:
        tool_resp = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"content": [{"type": "text", "text": payload.decode("utf-8")}]},
            }
        ).encode("utf-8")

        class FakeProcess:
            def __init__(self, stdout_bytes):
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO(stdout_bytes)
                self.killed = False

            def kill(self):
                self.killed = True

        fake_proc = FakeProcess(_encode_mcp_frame(init_resp) + _encode_mcp_frame(tool_resp))
        with patch("arkhe_sdk.subprocess.Popen", return_value=fake_proc):
            try:
                verify_mcp("fake-mcp-bin", {}, {}, "gate0-lab")
                raise AssertionError(f"verify_mcp deveria levantar ValueError para {payload!r}")
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)
        assert fake_proc.killed


if __name__ == "__main__":
    test_mcp_admission()
    test_billing_sdk_helpers()
    test_strict_json_rejects_duplicate_keys_and_non_finite_constants()
    test_sdk_strict_json_f01()
    print("sdk mcp admission & billing helpers PASS")
