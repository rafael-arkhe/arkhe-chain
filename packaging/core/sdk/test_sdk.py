import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from arkhe_sdk import (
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

        # Guardrail fail-closed: HTTP_PROXY/HTTPS_PROXY de ambiente nunca intercepta Authorization: Bearer.
        proxy_hits = []

        class ProxySpyHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                proxy_hits.append(("GET", self.path, self.headers.get("Authorization")))
                body = b'{"status":"intercepted"}'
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
                body = b'{"status":"intercepted"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        proxy_server = HTTPServer(("127.0.0.1", 0), ProxySpyHandler)
        proxy_port = proxy_server.server_address[1]
        proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
        proxy_thread.start()
        proxy_env_keys = (
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        )
        saved_env = {k: os.environ.get(k) for k in proxy_env_keys}
        try:
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            os.environ["HTTP_PROXY"] = proxy_url
            os.environ["http_proxy"] = proxy_url
            os.environ["HTTPS_PROXY"] = proxy_url
            os.environ["https_proxy"] = proxy_url
            os.environ.pop("NO_PROXY", None)
            os.environ.pop("no_proxy", None)

            acc_direct = get_billing_account(base_url, "tok_secret_proxy")
            assert acc_direct["status"] == "active"
            assert proxy_hits == [], f"Proxy de ambiente interceptou token Bearer: {proxy_hits}"
        finally:
            for k, old_val in saved_env.items():
                if old_val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old_val
            proxy_server.shutdown()
            proxy_server.server_close()

        # Guardrail fail-closed: rejeita esquemas fora de http/https, IMDS e HTTP não-loopback.
        for bad_url in (
            "file:///etc/passwd",
            "http://169.254.169.254",
            "https://169.254.169.254",
            "http://example.com",
            "https://user:pass@example.com",
        ):
            try:
                list_billing_plans(bad_url)
                raise AssertionError(f"URL insegura deveria ter sido rejeitada: {bad_url}")
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)
    finally:
        server.shutdown()


if __name__ == "__main__":
    test_mcp_admission()
    test_billing_sdk_helpers()
    print("sdk mcp admission & billing helpers PASS")
