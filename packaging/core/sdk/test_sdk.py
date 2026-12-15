import json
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

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            seen.append(("GET", self.path, self.headers.get("Authorization")))
            if self.path == "/v1/billing/plans":
                payload = {"schema": "arkhe-billing-plans/v1", "plans": [{"tier": "pro"}]}
            elif self.path == "/v1/billing/account":
                payload = {"tenant_id": "acme", "plan_tier": "pro", "status": "active"}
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
    finally:
        server.shutdown()


if __name__ == "__main__":
    test_mcp_admission()
    test_billing_sdk_helpers()
    print("sdk mcp admission & billing helpers PASS")
