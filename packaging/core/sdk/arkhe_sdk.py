"""Vendor client for arkhe-receipt/v1.

A verdict is not an effect and not a payment. Gate 1 is a record outside this module.
"""

import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

_SDK_DIR = str(Path(__file__).resolve().parent)
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)
from arkhe_l10n import resolve_locale, t  # noqa: E402

_OPTIONAL_BINDING_KEYS = (
    "subject_sha256",
    "policy_sha256",
    "admission_id",
    "commit_id",
    "artifact_sha256",
    "model_sha256",
    "data_sha256",
    "pipeline_sha256",
    "plan_sha256",
    "output_sha256",
    "action_id",
    "tenant",
    "invariant",
    "expect_invariant",
    "expect_invariant_version",
    "anchor_checkpoint",
    "anchor_inclusion",
)


def verify_http(base_url, receipt, trust, expect_purpose, accept_language=None, **bindings):
    body = {
        "receipt": receipt,
        "trust": trust,
        "expect_purpose": expect_purpose,
    }
    for key in _OPTIONAL_BINDING_KEYS:
        if bindings.get(key) is not None:
            body[key] = bindings[key]
    locale = resolve_locale(accept_language)
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/verify",
        data=json.dumps(body).encode(),
        headers={
            "content-type": "application/json",
            "accept-language": locale,
        },
    )
    try:
        with urllib.request.urlopen(request) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace").strip()
        code = None
        detail = raw or str(exc.reason)
        if raw:
            try:
                payload = json.loads(raw)
                if isinstance(payload, dict):
                    code = payload.get("code")
                    detail = payload.get("message") or payload.get("error") or detail
            except ValueError:
                pass
        if code:
            raise RuntimeError(
                t("sdk.http_error_code", lang=locale, status=exc.code, code=code, detail=detail)
            ) from exc
        raise RuntimeError(
            t("sdk.http_error", lang=locale, status=exc.code, detail=detail)
        ) from exc


def list_billing_plans(base_url):
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/billing/plans",
        method="GET",
    )
    with urllib.request.urlopen(request) as response:
        return json.loads(response.read().decode())


def get_billing_account(base_url, bearer_token):
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/billing/account",
        headers={"authorization": f"Bearer {bearer_token}"},
        method="GET",
    )
    with urllib.request.urlopen(request) as response:
        return json.loads(response.read().decode())


def create_checkout_session(
    base_url,
    bearer_token,
    plan_tier,
    success_url,
    cancel_url,
    currency=None,
):
    body = {
        "plan_tier": plan_tier,
        "success_url": success_url,
        "cancel_url": cancel_url,
    }
    if currency is not None:
        body["currency"] = currency
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/billing/checkout-sessions",
        data=json.dumps(body).encode(),
        headers={
            "content-type": "application/json",
            "authorization": f"Bearer {bearer_token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        return json.loads(response.read().decode())


def create_portal_session(base_url, bearer_token, return_url):
    body = {"return_url": return_url}
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/billing/portal-sessions",
        data=json.dumps(body).encode(),
        headers={
            "content-type": "application/json",
            "authorization": f"Bearer {bearer_token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        return json.loads(response.read().decode())


def verify_mcp(binary, receipt, trust, expect_purpose, **bindings):
    arguments = {
        "receipt": receipt,
        "trust": trust,
        "expect_purpose": expect_purpose,
    }
    for key in _OPTIONAL_BINDING_KEYS:
        if bindings.get(key) is not None:
            arguments[key] = bindings[key]
    process = subprocess.Popen(
        [binary, "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    try:
        _request(process, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        _notify(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        response = _request(
            process,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "verify_receipt", "arguments": arguments},
            },
        )
    finally:
        process.kill()
    if response.get("result", {}).get("isError"):
        content = response["result"].get("content") or []
        msg = content[0].get("text") if content and isinstance(content[0], dict) else ""
        raise RuntimeError(msg or t("sdk.mcp_tool_error"))
    return json.loads(response["result"]["content"][0]["text"])


def _request(process, message):
    _notify(process, message)
    return _read(process.stdout)


def _notify(process, message):
    payload = json.dumps(message).encode()
    process.stdin.write(f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload)
    process.stdin.flush()


def _read(stdout):
    length = None
    while True:
        line = stdout.readline()
        if line == b"":
            raise RuntimeError("servidor MCP fechou stdout")
        if line in (b"\r\n", b"\n"):
            break
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1].strip())
    if length is None:
        raise RuntimeError("quadro MCP sem cabeçalho Content-Length")
    return json.loads(stdout.read(length).decode())
