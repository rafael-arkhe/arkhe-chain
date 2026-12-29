"""Vendor client for arkhe-receipt/v1.

A verdict is not an effect and not a payment. Gate 1 is a record outside this module.
"""

import ipaddress
import json
import math
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_SDK_DIR = str(Path(__file__).resolve().parent)
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)
from arkhe_l10n import resolve_locale, t  # noqa: E402

_DEFAULT_TIMEOUT_SECS = 15.0
_DEFAULT_MAX_RESPONSE_BYTES = 2_097_152
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
    }
)
_BLOCKED_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_BLOCKED_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia redirecionamentos 3xx para evitar vazamento de `Authorization: Bearer` e SSRF."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, msg, headers, newurl
        if fp is not None:
            fp.close()
        raise ValueError(
            f"FAIL_CLOSED: redirecionamento HTTP {code} bloqueado para proteger credenciais"
        )

    def http_error_302(self, req, fp, code, msg, headers):
        del req, msg, headers
        if fp is not None:
            fp.close()
        raise ValueError(
            f"FAIL_CLOSED: redirecionamento HTTP {code} bloqueado para proteger credenciais"
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _normalize_ip(raw_ip):
    """Normaliza IP (incluindo remoção de zone-id IPv6 e desembrulho de IPv4-mapped)."""
    candidate = raw_ip.split("%", 1)[0]
    parsed_ip = ipaddress.ip_address(candidate)
    if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
        return parsed_ip.ipv4_mapped
    return parsed_ip


def _is_blocked_egress_ip(ip, *, allow_loopback=False):
    """Retorna True em O(1) se o IP pertencer a metadados, link-local, RFC1918, CGNAT ou ULA."""
    if ip.is_loopback:
        return not allow_loopback
    if (
        ip in _BLOCKED_METADATA_IPS
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
    ):
        return True
    return any(ip in network for network in _BLOCKED_PRIVATE_NETWORKS)


def _validate_egress_url(url, *, allow_loopback_http=True):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("FAIL_CLOSED: URL de egress ausente ou vazia")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise ValueError("FAIL_CLOSED: URL de egress contém caracteres de controle")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"FAIL_CLOSED: esquema de URL não permitido: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("FAIL_CLOSED: credenciais embutidas na URL são proibidas")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("FAIL_CLOSED: URL de egress sem hostname válido")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"FAIL_CLOSED: porta inválida na URL de egress: {exc}") from exc

    host = raw_host.rstrip(".").lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"FAIL_CLOSED: destino de metadata/link-local bloqueado: {raw_host!r}")

    ip = None
    try:
        ip = _normalize_ip(host)
    except ValueError:
        ip = None

    if ip is not None:
        is_loopback = ip.is_loopback
        if _is_blocked_egress_ip(ip, allow_loopback=allow_loopback_http):
            raise ValueError(f"FAIL_CLOSED: endereço IP bloqueado para egress: {raw_host!r}")
        if scheme == "http" and not (allow_loopback_http and is_loopback):
            raise ValueError(
                f"FAIL_CLOSED: HTTP em texto claro fora de loopback é proibido: {raw_host!r}"
            )
        return url

    is_loopback = host == "localhost" or host.endswith(".localhost")
    if scheme == "http" and not (allow_loopback_http and is_loopback):
        raise ValueError(
            f"FAIL_CLOSED: HTTP em texto claro fora de loopback é proibido: {raw_host!r}"
        )

    effective_port = port or (443 if scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(
            f"FAIL_CLOSED: falha ao resolver DNS de egress para {raw_host!r}: {exc}"
        ) from exc

    if not addr_infos:
        raise ValueError(f"FAIL_CLOSED: DNS não retornou endereços para egress: {raw_host!r}")

    allow_resolved_loopback = allow_loopback_http and is_loopback
    for _family, _socktype, _proto, _canonname, sockaddr in addr_infos:
        try:
            resolved_ip = _normalize_ip(sockaddr[0])
        except ValueError as exc:
            raise ValueError(
                f"FAIL_CLOSED: endereço IP inválido retornado pelo DNS para {raw_host!r}"
            ) from exc
        if _is_blocked_egress_ip(resolved_ip, allow_loopback=allow_resolved_loopback):
            raise ValueError(
                f"FAIL_CLOSED: endereço IP resolvido bloqueado para egress: {raw_host!r} -> {resolved_ip}"
            )
    return url


def _read_bounded_bytes(stream, *, max_bytes=_DEFAULT_MAX_RESPONSE_BYTES):
    if max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser estritamente positivo")
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"FAIL_CLOSED: resposta HTTP excedeu o limite máximo de {max_bytes} bytes")
    return data


def _build_egress_opener():
    """Constrói opener urllib para egresso HTTP seguro (sem redirects nem proxy implícito)."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler)


def _loads_strict_json(raw):
    """Faz parsing estrito de JSON, rejeitando chaves duplicadas e constantes não padrão."""

    def _reject_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"FAIL_CLOSED: chave JSON duplicada rejeitada: {key!r}")
            obj[key] = value
        return obj

    def _reject_nonstandard_constant(token):
        raise ValueError(f"FAIL_CLOSED: constante JSON não padrão rejeitada: {token!r}")

    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonstandard_constant,
    )


def _safe_urlopen_json(
    request,
    *,
    timeout_secs=_DEFAULT_TIMEOUT_SECS,
    max_bytes=_DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http=True,
):
    if not math.isfinite(timeout_secs) or timeout_secs <= 0:
        raise ValueError("FAIL_CLOSED: timeout_secs deve ser finito e positivo")
    _validate_egress_url(request.full_url, allow_loopback_http=allow_loopback_http)
    opener = _build_egress_opener()
    with opener.open(request, timeout=timeout_secs) as response:
        raw = _read_bounded_bytes(response, max_bytes=max_bytes)
    return _loads_strict_json(raw.decode("utf-8"))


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
        return _safe_urlopen_json(request)
    except urllib.error.HTTPError as exc:
        raw = _read_bounded_bytes(exc).decode("utf-8", errors="replace").strip()
        code = None
        detail = raw or str(exc.reason)
        if raw:
            try:
                payload = _loads_strict_json(raw)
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
    return _safe_urlopen_json(request)


def get_billing_account(base_url, bearer_token):
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/billing/account",
        headers={"authorization": f"Bearer {bearer_token}"},
        method="GET",
    )
    return _safe_urlopen_json(request)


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
    return _safe_urlopen_json(request)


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
    return _safe_urlopen_json(request)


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
    return _loads_strict_json(response["result"]["content"][0]["text"])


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
    return _loads_strict_json(stdout.read(length).decode())
