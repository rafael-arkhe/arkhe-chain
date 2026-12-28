"""Segurança de entrada (F0.1), proteção anti-SSRF e carregamento Vault do receipt-receiver.

Módulo de contrato e utilitários de segurança extraído de `server.py`:
  - Codificação/decodificação base64url;
  - Parsing estrito F0.1 para JSON e `application/x-www-form-urlencoded`;
  - Validação anti-SSRF e anti-DNS-rebinding de URLs de webhook dead-letter;
  - Handler HTTP fail-closed que bloqueia redirecionamentos 3xx;
  - Dataclass `ReceiverConfig` e carregamento de configuração Vault (`load_vault_config`).
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import socket
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REQUIRED_SCOPE = "receipts:write"
ALLOWED_VAULT_ROOT_KEYS = frozenset(
    {
        "clients",
        "signing_secret",
        "issuer",
        "audience",
        "token_ttl_seconds",
        "dead_letter_webhook_url",
    }
)
ALLOWED_OAUTH_CLIENT_KEYS = frozenset({"secret", "scopes"})
ALLOWED_TOKEN_REQUEST_KEYS = frozenset({"grant_type", "client_id", "client_secret", "scope"})

DnsResolver = Callable[[str, int], Iterable[str]]

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
    }
)
FORBIDDEN_WEBHOOK_IP_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.IPv4Network("169.254.169.254/32"),  # Cloud IMDSv4
    ipaddress.IPv4Network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.IPv4Network("0.0.0.0/8"),  # Unspecified / "this" network
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC 4193)
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 (RFC 6052)
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _reject_non_finite_constant(token: str) -> Any:
    """Fail closed on non-finite JSON constants (NaN, Infinity, -Infinity) under F0.1."""
    raise ValueError(f"Non-finite JSON constant forbidden under F0.1: {token!r}")


def _parse_finite_float(token: str) -> float:
    """Fail closed on JSON floats that overflow to non-finite values under F0.1."""
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float forbidden under F0.1: {token!r}")
    return val


def _normalize_utf8_nfc_str(value: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid UTF-8 string forbidden under F0.1: {exc}") from exc
    return unicodedata.normalize("NFC", value)


def _parse_strict_form_urlencoded(raw: bytes) -> dict[str, str]:
    """Faz parsing estrito fail-closed de formulário OAuth rejeitando chaves duplicadas."""
    text = raw.decode("utf-8", errors="strict")
    pairs = urllib.parse.parse_qsl(text, keep_blank_values=False, strict_parsing=True)
    params: dict[str, str] = {}
    for raw_key, raw_value in pairs:
        key = _normalize_utf8_nfc_str(raw_key)
        if key in params:
            raise ValueError(f"FAIL_CLOSED: chave duplicada em formulário OAuth: {key!r}")
        if key not in ALLOWED_TOKEN_REQUEST_KEYS:
            raise ValueError(f"FAIL_CLOSED: chave desconhecida em formulário OAuth: {key!r}")
        params[key] = _normalize_utf8_nfc_str(raw_value)
    return params


def _normalize_nfc_value(value: Any) -> Any:
    if isinstance(value, str):
        return _normalize_utf8_nfc_str(value)
    if isinstance(value, list):
        return [_normalize_nfc_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _normalize_nfc_value(v) for k, v in value.items()}
    return value


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys and post-NFC key collisions under F0.1."""
    result: dict[str, Any] = {}
    for raw_key, raw_val in pairs:
        norm_key = _normalize_utf8_nfc_str(raw_key)
        if norm_key in result:
            raise ValueError(
                f"Duplicate or NFC-colliding JSON key forbidden under F0.1: {norm_key!r}"
            )
        result[norm_key] = raw_val
    return result


def _strict_json_loads(raw: str) -> Any:
    """Self-contained F0.1 strict JSON decoder (UTF-8 strict, NFC, no duplicate keys, no NaN/Inf)."""
    if not isinstance(raw, str):
        raise ValueError(f"Strict JSON input must be str, got {type(raw).__name__}")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid UTF-8 JSON input forbidden under F0.1: {exc}") from exc
    parsed = json.loads(
        raw,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_strict_object_pairs_hook,
    )
    return _normalize_nfc_value(parsed)


def _parse_webhook_ip(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = hostname.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_forbidden_webhook_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> bool:
    if any(ip.version == net.version and ip in net for net in FORBIDDEN_WEBHOOK_IP_NETWORKS):
        return True
    if ip.is_loopback:
        return not allow_loopback
    return (
        ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved
    )


def _resolve_webhook_host_ips(
    host: str,
    port: int,
    resolver: DnsResolver | None,
) -> tuple[str, ...]:
    try:
        if resolver is None:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            raw_ips: Iterable[str] = (str(info[4][0]) for info in infos)
        else:
            raw_ips = resolver(host, port)
        deduped = tuple(dict.fromkeys(str(addr).strip() for addr in raw_ips if str(addr).strip()))
    except OSError as exc:
        raise ValueError(
            f"FAIL_CLOSED: falha na resolução DNS do webhook para {host!r}: {exc}"
        ) from exc
    if not deduped:
        raise ValueError(
            f"FAIL_CLOSED: resolução DNS do webhook retornou lista vazia para {host!r}"
        )
    return deduped


def validate_webhook_url(
    url: str,
    *,
    allow_loopback: bool = True,
    resolver: DnsResolver | None = None,
) -> str:
    """Valida URL de webhook dead-letter em modo fail-closed contra SSRF e DNS rebinding.

    Bloqueia faixas privadas (`is_private`: RFC1918 + ULA `fc00::/7`), CGNAT
    (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), não
    especificadas, multicast, reservadas, IPv4-mapped IPv6 (`::ffff:0:0/96`),
    NAT64 (`64:ff9b::/96`) e metadados cloud (`169.254.169.254`, `fd00:ec2::254`,
    `100.100.100.200`), além de validar todos os IPs retornados via DNS
    (`socket.getaddrinfo` ou `resolver` injetado), permitindo loopback apenas
    quando explicitamente autorizado (`allow_loopback=True`).
    """
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("FAIL_CLOSED: Webhook URL must not be empty.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("FAIL_CLOSED: Webhook URL contains forbidden control characters.")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"FAIL_CLOSED: Unsupported webhook URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("FAIL_CLOSED: Webhook URL must not contain embedded credentials.")
    host = parsed.hostname
    if not host:
        raise ValueError("FAIL_CLOSED: Webhook URL must include a hostname.")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"FAIL_CLOSED: Invalid webhook URL port: {exc}") from exc
    port = parsed_port if parsed_port is not None else (443 if scheme == "https" else 80)

    host_clean = host.rstrip(".").lower()
    if host_clean in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"FAIL_CLOSED: Webhook URL targets blocked metadata host: {host!r}")

    ip = _parse_webhook_ip(host_clean)
    is_explicit_loopback = (
        host_clean == "localhost"
        or host_clean.endswith(".localhost")
        or (ip is not None and ip.is_loopback)
    )
    if scheme != "https" and not (allow_loopback and is_explicit_loopback):
        raise ValueError("FAIL_CLOSED: Non-loopback webhook URLs must use https://.")

    if ip is not None:
        if _is_forbidden_webhook_ip(ip, allow_loopback=allow_loopback):
            raise ValueError(f"FAIL_CLOSED: Webhook URL targets blocked IP: {ip}")
    else:
        resolved_addrs = _resolve_webhook_host_ips(host_clean, port, resolver)
        allow_loopback_for_host = allow_loopback and is_explicit_loopback
        for addr in resolved_addrs:
            resolved_ip = _parse_webhook_ip(addr)
            if resolved_ip is None or _is_forbidden_webhook_ip(
                resolved_ip, allow_loopback=allow_loopback_for_host
            ):
                raise ValueError(
                    f"FAIL_CLOSED: Webhook DNS for {host!r} resolved to blocked IP: {addr!r}"
                )

    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler that blocks all HTTP 3xx webhook redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled for webhook egress ({code})",
            headers,
            fp,
        )


@dataclass
class ReceiverConfig:
    db_path: Path
    signing_secret: bytes
    clients: dict[str, dict[str, Any]]
    issuer: str = "https://receipts.arkhe.internal"
    audience: str = "arkhe-crm-receipt-receiver"
    token_ttl_seconds: int = 300
    dead_letter_webhook_url: str = ""


def load_vault_config(
    *,
    db_path: Path,
    vault_file: Path | None = None,
    clients_json: str | None = None,
    signing_secret: str | None = None,
    dead_letter_webhook_url: str = "",
) -> ReceiverConfig:
    """Load OAuth client credentials and token signing secret from vault mount or env."""
    raw_vault: dict[str, Any] = {}
    if vault_file is not None and vault_file.is_file():
        loaded_vault = _strict_json_loads(vault_file.read_text(encoding="utf-8"))
        if not isinstance(loaded_vault, dict):
            raise ValueError("Vault credentials file must contain a JSON object.")
        unknown_vault_keys = set(loaded_vault.keys()) - ALLOWED_VAULT_ROOT_KEYS
        if unknown_vault_keys:
            raise ValueError(f"Unknown vault configuration keys: {sorted(unknown_vault_keys)}")
        raw_vault = loaded_vault

    clients_raw = raw_vault.get("clients")
    if clients_raw is None and clients_json:
        clients_raw = _strict_json_loads(clients_json)
    if not isinstance(clients_raw, dict) or not clients_raw:
        raise ValueError("Vault credentials must define at least one OAuth client under 'clients'.")

    clients: dict[str, dict[str, Any]] = {}
    for client_id, meta in clients_raw.items():
        if not isinstance(meta, dict):
            raise ValueError(f"Invalid OAuth client entry for {client_id!r}")
        unknown_client_keys = set(meta.keys()) - ALLOWED_OAUTH_CLIENT_KEYS
        if unknown_client_keys:
            raise ValueError(
                f"Unknown OAuth client keys for {client_id!r}: {sorted(unknown_client_keys)}"
            )
        if not isinstance(meta.get("secret"), str) or not meta["secret"]:
            raise ValueError(f"Invalid OAuth client entry for {client_id!r}")
        scopes = meta.get("scopes", [REQUIRED_SCOPE])
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            raise ValueError(f"Invalid scopes for OAuth client {client_id!r}")
        clients[client_id] = {"secret": meta["secret"], "scopes": set(scopes)}

    secret_str = signing_secret or raw_vault.get("signing_secret") or ""
    if len(secret_str) < 32:
        raise ValueError("Token signing_secret must be at least 32 characters.")

    resolved_webhook_url = (
        dead_letter_webhook_url or str(raw_vault.get("dead_letter_webhook_url", ""))
    ).strip()
    if resolved_webhook_url:
        resolved_webhook_url = validate_webhook_url(resolved_webhook_url)

    return ReceiverConfig(
        db_path=db_path,
        signing_secret=secret_str.encode("utf-8"),
        clients=clients,
        issuer=str(raw_vault.get("issuer", "https://receipts.arkhe.internal")),
        audience=str(raw_vault.get("audience", "arkhe-crm-receipt-receiver")),
        token_ttl_seconds=int(raw_vault.get("token_ttl_seconds", 300)),
        dead_letter_webhook_url=resolved_webhook_url,
    )


__all__ = [
    "ALLOWED_OAUTH_CLIENT_KEYS",
    "ALLOWED_TOKEN_REQUEST_KEYS",
    "ALLOWED_VAULT_ROOT_KEYS",
    "DnsResolver",
    "FORBIDDEN_WEBHOOK_IP_NETWORKS",
    "REQUIRED_SCOPE",
    "ReceiverConfig",
    "_NoRedirectHandler",
    "_b64url_decode",
    "_b64url_encode",
    "_parse_strict_form_urlencoded",
    "_strict_json_loads",
    "load_vault_config",
    "validate_webhook_url",
]
