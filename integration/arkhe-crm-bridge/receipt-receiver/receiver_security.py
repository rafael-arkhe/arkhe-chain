"""Segurança de entrada (F0.1), proteção anti-SSRF e carregamento Vault do receipt-receiver.

Módulo de contrato e utilitários de segurança extraído de `server.py`:
  - Codificação/decodificação base64url;
  - Parsing estrito F0.1 para JSON e `application/x-www-form-urlencoded`;
  - Validação anti-SSRF e anti-DNS-rebinding de URLs de webhook dead-letter;
  - Handler HTTP fail-closed que bloqueia redirecionamentos 3xx;
  - Dataclass `ReceiverConfig` e carregamento de configuração Vault (`load_vault_config`).
"""

from __future__ import annotations

import ipaddress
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
    """Codifica bytes em base64url sem padding."""
    raise NotImplementedError("Implementação movida no Commit 2")


def _b64url_decode(encoded: str) -> bytes:
    """Decodifica string base64url restaurando padding."""
    raise NotImplementedError("Implementação movida no Commit 2")


def _parse_strict_form_urlencoded(raw: bytes) -> dict[str, str]:
    """Faz parsing estrito fail-closed de formulário OAuth rejeitando chaves duplicadas."""
    raise NotImplementedError("Implementação movida no Commit 2")


def _strict_json_loads(raw: str) -> Any:
    """Self-contained F0.1 strict JSON decoder (UTF-8 strict, NFC, no duplicate keys, no NaN/Inf)."""
    raise NotImplementedError("Implementação movida no Commit 2")


def validate_webhook_url(
    url: str,
    *,
    allow_loopback: bool = True,
    resolver: DnsResolver | None = None,
) -> str:
    """Valida URL de webhook dead-letter em modo fail-closed contra SSRF e DNS rebinding."""
    raise NotImplementedError("Implementação movida no Commit 2")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler that blocks all HTTP 3xx webhook redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise NotImplementedError("Implementação movida no Commit 2")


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
    raise NotImplementedError("Implementação movida no Commit 2")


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
