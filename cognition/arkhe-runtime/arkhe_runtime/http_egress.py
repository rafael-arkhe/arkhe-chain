"""Transporte HTTP/JSON-RPC fail-closed para clientes do `arkhe-runtime`.

Centraliza a política de egress HTTP com quatro controles obrigatórios:
1. Validação estrita de URL contra SSRF (apenas `http`/`https`, sem credenciais
   embutidas, bloqueio de link-local/IMDS como `169.254.169.254` e bloqueio de
   HTTP em texto claro fora de loopback).
2. Bloqueio de redirecionamentos 3xx (`NoRedirectHandler`) para impedir
   encaminhamento de cabeçalhos sensíveis ou desvio de destino pós-validação.
3. Timeout finito e positivo obrigatório em toda requisição.
4. Leitura limitada em bytes (`read(max_bytes + 1)`) para impedir exaustão de
   memória por respostas descontroladas.
"""

from __future__ import annotations

import ipaddress
import json
import math
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_HTTP_TIMEOUT_SECS: float = 15.0
DEFAULT_MAX_RESPONSE_BYTES: int = 2_097_152

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
    }
)
_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class HttpEgressError(ValueError):
    """Erro fail-closed disparado quando uma requisição viola a política de egress HTTP."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Manipulador `urllib` que rejeita redirecionamentos HTTP 3xx em modo fail-closed."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, msg, headers, newurl
        if fp is not None:
            fp.close()
        raise HttpEgressError(
            f"FAIL_CLOSED: redirecionamento HTTP {code} bloqueado pela política de egress"
        )

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        del req, msg, headers
        if fp is not None:
            fp.close()
        raise HttpEgressError(
            f"FAIL_CLOSED: redirecionamento HTTP {code} bloqueado pela política de egress"
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _parse_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def validate_egress_url(url: str, *, allow_loopback_http: bool = True) -> str:
    """Valida URL de egress HTTP/HTTPS em modo fail-closed.

    Rejeita:
    - esquemas fora de `http`/`https` (ex.: `file://`, `ftp://`, `gopher://`);
    - caracteres de controle (`\\r`, `\\n`, `\\x00`);
    - credenciais embutidas (`user:pass@host`);
    - endereços de metadata/link-local (`169.254.169.254`, `169.254.0.0/16`,
      `[::ffff:169.254.169.254]`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`);
    - endereços não especificados (`0.0.0.0`, `::`) ou multicast;
    - `http://` fora de loopback (ou qualquer `http://` quando `allow_loopback_http=False`).
    """
    if not isinstance(url, str) or not url.strip():
        raise HttpEgressError("FAIL_CLOSED: URL de egress ausente ou vazia")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise HttpEgressError("FAIL_CLOSED: URL de egress contém caracteres de controle")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise HttpEgressError(
            f"FAIL_CLOSED: esquema de URL não permitido para egress HTTP: {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise HttpEgressError("FAIL_CLOSED: credenciais embutidas na URL são proibidas")

    raw_host = parsed.hostname
    if not raw_host:
        raise HttpEgressError("FAIL_CLOSED: URL de egress sem hostname válido")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise HttpEgressError(f"FAIL_CLOSED: porta inválida na URL de egress: {exc}") from exc

    host = raw_host.rstrip(".").lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise HttpEgressError(
            f"FAIL_CLOSED: destino de metadata/link-local bloqueado: {raw_host!r}"
        )

    ip = _parse_ip(host)
    if ip is not None:
        if ip in _BLOCKED_METADATA_IPS or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise HttpEgressError(
                f"FAIL_CLOSED: endereço IP bloqueado pela política de egress: {raw_host!r}"
            )

    is_loopback = (
        host == "localhost" or host.endswith(".localhost") or (ip is not None and ip.is_loopback)
    )
    if scheme == "http" and not (allow_loopback_http and is_loopback):
        raise HttpEgressError(
            f"FAIL_CLOSED: HTTP em texto claro fora de loopback é proibido: {raw_host!r}"
        )

    return url


def read_bounded_bytes(stream: Any, *, max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES) -> bytes:
    """Lê um stream HTTP impondo teto estrito de bytes (`read(max_bytes + 1)`)."""
    if max_bytes <= 0:
        raise HttpEgressError("FAIL_CLOSED: max_bytes deve ser estritamente positivo")
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HttpEgressError(
            f"FAIL_CLOSED: resposta HTTP excedeu o limite máximo de {max_bytes} bytes"
        )
    return bytes(data)


def fetch_bounded_bytes(
    request: urllib.request.Request | str,
    *,
    timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = True,
) -> tuple[int, bytes]:
    """Executa requisição HTTP fail-closed e retorna `(status_code, body_bytes)`."""
    if not math.isfinite(timeout_secs) or timeout_secs <= 0:
        raise HttpEgressError("FAIL_CLOSED: timeout_secs deve ser finito e positivo")
    if max_bytes <= 0:
        raise HttpEgressError("FAIL_CLOSED: max_bytes deve ser estritamente positivo")

    url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
    validate_egress_url(url, allow_loopback_http=allow_loopback_http)

    opener = urllib.request.build_opener(NoRedirectHandler)
    with opener.open(request, timeout=timeout_secs) as response:
        status = int(getattr(response, "status", 200))
        payload = read_bounded_bytes(response, max_bytes=max_bytes)
    return status, payload


def fetch_bounded_json(
    request: urllib.request.Request | str,
    *,
    timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = True,
) -> Any:
    """Executa requisição HTTP fail-closed e decodifica o corpo JSON limitado em bytes."""
    _, raw = fetch_bounded_bytes(
        request,
        timeout_secs=timeout_secs,
        max_bytes=max_bytes,
        allow_loopback_http=allow_loopback_http,
    )
    return json.loads(raw.decode("utf-8"))
