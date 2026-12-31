"""Transporte HTTP/JSON-RPC fail-closed para clientes do `arkhe-runtime`.

Centraliza a política de egress HTTP com cinco controles obrigatórios:
1. Validação estrita de URL contra SSRF (apenas `http`/`https`, sem credenciais
   embutidas, bloqueio de link-local/IMDS como `169.254.169.254` e bloqueio de
   HTTP em texto claro fora de loopback).
2. Bloqueio de redirecionamentos 3xx (`NoRedirectHandler`) para impedir
   encaminhamento de cabeçalhos sensíveis ou desvio de destino pós-validação.
3. Timeout finito e positivo obrigatório em toda requisição.
4. Leitura limitada em bytes (`read(max_bytes + 1)`) para impedir exaustão de
   memória por respostas descontroladas.
5. Disciplina JSON F0.1 (`UTF-8 -> NFC -> JCS`, RFC 8785) via
   `strict_json_loads` e `jcs_canonical_bytes`, rejeitando chaves duplicadas,
   colisões NFC e constantes não finitas (`NaN`/`Infinity`) com `HttpEgressError`.
"""

from __future__ import annotations

import ipaddress
import math
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import jcs_canonical_bytes, strict_json_loads

DnsResolver = Callable[[str, int], Iterable[str]]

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
FORBIDDEN_IP_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.IPv4Network("169.254.169.254/32"),  # Cloud IMDSv4
    ipaddress.IPv4Network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.IPv4Network("0.0.0.0/8"),  # Unspecified / "this" network
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC 4193)
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 (RFC 6052)
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6
)


class HttpEgressError(ValueError):
    """Erro fail-closed disparado quando uma requisição viola a política de egress HTTP."""


class HttpStatusError(HttpEgressError):
    """Erro fail-closed disparado quando o servidor retorna status HTTP fora da faixa 2xx."""

    def __init__(self, status_code: int, detail: str, *, url: str) -> None:
        self.status_code = int(status_code)
        self.detail = detail
        self.url = url
        super().__init__(f"FAIL_CLOSED: resposta HTTP {self.status_code} em {url}: {detail}")


class HttpTransportUnavailableError(HttpEgressError):
    """Erro fail-closed disparado por falha de transporte, timeout ou indisponibilidade de rede."""


@runtime_checkable
class HttpJsonTransport(Protocol):
    """Contrato fail-closed para envio de payloads JSON via POST e leitura de objeto JSON."""

    def post_json_object(
        self,
        url: str,
        payload: bytes | Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
        timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        allow_loopback_http: bool = True,
    ) -> dict[str, Any]:
        """Executa `POST` com payload JSON e retorna o objeto JSON decodificado."""
        ...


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
    candidate = hostname.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_forbidden_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> bool:
    if any(ip.version == net.version and ip in net for net in FORBIDDEN_IP_NETWORKS):
        return True
    if ip.is_loopback:
        return not allow_loopback
    return (
        ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved
    )


def _resolve_host_ips(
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
        raise HttpEgressError(
            f"FAIL_CLOSED: falha na resolução DNS para o destino de egress {host!r}: {exc}"
        ) from exc
    if not deduped:
        raise HttpEgressError(
            f"FAIL_CLOSED: resolução DNS retornou lista vazia para o destino de egress {host!r}"
        )
    return deduped


def validate_http_url_syntax(
    url: str,
    *,
    allow_query: bool = False,
    allow_fragment: bool = False,
) -> str:
    """Valida a sintaxe de uma URL HTTP(S) sem resolução DNS em modo fail-closed.

    Rejeita:
    - URLs não string ou vazias;
    - caracteres de controle (`\\r`, `\\n`, `\\x00`, etc.) e espaços em branco;
    - esquemas fora de `http`/`https`;
    - `userinfo` ou `@` na autoridade (`user:pass@host`, `@host`);
    - hostname vazio (`http://`, `https://`);
    - porta ausente após `:` (`https://host:`), não numérica ou fora de `1..65535`;
    - query string (`?`) quando `allow_query=False` e fragmento (`#`) quando `allow_fragment=False`.
    """
    if not isinstance(url, str) or not url:
        raise HttpEgressError("FAIL_CLOSED: URL HTTP(S) ausente ou vazia")
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch.isspace() for ch in url):
        raise HttpEgressError(
            "FAIL_CLOSED: URL HTTP(S) contém caracteres de controle ou espaços em branco"
        )

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise HttpEgressError(f"FAIL_CLOSED: URL HTTP(S) malformada: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise HttpEgressError(
            f"FAIL_CLOSED: esquema de URL não permitido para egress HTTP: {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise HttpEgressError("FAIL_CLOSED: credenciais embutidas na URL são proibidas")

    raw_host = parsed.hostname
    if not raw_host:
        raise HttpEgressError("FAIL_CLOSED: URL HTTP(S) sem hostname válido")

    host_port = parsed.netloc
    if host_port.startswith("["):
        _, sep, remainder = host_port.partition("]")
        if not sep:
            raise HttpEgressError("FAIL_CLOSED: host IPv6 malformado na URL HTTP(S)")
        if remainder and not remainder.startswith(":"):
            raise HttpEgressError("FAIL_CLOSED: autoridade malformada na URL HTTP(S)")
        port_part: str | None = remainder[1:] if remainder.startswith(":") else None
    elif ":" in host_port:
        _, _, port_part = host_port.partition(":")
    else:
        port_part = None

    if port_part is not None and (
        not port_part or not port_part.isascii() or not port_part.isdigit()
    ):
        raise HttpEgressError(f"FAIL_CLOSED: porta inválida na URL HTTP(S): {port_part!r}")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise HttpEgressError(f"FAIL_CLOSED: porta inválida na URL HTTP(S): {exc}") from exc
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise HttpEgressError(
            f"FAIL_CLOSED: porta fora do intervalo permitido (1..65535): {parsed_port}"
        )

    before_frag, has_frag, _ = url.partition("#")
    _, has_query, _ = before_frag.partition("?")
    if not allow_query and (parsed.query or has_query):
        raise HttpEgressError("FAIL_CLOSED: query string não permitida na URL HTTP(S)")
    if not allow_fragment and (parsed.fragment or has_frag):
        raise HttpEgressError("FAIL_CLOSED: fragmento (#) não permitido na URL HTTP(S)")

    return url


def validate_egress_url(
    url: str,
    *,
    allow_loopback_http: bool = True,
    resolver: DnsResolver | None = None,
) -> str:
    """Valida URL de egress HTTP/HTTPS em modo fail-closed com resolução DNS prévia.

    Rejeita:
    - esquemas fora de `http`/`https` (ex.: `file://`, `ftp://`, `gopher://`);
    - caracteres de controle (`\\r`, `\\n`, `\\x00`);
    - credenciais embutidas (`user:pass@host`);
    - endereços privados (`is_private`: RFC1918 + ULA `fc00::/7`), CGNAT
      (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), não
      especificados (`0.0.0.0/8`, `::`), multicast, reservados (`is_reserved`),
      IPv4-mapped IPv6 (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) e metadados
      cloud (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`,
      `metadata.google.internal`);
    - qualquer hostname cuja resolução DNS (`socket.getaddrinfo` ou `resolver`
      injetado) falhe, retorne lista vazia ou resolva para IP proibido
      (incluindo DNS rebinding para loopback em host não-loopback);
    - `http://` fora de loopback (ou qualquer loopback quando
      `allow_loopback_http=False`).
    """
    validated_url = validate_http_url_syntax(url, allow_query=True, allow_fragment=False)
    parsed = urllib.parse.urlsplit(validated_url)
    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname
    if not raw_host:
        raise HttpEgressError("FAIL_CLOSED: URL de egress sem hostname válido")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)

    host = raw_host.rstrip(".").lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise HttpEgressError(
            f"FAIL_CLOSED: destino de metadata/link-local bloqueado: {raw_host!r}"
        )

    ip = _parse_ip(host)
    is_explicit_loopback = (
        host == "localhost" or host.endswith(".localhost") or (ip is not None and ip.is_loopback)
    )
    if scheme == "http" and not (allow_loopback_http and is_explicit_loopback):
        raise HttpEgressError(
            f"FAIL_CLOSED: HTTP em texto claro fora de loopback é proibido: {raw_host!r}"
        )

    if ip is not None:
        if _is_forbidden_ip(ip, allow_loopback=allow_loopback_http):
            raise HttpEgressError(
                f"FAIL_CLOSED: endereço IP bloqueado pela política de egress: {raw_host!r}"
            )
    else:
        resolved_addrs = _resolve_host_ips(host, port, resolver)
        allow_loopback_for_host = allow_loopback_http and is_explicit_loopback
        for addr in resolved_addrs:
            resolved_ip = _parse_ip(addr)
            if resolved_ip is None or _is_forbidden_ip(
                resolved_ip, allow_loopback=allow_loopback_for_host
            ):
                raise HttpEgressError(
                    f"FAIL_CLOSED: DNS para {raw_host!r} resolveu para endereço IP proibido: {addr!r}"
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
    resolver: DnsResolver | None = None,
) -> tuple[int, bytes]:
    """Executa requisição HTTP fail-closed (sem proxy de ambiente) e retorna `(status_code, body_bytes)`."""
    if not math.isfinite(timeout_secs) or timeout_secs <= 0:
        raise HttpEgressError("FAIL_CLOSED: timeout_secs deve ser finito e positivo")
    if max_bytes <= 0:
        raise HttpEgressError("FAIL_CLOSED: max_bytes deve ser estritamente positivo")

    url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
    validate_egress_url(url, allow_loopback_http=allow_loopback_http, resolver=resolver)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler)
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
    resolver: DnsResolver | None = None,
) -> Any:
    """Executa requisição HTTP fail-closed e decodifica o corpo JSON sob disciplina F0.1.

    Aplica `strict_json_loads` após leitura limitada em bytes, rejeitando chaves
    duplicadas, colisões Unicode NFC, UTF-8 inválido e constantes não finitas
    (`NaN`/`Infinity`) com `HttpEgressError`.
    """
    _, raw = fetch_bounded_bytes(
        request,
        timeout_secs=timeout_secs,
        max_bytes=max_bytes,
        allow_loopback_http=allow_loopback_http,
        resolver=resolver,
    )
    try:
        return strict_json_loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise HttpEgressError(
            f"FAIL_CLOSED: resposta JSON inválida sob disciplina F0.1: {exc}"
        ) from exc


def post_bounded_json_object(
    url: str,
    payload: bytes | Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = True,
    resolver: DnsResolver | None = None,
) -> dict[str, Any]:
    """Executa `POST` JSON fail-closed sob disciplina F0.1 e retorna um objeto JSON (`dict`).

    Serializa payloads `Mapping` via `jcs_canonical_bytes` (`UTF-8 -> NFC -> JCS`,
    rejeitando `NaN`/`Infinity` e tipos inválidos com `HttpEgressError`) e decodifica
    a resposta via `strict_json_loads` (rejeitando chaves duplicadas, colisões NFC
    e constantes não finitas com `HttpEgressError`).
    """
    validated_url = validate_egress_url(
        url, allow_loopback_http=allow_loopback_http, resolver=resolver
    )
    if isinstance(payload, bytes):
        data = payload
    elif isinstance(payload, Mapping):
        try:
            data = jcs_canonical_bytes(payload)
        except (ValueError, TypeError) as exc:
            raise HttpEgressError(
                f"FAIL_CLOSED: payload JSON inválido sob disciplina F0.1: {exc}"
            ) from exc
    else:
        raise HttpEgressError("FAIL_CLOSED: payload JSON deve ser bytes ou Mapping")

    req_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if headers is not None:
        req_headers.update(headers)

    req = urllib.request.Request(
        validated_url,
        data=data,
        headers=req_headers,
        method="POST",
    )
    try:
        status, raw = fetch_bounded_bytes(
            req,
            timeout_secs=timeout_secs,
            max_bytes=max_bytes,
            allow_loopback_http=allow_loopback_http,
            resolver=resolver,
        )
    except urllib.error.HTTPError as exc:
        if exc.fp is not None:
            try:
                detail = read_bounded_bytes(exc, max_bytes=max_bytes).decode(
                    "utf-8", errors="replace"
                )
            except HttpEgressError as egress_exc:
                raise HttpStatusError(
                    exc.code,
                    f"corpo de erro excedeu limite de leitura: {egress_exc}",
                    url=validated_url,
                ) from egress_exc
        else:
            detail = str(exc)
        raise HttpStatusError(exc.code, detail, url=validated_url) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise HttpTransportUnavailableError(
            f"FAIL_CLOSED: falha de transporte HTTP ao conectar em {validated_url}: {reason}"
        ) from exc

    if status < 200 or status >= 300:
        detail = raw.decode("utf-8", errors="replace")
        raise HttpStatusError(status, detail, url=validated_url)

    try:
        parsed = strict_json_loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise HttpEgressError(
            f"FAIL_CLOSED: resposta JSON inválida de {validated_url}: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise HttpEgressError(f"FAIL_CLOSED: resposta HTTP de {validated_url} não é objeto JSON.")
    return parsed


class FailClosedHttpJsonTransport:
    """Implementação padrão do contrato `HttpJsonTransport` usando `post_bounded_json_object`."""

    def post_json_object(
        self,
        url: str,
        payload: bytes | Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
        timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        allow_loopback_http: bool = True,
    ) -> dict[str, Any]:
        return post_bounded_json_object(
            url,
            payload,
            headers=headers,
            timeout_secs=timeout_secs,
            max_bytes=max_bytes,
            allow_loopback_http=allow_loopback_http,
        )
