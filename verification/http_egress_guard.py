"""Guarda compartilhada de egresso HTTP fail-closed para scripts em `verification/`.

Consumida por `verification/preflight/arkhe_preflight.py` e verificadores irmãos para
impor validação anti-SSRF, bloqueio de redirecionamentos, timeouts explícitos de conexão
e leitura, leitura limitada de corpo de resposta e allowlist opcional via variável de
ambiente (`ARKHE_VERIFICATION_EGRESS_ALLOWLIST`).
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any, NoReturn
from urllib.parse import urlsplit

EGRESS_ALLOWLIST_ENV = "ARKHE_VERIFICATION_EGRESS_ALLOWLIST"
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_CONNECT_TIMEOUT_SECS = 5.0
DEFAULT_READ_TIMEOUT_SECS = 15.0

FORBIDDEN_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "metadata.aws.internal",
        "instance-data",
    }
)

_AWS_IMDSV2_IPV6 = ipaddress.IPv6Address("fd00:ec2::254")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_IPV4_LOOPBACK = ipaddress.IPv4Address("127.0.0.1")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_IPV4_LITERAL_CHARS = frozenset("0123456789abcdefABCDEFxX.")


class EgressBlockedError(ValueError):
    """Erro fail-closed levantado quando um destino ou resposta HTTP viola a política de egresso."""


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina AACA/F0.1: {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: chave JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1, stdlib-only).

    Rejeita UTF-8 inválido, constantes não-finitas (`NaN`, `Infinity`, `-Infinity`)
    e chaves duplicadas em objetos JSON (incluindo colisões após normalização NFC).
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
            ) from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
            ) from exc
        text = raw
    else:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON estrita AACA/F0.1 deve ser str/bytes, "
            f"obtido {type(raw).__name__}"
        )

    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
    )


def _normalize_allowlist_entry(entry: str) -> str:
    cleaned = entry.strip().lower()
    if not cleaned:
        return ""
    if cleaned.startswith("["):
        return cleaned
    if ":" in cleaned:
        host, port = cleaned.rsplit(":", 1)
        return f"{host.rstrip('.')}:{port}"
    return cleaned.rstrip(".")


def parse_allowlist_env(
    env_var: str = EGRESS_ALLOWLIST_ENV,
    environ: Mapping[str, str] | None = None,
) -> frozenset[str] | None:
    """Lê a allowlist opcional de hosts a partir da variável de ambiente configurada."""
    env_map = os.environ if environ is None else environ
    raw = env_map.get(env_var)
    if raw is None or not raw.strip():
        return None
    entries = frozenset(
        norm for part in raw.split(",") if (norm := _normalize_allowlist_entry(part))
    )
    return entries or None


def _parse_ip_literal(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    bare = host.strip()
    if bare.startswith("[") and bare.endswith("]"):
        bare = bare[1:-1]
    if not bare:
        return None
    try:
        return ipaddress.ip_address(bare)
    except ValueError:
        pass
    # Trata formas alternativas de IPv4 aceitas por bibliotecas de rede (hex/octal/inteiro).
    if all(ch in _IPV4_LITERAL_CHARS for ch in bare):
        try:
            packed = socket.inet_aton(bare)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def _is_strict_loopback_host(host: str) -> bool:
    normalized = host.rstrip(".").lower()
    if normalized == "localhost":
        return True
    ip = _parse_ip_literal(normalized)
    if isinstance(ip, ipaddress.IPv4Address):
        return ip == _IPV4_LOOPBACK
    if isinstance(ip, ipaddress.IPv6Address):
        return ip == _IPV6_LOOPBACK
    return False


def _is_forbidden_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback_http: bool,
) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip == _AWS_IMDSV2_IPV6:
            return True
        if ip.ipv4_mapped is not None:
            return _is_forbidden_ip(
                ip.ipv4_mapped,
                allow_loopback_http=allow_loopback_http,
            )
        ip_int = int(ip)
        if 0 < ip_int <= 0xFFFFFFFF and ip != _IPV6_LOOPBACK:
            return _is_forbidden_ip(
                ipaddress.IPv4Address(ip_int),
                allow_loopback_http=allow_loopback_http,
            )
        if ip == _IPV6_LOOPBACK:
            return not allow_loopback_http
        return (
            ip.is_link_local
            or ip.is_unspecified
            or ip.is_private
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_loopback
        )

    if ip in _CGNAT_NETWORK:
        return True
    if ip == _IPV4_LOOPBACK:
        return not allow_loopback_http
    return (
        ip.is_link_local
        or ip.is_unspecified
        or ip.is_private
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_loopback
    )


def validate_egress_url(
    url: str,
    *,
    allow_loopback_http: bool = False,
    allowlist: Iterable[str] | None = None,
    allowlist_env: str | None = EGRESS_ALLOWLIST_ENV,
    resolve_dns: bool = False,
) -> str:
    """Valida a URL de egresso HTTP de forma fail-closed contra SSRF, userinfo e allowlist."""
    if not isinstance(url, str) or not url or url.strip() != url:
        raise EgressBlockedError("FAIL_CLOSED: URL de egresso vazia ou com espaços inválidos")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise EgressBlockedError("FAIL_CLOSED: URL de egresso contém caracteres de controle")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise EgressBlockedError(f"FAIL_CLOSED: esquema HTTP(S) obrigatório (recebido: {scheme!r})")

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise EgressBlockedError(
            "FAIL_CLOSED: URL de egresso não pode conter credenciais (userinfo)"
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise EgressBlockedError(f"FAIL_CLOSED: porta inválida na URL de egresso: {exc}") from exc

    raw_host = parsed.hostname or ""
    normalized_host = raw_host.rstrip(".").lower()
    if not normalized_host:
        raise EgressBlockedError("FAIL_CLOSED: URL de egresso sem host válido")

    if normalized_host in FORBIDDEN_METADATA_HOSTS:
        raise EgressBlockedError(
            f"FAIL_CLOSED: host de metadados de nuvem proibido: {normalized_host}"
        )

    ip_literal = _parse_ip_literal(normalized_host)
    if ip_literal is not None and _is_forbidden_ip(
        ip_literal,
        allow_loopback_http=allow_loopback_http,
    ):
        raise EgressBlockedError(f"FAIL_CLOSED: endereço IP de destino proibido: {ip_literal}")

    if scheme == "http" and (
        not allow_loopback_http or not _is_strict_loopback_host(normalized_host)
    ):
        raise EgressBlockedError(
            "FAIL_CLOSED: HTTPS obrigatório fora de loopback estrito explicitamente permitido"
        )

    if (
        resolve_dns
        and ip_literal is None
        and not (allow_loopback_http and normalized_host == "localhost")
    ):
        target_port = port if port is not None else (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(normalized_host, target_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise EgressBlockedError(
                f"FAIL_CLOSED: falha ao resolver DNS para {normalized_host}: {exc}"
            ) from exc
        if not infos:
            raise EgressBlockedError(f"FAIL_CLOSED: DNS sem registros para {normalized_host}")
        for info in infos:
            resolved_ip = _parse_ip_literal(str(info[4][0]))
            if resolved_ip is None or _is_forbidden_ip(
                resolved_ip,
                allow_loopback_http=allow_loopback_http,
            ):
                raise EgressBlockedError(
                    f"FAIL_CLOSED: DNS de {normalized_host} resolveu para IP proibido: {info[4][0]}"
                )

    effective_allowlist: frozenset[str] | None
    if allowlist is not None:
        effective_allowlist = frozenset(
            norm for entry in allowlist if (norm := _normalize_allowlist_entry(entry))
        )
    elif allowlist_env is not None:
        effective_allowlist = parse_allowlist_env(allowlist_env)
    else:
        effective_allowlist = None

    if effective_allowlist is not None:
        host_key = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
        host_port_key = f"{host_key}:{port}" if port is not None else None
        if normalized_host not in effective_allowlist and (
            host_port_key is None or host_port_key not in effective_allowlist
        ):
            raise EgressBlockedError(
                f"FAIL_CLOSED: host {normalized_host!r} não autorizado pela allowlist de egresso"
            )

    return url


def read_response_bytes_bounded(
    response: Any,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> bytes:
    """Lê o corpo da resposta HTTP respeitando estritamente o limite máximo de bytes."""
    if max_bytes <= 0:
        raise EgressBlockedError("FAIL_CLOSED: limite máximo de resposta deve ser positivo")

    headers = getattr(response, "headers", None) or {}
    content_length = headers.get("Content-Length")
    if content_length is not None:
        try:
            declared_length = int(str(content_length).strip())
        except ValueError as exc:
            raise EgressBlockedError(
                f"FAIL_CLOSED: cabeçalho Content-Length inválido: {content_length!r}"
            ) from exc
        if declared_length < 0 or declared_length > max_bytes:
            raise EgressBlockedError(
                f"FAIL_CLOSED: resposta HTTP excede o limite de {max_bytes} bytes "
                f"(Content-Length={declared_length})"
            )

    buf = bytearray()
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise EgressBlockedError(
                f"FAIL_CLOSED: corpo da resposta HTTP excede o limite de {max_bytes} bytes"
            )
        buf.extend(chunk)
    return bytes(buf)


def guarded_request(
    method: str,
    url: str,
    *,
    json_body: Any = None,
    headers: Mapping[str, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECS,
    read_timeout: float = DEFAULT_READ_TIMEOUT_SECS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = False,
    allowlist: Iterable[str] | None = None,
    allowlist_env: str | None = EGRESS_ALLOWLIST_ENV,
    resolve_dns: bool = False,
    session: Any = None,
) -> tuple[int, bytes]:
    """Executa uma requisição HTTP endurecida (sem redirecionamentos, com timeout e limite de corpo)."""
    validated_url = validate_egress_url(
        url,
        allow_loopback_http=allow_loopback_http,
        allowlist=allowlist,
        allowlist_env=allowlist_env,
        resolve_dns=resolve_dns,
    )
    if connect_timeout <= 0 or read_timeout <= 0:
        raise EgressBlockedError("FAIL_CLOSED: timeouts de conexão e leitura devem ser positivos")

    requester = session
    if requester is None:
        import requests as _requests

        requester = _requests

    resp = requester.request(
        method,
        validated_url,
        json=json_body,
        headers=headers,
        timeout=(connect_timeout, read_timeout),
        allow_redirects=False,
        stream=True,
    )
    try:
        if 300 <= resp.status_code < 400:
            raise EgressBlockedError(
                f"FAIL_CLOSED: redirecionamento HTTP bloqueado (status {resp.status_code})"
            )
        resp.raise_for_status()
        body = read_response_bytes_bounded(resp, max_bytes=max_response_bytes)
        return int(resp.status_code), body
    finally:
        resp.close()


def guarded_post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECS,
    read_timeout: float = DEFAULT_READ_TIMEOUT_SECS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = False,
    allowlist: Iterable[str] | None = None,
    allowlist_env: str | None = EGRESS_ALLOWLIST_ENV,
    resolve_dns: bool = False,
    session: Any = None,
) -> Any:
    """Envia POST JSON sob a guarda de egresso fail-closed e decodifica o JSON de resposta."""
    _, body = guarded_request(
        "POST",
        url,
        json_body=payload,
        headers=headers,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        max_response_bytes=max_response_bytes,
        allow_loopback_http=allow_loopback_http,
        allowlist=allowlist,
        allowlist_env=allowlist_env,
        resolve_dns=resolve_dns,
        session=session,
    )
    try:
        return strict_json_loads(body)
    except ValueError as exc:
        message = str(exc)
        if not message.startswith("FAIL_CLOSED:"):
            message = f"FAIL_CLOSED: resposta JSON inválida: {message}"
        raise EgressBlockedError(message) from exc
