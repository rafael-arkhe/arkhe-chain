#!/usr/bin/env python3
"""
cluster_http.py — Guarda SSRF/egress, transporte HTTP stdlib e `ClusterConfig`
================================================================================
Contrato fail-closed de validação de URL/IP/DNS, proteção contra IMDS/SSRF/DNS
rebinding e sessão HTTP/HTTPS stdlib (sem `HTTP_PROXY` e sem seguir 3xx) para o
cliente da Cluster Protocol API.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import urllib.parse
from collections.abc import Iterator
from typing import Any

DEFAULT_MODEL = "llama-3.3-70b-instruct"
DEFAULT_BASE_URL = "https://api.clusterprotocol.ai"
MAX_CLUSTER_RESPONSE_BYTES: int = 2 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES: int = MAX_CLUSTER_RESPONSE_BYTES
_READ_CHUNK_BYTES: int = 8192

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_ALWAYS_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("169.254.0.0/16"),  # link-local / IMDSv1/v2 (169.254.169.254)
    ipaddress.IPv4Network("0.0.0.0/8"),  # não especificado
    ipaddress.IPv4Network("224.0.0.0/4"),  # multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # reservado / broadcast
)
_ALWAYS_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.IPv6Network("fe80::/10"),  # link-local
    ipaddress.IPv6Network("::/128"),  # não especificado
    ipaddress.IPv6Network("ff00::/8"),  # multicast
)
_PRIVATE_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("127.0.0.0/8"),  # loopback
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
)
_PRIVATE_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::1/128"),  # loopback
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC 4193)
)

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MODEL",
    "MAX_CLUSTER_RESPONSE_BYTES",
    "ClusterConfig",
    "ClusterConfigError",
    "validate_cluster_base_url",
]


class ClusterConfigError(ValueError):
    """Erro fail-closed de configuração inválida do cliente Cluster Protocol."""


def _iter_ip_candidates(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Desembrulha endereços IPv6 mapeados/tunelados (IPv4-mapped, 6to4, Teredo) em O(1)."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)
    return candidates


def _is_private_or_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Retorna True se o IP (ou sua forma desembrulhada) pertence a loopback/RFC1918/CGNAT/ULA."""
    for candidate in _iter_ip_candidates(ip):
        if isinstance(candidate, ipaddress.IPv4Address):
            if (
                any(candidate in net for net in _PRIVATE_IPV4_NETWORKS)
                or candidate.is_loopback
                or candidate.is_private
            ):
                return True
        else:
            if (
                any(candidate in net for net in _PRIVATE_IPV6_NETWORKS)
                or candidate.is_loopback
                or candidate.is_private
            ):
                return True
    return False


def _assert_safe_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_endpoints: bool,
) -> None:
    """Valida um endereço IP em O(1), bloqueando IMDS/link-local sempre e privadas por padrão."""
    for candidate in _iter_ip_candidates(ip):
        if isinstance(candidate, ipaddress.IPv4Address):
            if (
                any(candidate in net for net in _ALWAYS_BLOCKED_IPV4_NETWORKS)
                or candidate.is_link_local
                or candidate.is_unspecified
                or candidate.is_multicast
            ):
                raise ClusterConfigError(
                    f"FAIL_CLOSED: endereço IMDS/link-local/reservado bloqueado ({candidate})."
                )
            if not allow_private_endpoints and (
                any(candidate in net for net in _PRIVATE_IPV4_NETWORKS)
                or candidate.is_loopback
                or candidate.is_private
            ):
                raise ClusterConfigError(
                    f"FAIL_CLOSED: endereço privado/loopback/CGNAT bloqueado ({candidate}); "
                    "habilite allow_private_endpoints=True apenas para loopback/VPC controlada."
                )
        else:
            if (
                any(candidate in net for net in _ALWAYS_BLOCKED_IPV6_NETWORKS)
                or candidate.is_link_local
                or candidate.is_unspecified
                or candidate.is_multicast
            ):
                raise ClusterConfigError(
                    f"FAIL_CLOSED: endereço IPv6 IMDS/link-local/reservado bloqueado ({candidate})."
                )
            if not allow_private_endpoints and (
                any(candidate in net for net in _PRIVATE_IPV6_NETWORKS)
                or candidate.is_loopback
                or candidate.is_private
            ):
                raise ClusterConfigError(
                    f"FAIL_CLOSED: endereço IPv6 privado/loopback/ULA bloqueado ({candidate}); "
                    "habilite allow_private_endpoints=True apenas para loopback/VPC controlada."
                )


def _encode_json_body(payload: Any) -> bytes:
    """Serializa payload JSON em UTF-8 para envio HTTP."""
    return json.dumps(payload).encode("utf-8")


class _StdlibHttpResponse:
    """Resposta HTTP mínima compatível com `requests.Response` quando `requests` não está instalado."""

    def __init__(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
    ) -> None:
        self._conn = conn
        self._resp = resp
        self.status_code: int = resp.status
        self.headers = resp.headers

    def iter_content(self, chunk_size: int = _READ_CHUNK_BYTES) -> Iterator[bytes]:
        size = max(1, int(chunk_size))
        while True:
            chunk = self._resp.read(size)
            if not chunk:
                break
            yield chunk

    def close(self) -> None:
        try:
            self._resp.close()
        finally:
            self._conn.close()

    def __enter__(self) -> _StdlibHttpResponse:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        del exc_type, exc_val, exc_tb
        self.close()


class _StdlibHttpSession:
    """Sessão HTTP/HTTPS fail-closed sobre `http.client` (ignora `HTTP_PROXY` e não segue redirects)."""

    def __init__(self) -> None:
        self.headers: dict[str, str] = {}
        self.trust_env: bool = False

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30,
        allow_redirects: bool = False,
        stream: bool = True,
    ) -> _StdlibHttpResponse:
        del allow_redirects, stream
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            raise ClusterConfigError("FAIL_CLOSED: URL sem hostname válido.")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        body = _encode_json_body(json) if json is not None else b""
        req_headers: dict[str, str] = dict(self.headers)
        if headers:
            req_headers.update(headers)
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
        req_headers["Content-Length"] = str(len(body))

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                host,
                port=port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(host, port=port, timeout=timeout)

        try:
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
        except Exception:
            conn.close()
            raise
        return _StdlibHttpResponse(conn, resp)


def validate_cluster_base_url(
    base_url: str,
    *,
    allow_private_endpoints: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida o contrato fail-closed de transporte de `base_url` (HTTPS, sem userinfo, anti-SSRF/IMDS/DNS)."""
    return ClusterConfig._validate_endpoint_url(
        base_url,
        allow_private_endpoints=allow_private_endpoints,
        resolve_dns=resolve_dns,
    )


class ClusterConfig:
    """Configuração do cliente Cluster Protocol."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        default_model: str = DEFAULT_MODEL,
        default_provider: str = "venice",
        max_retries: int = 3,
        retry_delay: float = 1.0,
        timeout: int = 30,
        use_x402: bool = False,
        private_key: str | None = None,
        x402_payment_header: str | None = None,
        allow_private_endpoints: bool = False,
        max_response_bytes: int | None = None,
    ) -> None:
        self.allow_private_endpoints = bool(allow_private_endpoints)
        self.base_url = self._validate_endpoint_url(
            base_url,
            allow_private_endpoints=self.allow_private_endpoints,
            resolve_dns=False,
        )
        self.api_key = api_key or os.environ.get("CLUSTER_API_KEY")
        self.default_model = default_model
        self.default_provider = default_provider
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.timeout = timeout
        self.use_x402 = use_x402
        # Chave privada usada SOMENTE para assinatura off-chain de testes
        # (x402 em produção exige carteira Base + EIP-3009 — ver _sign_payment)
        self.private_key = private_key
        # Cabeçalho X-PAYMENT pré-assinado (teste/homologação, sem carteira)
        self.x402_payment_header = x402_payment_header
        resolved_max_bytes = (
            MAX_CLUSTER_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes
        )
        if (
            isinstance(resolved_max_bytes, bool)
            or not isinstance(resolved_max_bytes, int)
            or resolved_max_bytes <= 0
        ):
            raise ClusterConfigError(
                "FAIL_CLOSED: max_response_bytes deve ser um inteiro positivo."
            )
        self.max_response_bytes = resolved_max_bytes

    @staticmethod
    def _validate_endpoint_url(
        endpoint_url: str,
        *,
        allow_private_endpoints: bool = False,
        resolve_dns: bool = False,
    ) -> str:
        """Valida URL de endpoint em modo fail-closed (HTTPS, sem userinfo, anti-SSRF/IMDS/DNS)."""
        if not isinstance(endpoint_url, str) or not endpoint_url.strip():
            raise ClusterConfigError("FAIL_CLOSED: endpoint_url ausente ou vazio.")
        if any(ch.isspace() or ch == "\x00" for ch in endpoint_url):
            raise ClusterConfigError(
                "FAIL_CLOSED: endpoint_url contém caracteres de controle ou espaços proibidos."
            )

        normalized = endpoint_url.strip()
        parsed = urllib.parse.urlsplit(normalized)
        scheme = parsed.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ClusterConfigError(
                f"FAIL_CLOSED: esquema de URL não permitido para ClusterClient: {parsed.scheme!r}."
            )
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ClusterConfigError(
                "FAIL_CLOSED: credenciais embutidas (userinfo '@') na URL são proibidas."
            )
        if parsed.query or parsed.fragment:
            raise ClusterConfigError(
                "FAIL_CLOSED: endpoint_url não pode conter query ou fragmento."
            )

        raw_host = parsed.hostname
        if not raw_host:
            raise ClusterConfigError("FAIL_CLOSED: endpoint_url sem hostname válido.")

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ClusterConfigError(f"FAIL_CLOSED: porta inválida em endpoint_url: {exc}") from exc

        host = raw_host.lower().rstrip(".")
        if host in _BLOCKED_METADATA_HOSTS:
            raise ClusterConfigError(
                f"FAIL_CLOSED: destino de metadados de nuvem bloqueado ({raw_host!r})."
            )

        ip_literal = host.split("%", 1)[0]
        try:
            ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
                ip_literal
            )
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            _assert_safe_ip(ip_obj, allow_private_endpoints=allow_private_endpoints)
            if scheme == "http" and not (
                allow_private_endpoints and _is_private_or_loopback_ip(ip_obj)
            ):
                raise ClusterConfigError(
                    "FAIL_CLOSED: HTTPS é obrigatório fora de loopback/VPC explicitamente autorizada."
                )
        else:
            is_localhost = host == "localhost" or host.endswith(".localhost")
            if is_localhost and not allow_private_endpoints:
                raise ClusterConfigError(
                    f"FAIL_CLOSED: loopback ({raw_host!r}) bloqueado sem allow_private_endpoints=True."
                )
            if scheme == "http" and not (allow_private_endpoints and is_localhost):
                raise ClusterConfigError(
                    "FAIL_CLOSED: HTTPS é obrigatório para endpoints públicos da Cluster Protocol."
                )
            if resolve_dns:
                try:
                    addrinfos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                except OSError as exc:
                    raise ClusterConfigError(
                        f"FAIL_CLOSED: falha ao resolver DNS para endpoint '{host}': {exc}"
                    ) from exc
                if not addrinfos:
                    raise ClusterConfigError(
                        f"FAIL_CLOSED: DNS não retornou endereços para endpoint '{host}'."
                    )
                for entry in addrinfos:
                    try:
                        resolved_raw = str(entry[4][0]).split("%", 1)[0]
                        resolved_ip = ipaddress.ip_address(resolved_raw)
                    except (IndexError, TypeError, ValueError) as exc:
                        raise ClusterConfigError(
                            f"FAIL_CLOSED: registro DNS inválido para endpoint '{host}'."
                        ) from exc
                    _assert_safe_ip(resolved_ip, allow_private_endpoints=allow_private_endpoints)
                    if scheme == "http" and not (
                        allow_private_endpoints and _is_private_or_loopback_ip(resolved_ip)
                    ):
                        raise ClusterConfigError(
                            "FAIL_CLOSED: HTTP em texto claro bloqueado para destino público resolvido via DNS."
                        )

        return normalized.rstrip("/")

    @classmethod
    def from_env(cls) -> ClusterConfig:
        allow_private = os.environ.get("CLUSTER_ALLOW_PRIVATE_ENDPOINTS", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        return cls(
            api_key=os.environ.get("CLUSTER_API_KEY"),
            default_model=os.environ.get("CLUSTER_DEFAULT_MODEL", DEFAULT_MODEL),
            default_provider=os.environ.get("CLUSTER_DEFAULT_PROVIDER", "venice"),
            base_url=os.environ.get("CLUSTER_BASE_URL", DEFAULT_BASE_URL),
            timeout=int(os.environ.get("CLUSTER_TIMEOUT", "30")),
            allow_private_endpoints=allow_private,
            max_response_bytes=int(
                os.environ.get("CLUSTER_MAX_RESPONSE_BYTES", str(DEFAULT_MAX_RESPONSE_BYTES))
            ),
        )
