#!/usr/bin/env python3
"""
cluster_client.py — Cliente da Cluster Protocol API (BLOCO 483 — v44)
================================================================================
API descentralizada de inferência de IA (OpenAI-compatible) com pagamento via
x402 (USDC na Base) e roteamento por provedor:
    Venice  (E2EE, privacidade)
    Phala   (TEE, hardware-level privacy)
    0G      (descentralizado)
    Groq    (ultra-low latency)

Integrações na Catedral OS:
    - Arkhe-JAX (LinguisticController)  -> feedback real de governança
    - Observador Primordial             -> explicações de anomalias
    - Zeno                              -> sugestões de correção
    - Litografia Quântica               -> interpretação de comandos físicos
    - Fingerprinting                    -> relatórios de auditoria em linguagem natural

Protocolo: SASC-EXTERNAL-INFERENCE-2026
Selo: CLUSTER-CATEDRAL-2026-09-01
invariantes: Ethics-1 (227-F), Ethics-2 (Data Minimization), Provenance-1 (TLSNotary)

Endpoint de referência:
    https://api.clusterprotocol.ai/v1/chat/completions
"""

import base64
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.parse
from collections.abc import Generator, Iterator
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover - permite validação offline sem requests
    requests = None  # type: ignore[assignment]

from . import governance_validators

logger = logging.getLogger("ClusterClient")

__all__ = [
    "ArkheJAXClusterBridge",
    "ClusterClient",
    "ClusterConfig",
    "ClusterConfigError",
    "ClusterError",
    "DEFAULT_BASE_URL",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MODEL",
    "DEFAULT_PRICE_USDC",
    "MAX_CLUSTER_RESPONSE_BYTES",
    "MAX_CLUSTER_STREAM_BYTES",
    "PROVIDERS",
    "governance_validators",
    "validate_cluster_base_url",
]

# Provider padronizados pela Cluster Protocol. "zerog" é o provedor 0G.
PROVIDERS = (
    "venice",
    "phala",
    "zerog",
    "groq",
    "together",
    "fireworks",
    "deepinfra",
    "sambanova",
    "redpill",
)

DEFAULT_MODEL = "llama-3.3-70b-instruct"
DEFAULT_BASE_URL = "https://api.clusterprotocol.ai"
DEFAULT_PRICE_USDC = 0.003  # por chamada /v1/chat/completions
MAX_CLUSTER_RESPONSE_BYTES: int = 2 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES: int = MAX_CLUSTER_RESPONSE_BYTES
MAX_CLUSTER_STREAM_BYTES: int = 4 * 1024 * 1024
_READ_CHUNK_BYTES: int = 8192
_MAX_ERROR_SNIPPET_BYTES: int = 4096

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


class ClusterConfigError(ValueError):
    """Erro fail-closed de configuração inválida do cliente Cluster Protocol."""


def _network_exceptions() -> tuple[type[BaseException], ...]:
    """Retorna a tupla de exceções de rede ativas (compatível com monkeypatch em testes)."""
    if requests is not None and hasattr(requests, "exceptions"):
        return (requests.exceptions.RequestException, OSError, http.client.HTTPException)
    return (OSError, http.client.HTTPException)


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

    def __enter__(self) -> "_StdlibHttpResponse":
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
    def from_env(cls) -> "ClusterConfig":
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


class ClusterError(Exception):
    """Erro de comunicação com a Cluster Protocol."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        super().__init__(f"Cluster HTTP {status_code}: {detail}")


class ClusterClient:
    """
    Cliente para a API Cluster Protocol com dois modos de autenticação:
    API Key (Bearer) ou x402 (pagamento por requisição com USDC na Base).
    """

    def __init__(self, config: ClusterConfig | None = None) -> None:
        self.config = config or ClusterConfig.from_env()
        self._session: Any = requests.Session() if requests is not None else _StdlibHttpSession()
        self._session.trust_env = False
        self._cost_accumulator = {"requests": 0, "tokens": 0}

        if self.config.api_key:
            self._session.headers.update({"Authorization": f"Bearer {self.config.api_key}"})
        elif not self.config.api_key and not self.config.use_x402:
            logger.warning(
                "Nenhuma autenticação configurada: defina CLUSTER_API_KEY "
                "ou habilite use_x402=True."
            )

    @property
    def session(self) -> Any:
        """Retorna a sessão HTTP configurada com `trust_env=False`."""
        return self._session

    @session.setter
    def session(self, value: Any) -> None:
        self._session = value
        if value is not None and hasattr(value, "trust_env"):
            value.trust_env = False

    # ------------------------------------------------------------------
    # HELPERS
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_content(response: dict[str, Any]) -> str:
        """Extrai o texto da resposta OpenAI-compatible sem lançar exceção."""
        if not isinstance(response, dict):
            return ""
        choices = response.get("choices") or []
        if not choices:
            return ""
        message = choices[0].get("message") or {}
        return message.get("content") or ""

    @staticmethod
    def _extract_usage(response: dict[str, Any]) -> dict[str, int]:
        usage = (response or {}).get("usage") or {}
        return {
            "prompt_tokens": int(usage.get("prompt_tokens", 0)),
            "completion_tokens": int(usage.get("completion_tokens", 0)),
            "total_tokens": int(usage.get("total_tokens", 0)),
        }

    @classmethod
    def validate_response(cls, response: dict[str, Any], max_tokens: int) -> bool:
        """Valida o contrato da resposta (conteúdo e limites de tokens) via Lean 4."""
        content = cls._extract_content(response)
        usage = cls._extract_usage(response)
        return governance_validators.validate_cluster_response(
            max_tokens,
            usage["prompt_tokens"],
            usage["completion_tokens"],
            usage["total_tokens"],
            bool(content),
        )

    def _record_cost(self, response: dict[str, Any]) -> None:
        usage = self._extract_usage(response)
        self._cost_accumulator["requests"] += 1
        self._cost_accumulator["tokens"] += usage["total_tokens"]

    @property
    def estimated_cost_usdc(self) -> float:
        """Custo acumulado (USDC) das chamadas de chat desta sessão (preço verificado em Lean 4)."""
        price_usdc = governance_validators.cluster_price_per_chat_mills() / 1000.0
        return self._cost_accumulator["requests"] * price_usdc

    def _sleep_backoff(self, attempt: int, response: Any = None) -> None:
        wait = self.config.retry_delay * (2**attempt)
        if response is not None:
            reset = response.headers.get("X-RateLimit-Reset") or response.headers.get("Retry-After")
            if reset:
                try:
                    wait = max(wait, float(reset))
                except (TypeError, ValueError):
                    pass
        time.sleep(min(wait, 60.0))

    # ------------------------------------------------------------------
    # CHAT COMPLETION
    # ------------------------------------------------------------------

    def chat_completion(
        self,
        messages: list[dict[str, str]],
        model: str | None = None,
        provider: str | None = None,
        temperature: float = 0.7,
        max_tokens: int = 256,
        stream: bool = False,
    ) -> dict[str, Any]:
        """
        Executa inferência de chat (formato OpenAI).

        Args:
            messages: lista de mensagens [{"role", "content"}].
            model: modelo (default: config.default_model).
            provider: proveniente (venice, phala, zerog, groq, ...).
            temperature: 0-2. max_tokens: limite de geração.
            stream: True retorna apenas um dicionário resumo; para consumo
                    incremental use `stream_chunks`.

        Returns:
            dict no formato OpenAI ({choices, usage, ...}) ou
            dict de erro estruturado.
        """
        payload = self._build_payload(messages, model, provider, temperature, max_tokens, stream)
        url = f"{self.config.base_url}/v1/chat/completions"

        try:
            if self.config.use_x402 and not self.config.api_key:
                response = self._chat_with_x402(payload, url)
            else:
                response = self._chat_with_api_key(payload, url, stream)
        except ClusterError as exc:
            return {"error": f"HTTP_{exc.status_code}", "details": str(exc)}

        if not self.validate_response(response, max_tokens):
            return {
                "error": "CONTRACT_VIOLATION",
                "details": "Resposta violou o contrato formal ClusterProtocol (Lean 4).",
                "raw_response": response,
            }

        self._record_cost(response)
        return response

    def _build_payload(
        self,
        messages: list[dict[str, str]],
        model: str | None,
        provider: str | None,
        temperature: float,
        max_tokens: int,
        stream: bool,
    ) -> dict[str, Any]:
        if provider and provider not in PROVIDERS:
            logger.warning(f"Provedor '{provider}' não está na lista canônica {PROVIDERS}.")
        payload: dict[str, Any] = {
            "model": model or self.config.default_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": stream,
        }
        if provider:
            payload["provider"] = provider
        return payload

    def _validate_request_url(self, url: str) -> str:
        """Valida URL de destino com resolução DNS em modo fail-closed imediatamente antes do egress."""
        return ClusterConfig._validate_endpoint_url(
            url,
            allow_private_endpoints=self.config.allow_private_endpoints,
            resolve_dns=True,
        )

    @staticmethod
    def _reject_if_redirect(response: Any) -> None:
        """Rejeita respostas 3xx em modo fail-closed sem seguir redirecionamentos."""
        status = int(getattr(response, "status_code", 0))
        if 300 <= status <= 399:
            raise ClusterError(
                status,
                "FAIL_CLOSED: redirecionamento HTTP bloqueado pela política de egress.",
            )

    _reject_redirect = _reject_if_redirect

    def _validate_content_length(self, response: Any, *, max_bytes: int | None = None) -> None:
        """Rejeita em O(1) respostas com `Content-Length` inválido, negativo ou acima do teto."""
        limit = self.config.max_response_bytes if max_bytes is None else max_bytes
        headers = getattr(response, "headers", None) or {}
        raw_length = headers.get("Content-Length")
        if raw_length is None:
            raw_length = headers.get("content-length")
        if raw_length is None:
            return
        length_str = str(raw_length).strip()
        if not length_str:
            return
        try:
            content_length = int(length_str)
        except ValueError as exc:
            raise ClusterError(502, f"Cabeçalho Content-Length inválido: {raw_length!r}") from exc
        if content_length < 0:
            raise ClusterError(502, f"Cabeçalho Content-Length negativo: {content_length}")
        if content_length > limit:
            if hasattr(response, "close"):
                response.close()
            raise ClusterError(
                413,
                f"FAIL_CLOSED: Content-Length ({content_length} bytes) excede o limite máximo de "
                f"{limit} bytes.",
            )

    @staticmethod
    def _read_bounded_bytes(response: Any, *, max_bytes: int) -> bytes:
        """Lê corpo HTTP incrementalmente em `bytearray` com teto rígido O(min(N, B)) tempo e O(B) espaço."""
        if max_bytes <= 0:
            raise ClusterError(413, "FAIL_CLOSED: max_bytes deve ser estritamente positivo.")

        headers = getattr(response, "headers", None)
        if headers is not None:
            raw_cl = headers.get("Content-Length")
            if raw_cl is None:
                raw_cl = headers.get("content-length")
            if raw_cl is not None:
                try:
                    declared_len = int(str(raw_cl).strip())
                except ValueError:
                    declared_len = -1
                if declared_len > max_bytes:
                    if hasattr(response, "close"):
                        response.close()
                    raise ClusterError(
                        413,
                        f"FAIL_CLOSED: resposta excedeu o limite máximo de {max_bytes} bytes "
                        f"(Content-Length={declared_len}).",
                    )

        buf = bytearray()
        iter_content = getattr(response, "iter_content", None)
        if callable(iter_content):
            for chunk in iter_content(chunk_size=_READ_CHUNK_BYTES):
                if not chunk:
                    continue
                if len(buf) + len(chunk) > max_bytes:
                    if hasattr(response, "close"):
                        response.close()
                    raise ClusterError(
                        413,
                        f"FAIL_CLOSED: resposta excedeu o limite máximo de {max_bytes} bytes.",
                    )
                buf.extend(chunk)
            return bytes(buf)

        raw_content = getattr(response, "content", None)
        if isinstance(raw_content, (bytes, bytearray)):
            if len(raw_content) > max_bytes:
                raise ClusterError(
                    413,
                    f"FAIL_CLOSED: resposta excedeu o limite máximo de {max_bytes} bytes.",
                )
            return bytes(raw_content)

        raw_text = getattr(response, "text", "")
        encoded = str(raw_text).encode("utf-8")
        if len(encoded) > max_bytes:
            raise ClusterError(
                413,
                f"FAIL_CLOSED: resposta excedeu o limite máximo de {max_bytes} bytes.",
            )
        return encoded

    @classmethod
    def _read_error_snippet(cls, response: Any, max_chars: int = 400) -> str:
        """Lê trecho limitado do corpo de erro sem carregar payloads ilimitados em memória."""
        try:
            raw = cls._read_bounded_bytes(response, max_bytes=_MAX_ERROR_SNIPPET_BYTES)
            return raw.decode("utf-8", errors="replace")[:max_chars]
        except ClusterError:
            return "[corpo de erro truncado por exceder limite de leitura]"

    def _chat_with_api_key(self, payload: dict[str, Any], url: str, stream: bool) -> dict[str, Any]:
        """Chamada com API Key (Bearer); retries com backoff exponencial e egress fail-closed."""
        del stream
        validated_url = self._validate_request_url(url)
        response_limit = min(self.config.max_response_bytes, MAX_CLUSTER_RESPONSE_BYTES)
        last_error: str | None = None
        for attempt in range(self.config.max_retries):
            try:
                with self._session.post(
                    validated_url,
                    json=payload,
                    timeout=self.config.timeout,
                    allow_redirects=False,
                    stream=True,
                ) as response:
                    self._reject_if_redirect(response)
                    self._validate_content_length(response, max_bytes=response_limit)
                    if response.status_code == 200:
                        return self._parse_json(response, max_bytes=response_limit)
                    if response.status_code == 402:
                        raise ClusterError(
                            402,
                            f"Balance insuficiente: {self._read_error_snippet(response)}",
                        )
                    if response.status_code == 429:
                        logger.warning(
                            f"Rate limit (429); aguardando backoff. Tentativa {attempt + 1}"
                        )
                        self._sleep_backoff(attempt, response)
                        continue
                    if 500 <= response.status_code <= 599:
                        logger.warning(
                            f"Erro 5xx ({response.status_code}); tentativa {attempt + 1}"
                        )
                        self._sleep_backoff(attempt, response)
                        continue

                    raise ClusterError(response.status_code, self._read_error_snippet(response))
            except _network_exceptions() as exc:
                last_error = f"network: {exc}"
                logger.warning(f"Tentativa {attempt + 1} falhou: {exc}")
                self._sleep_backoff(attempt)
                continue

        raise ClusterError(599, f"MAX_RETRIES_EXCEEDED ({last_error or 'sem resposta'})")

    def _chat_with_x402(self, payload: dict[str, Any], url: str) -> dict[str, Any]:
        """
        Fluxo x402: sem auth -> HTTP 402 com 'payment-required' (base64 JSON)
        -> assina pagamento USDC na Base -> resubmete com X-PAYMENT.
        A assinatura real (EIP-3009 transferWithAuthorization) exige carteira
        Base; esta implementação assina off-chain apenas em modo de teste.
        """
        validated_url = self._validate_request_url(url)
        response_limit = min(self.config.max_response_bytes, MAX_CLUSTER_RESPONSE_BYTES)
        headers = {"Content-Type": "application/json"}
        with self._session.post(
            validated_url,
            json=payload,
            headers=headers,
            timeout=self.config.timeout,
            allow_redirects=False,
            stream=True,
        ) as response:
            self._reject_if_redirect(response)
            self._validate_content_length(response, max_bytes=response_limit)

            if response.status_code == 402:
                payment_info = None
                raw = response.headers.get("payment-required")
                if raw:
                    try:
                        payment_info = json.loads(base64.b64decode(raw))
                    except (ValueError, json.JSONDecodeError):
                        payment_info = {"raw": raw}

                signed = self._sign_payment(payment_info or {})
                if signed is not None:
                    headers["X-PAYMENT"] = signed
                    retry_url = self._validate_request_url(url)
                    with self._session.post(
                        retry_url,
                        json=payload,
                        headers=headers,
                        timeout=self.config.timeout,
                        allow_redirects=False,
                        stream=True,
                    ) as retry:
                        self._reject_if_redirect(retry)
                        self._validate_content_length(retry, max_bytes=response_limit)
                        if retry.status_code == 200:
                            return self._parse_json(retry, max_bytes=response_limit)
                        return {
                            "error": f"HTTP_{retry.status_code}",
                            "details": self._read_error_snippet(retry),
                        }

                logger.warning("Pagamento requerido e não pôde ser assinado (sem carteira).")
                return {
                    "error": "PAYMENT_REQUIRED",
                    "payment_info": payment_info,
                    "status_code": 402,
                }

            if response.status_code == 200:
                return self._parse_json(response, max_bytes=response_limit)
            return {
                "error": f"HTTP_{response.status_code}",
                "details": self._read_error_snippet(response),
            }

    def _sign_payment(self, payment_info: dict[str, Any]) -> str | None:
        """
        Retorna o cabeçalho X-PAYMENT assinado ou None se impossível.
        Produção: exigir @x402/fetch (carteira Base). Teste: usar
        config.x402_payment_header pré-assinado.
        """
        if self.config.x402_payment_header:
            return self.config.x402_payment_header
        if self.config.private_key and "amount" in payment_info:
            # Assinatura EIP-3009 (transferWithAuthorization) — implementar com
            # eth-account/eth-keys. Placeholder honesto: não assina em claro.
            logger.warning("private_key configurado, mas assinatura EIP-3009 não implementada.")
            return None
        return None

    @classmethod
    def _parse_json(
        cls,
        response: Any,
        *,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Decodifica resposta JSON com leitura incremental limitada por `MAX_CLUSTER_RESPONSE_BYTES`."""
        limit = MAX_CLUSTER_RESPONSE_BYTES if max_bytes is None else max_bytes
        raw = cls._read_bounded_bytes(response, max_bytes=limit)
        text = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
            return {"data": parsed}
        except ValueError:
            logger.warning("Resposta 200 não-JSON; devolvendo texto cru limitado.")
            return {"raw_text": text}

    # ------------------------------------------------------------------
    # STREAMING (SSE)
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_sse_content(raw_line: bytes) -> tuple[bool, str | None]:
        """Processa uma linha SSE retornando `(done, content_delta)`."""
        line = raw_line.rstrip(b"\r").decode("utf-8", errors="replace")
        if not line or not line.startswith("data: "):
            return False, None
        data = line[len("data: ") :].strip()
        if data == "[DONE]":
            return True, None
        try:
            chunk = json.loads(data)
        except json.JSONDecodeError:
            return False, None
        delta = (chunk.get("choices") or [{}])[0].get("delta") or {}
        content = delta.get("content")
        return False, content if isinstance(content, str) and content else None

    def stream_chunks(
        self, messages: list[dict[str, str]], **kwargs: Any
    ) -> Generator[str, None, None]:
        """
        Streaming SSE: produz os deltas de conteúdo conforme chegam com limite rígido de bytes.
        Uso típico: pesquisa incremental no Arkhe-JAX.
        """
        payload = self._build_payload(
            messages,
            kwargs.get("model"),
            kwargs.get("provider"),
            kwargs.get("temperature", 0.7),
            kwargs.get("max_tokens", 256),
            stream=True,
        )
        url = self._validate_request_url(f"{self.config.base_url}/v1/chat/completions")
        max_stream_bytes = MAX_CLUSTER_STREAM_BYTES
        with self._session.post(
            url,
            json=payload,
            timeout=self.config.timeout,
            allow_redirects=False,
            stream=True,
            headers=dict(self._session.headers),
        ) as response:
            self._reject_if_redirect(response)
            self._validate_content_length(
                response,
                max_bytes=min(self.config.max_response_bytes, max_stream_bytes),
            )
            if response.status_code != 200:
                raise ClusterError(response.status_code, self._read_error_snippet(response))

            total_bytes = 0
            line_buf = bytearray()
            for chunk in response.iter_content(chunk_size=_READ_CHUNK_BYTES):
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_stream_bytes:
                    raise ClusterError(
                        413,
                        f"FAIL_CLOSED: stream SSE excedeu o limite máximo de {max_stream_bytes} bytes.",
                    )
                line_buf.extend(chunk)
                while True:
                    nl_idx = line_buf.find(b"\n")
                    if nl_idx == -1:
                        break
                    raw_line = bytes(line_buf[:nl_idx])
                    del line_buf[: nl_idx + 1]
                    done, content = self._extract_sse_content(raw_line)
                    if done:
                        return
                    if content:
                        yield content

            if line_buf:
                done, content = self._extract_sse_content(bytes(line_buf))
                if not done and content:
                    yield content

    # ------------------------------------------------------------------
    # USO NA CATEDRAL: OBSERVADOR, ZENO, LITOGRAFIA, FINGERPRINTING
    # ------------------------------------------------------------------

    def generate_explanation(self, anomaly: str, context: str, max_tokens: int = 512) -> str:
        """Explicação em linguagem natural para o Observador Primordial."""
        messages = [
            {
                "role": "system",
                "content": (
                    "Você é o Observador Primordial da Catedral OS. Forneça explicações "
                    "claras e concisas sobre anomalias de coerência (Φ_C), sem inventar dados. "
                    "Se o contexto for insuficiente, diga 'dados insuficientes'."
                ),
            },
            {"role": "user", "content": f"Anomalia: {anomaly}\nContexto: {context}"},
        ]
        response = self.chat_completion(
            messages, max_tokens=max_tokens, temperature=0.3, provider="venice"
        )
        return self._extract_content(response) or f"Erro: {response.get('error', 'resposta vazia')}"

    def suggest_correction(self, anomaly: str, phi_before: float, phi_after: float) -> str:
        """Sugestão de correção para o veto do Zeno (protocolo 233)."""
        messages = [
            {
                "role": "system",
                "content": (
                    "Você é o Zeno da Catedral OS. Dada uma anomalia e a variação de Φ_C "
                    "antes/depois de um handover, sugira UMA correção concreta e acionável, "
                    "mencionando qual invariante (Gap/Exit/Quantum) se aplica."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Anomalia: {anomaly}\nΦ_C antes: {phi_before:.4f}\nΦ_C depois: {phi_after:.4f}"
                ),
            },
        ]
        response = self.chat_completion(messages, max_tokens=384, temperature=0.4, provider="groq")
        return self._extract_content(response) or f"Erro: {response.get('error', 'resposta vazia')}"

    def interpret_command(self, user_command: str) -> str:
        """Interpreta comandos naturais para a Litografia Quântica (parâmetros físicos)."""
        messages = [
            {
                "role": "system",
                "content": (
                    "Você é a Litografia Quântica da Catedral OS. Traduza comandos do usuário "
                    "(sliders/intenções) em parâmetros físicos (amplitudes de pulso, fases, "
                    "exposição), em linguagem técnica concisa."
                ),
            },
            {"role": "user", "content": user_command},
        ]
        response = self.chat_completion(
            messages, max_tokens=256, temperature=0.5, provider="venice"
        )
        return self._extract_content(response) or ""

    # ------------------------------------------------------------------
    # ARKHE-JAX: FEEDBACK DE GOVERNANÇA
    # ------------------------------------------------------------------

    def governance_feedback(self, phi_history: list[float]) -> str:
        """
        Pede à LLM novos parâmetros de governança e devolve TEXTO cru no formato
        'chlave = valor' — compatível com LinguisticController.parse_llm_response
        (regex), tornando o parse robusto a Markdown/JSON/idiossincrasias.
        """
        history_str = ", ".join(f"{x:.4f}" for x in phi_history[-20:])
        messages = [
            {
                "role": "system",
                "content": (
                    "Você é o Arquiteto de Governança da Catedral OS. Analise o histórico de "
                    "coerência (Φ) e sugira valores para gamma_B, E0, omega, eta, kappa, mu e xi "
                    "para melhorar a estabilidade. Responda APENAS com linhas no formato "
                    "'gamma_B = 1.20' (uma por parâmetro, sem explicação)."
                ),
            },
            {"role": "user", "content": f"Histórico de Φ: {history_str}"},
        ]
        response = self.chat_completion(messages, max_tokens=256, temperature=0.5)
        return self._extract_content(response)


class ArkheJAXClusterBridge:
    """
    Ponte entre a Cluster Protocol e o Arkhe-JAX v6 (arkhe_jax_v60.py).

    Substitui as respostas simuladas por inferência real:
        feedback = client.governance_feedback(phi_history)
        arkhe.run_iteration(feedback, t)
    O parse acontece dentro de LinguisticController.parse_llm_response (regex),
    logo as respostas da LLM são tolerantes a variação de formato.
    """

    def __init__(self, client: ClusterClient, arkhe) -> None:
        self.client = client
        self.arkhe = arkhe
        self.fallback_to_defaults = True

    def run_iteration(self, t: float, phi_history: list[float] | None = None) -> dict[str, Any]:
        """Um passo do RSI com feedback real da Cluster Protocol."""
        if phi_history is None:
            phi_history = [
                m.get("metrics", {}).get("C_surface", 1.0) for m in self.arkhe.history[-20:]
            ] or [1.0]

        feedback = self.client.governance_feedback(phi_history)
        if not feedback:
            logger.warning("Feedback vazio da Cluster; caindo para texto simulado.")
            feedback = (
                f"gamma_B = {self.arkhe.protocol.gamma_B}\n"
                f"E0 = {self.arkhe.protocol.E0}\n"
                "Sem ajuste (rede indisponível)."
            )
        return self.arkhe.run_iteration(feedback, t)

    def run_loop(
        self, t_values: list[float], phi_history: list[float] | None = None
    ) -> list[dict[str, Any]]:
        results = []
        history = list(phi_history) if phi_history else []
        for t in t_values:
            result = self.run_iteration(t, history)
            results.append(result)
            if "error" not in result:
                history.append(result.get("params", {}).get("gamma_B", self.arkhe.protocol.gamma_B))
        return results


# ==========================================================================
# EXEMPLO DE USO (não requer rede quando CLUSTER_API_KEY não está definida)
# ==========================================================================

if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    config = ClusterConfig.from_env()  # usa CLUSTER_API_KEY / CLUSTER_DEFAULT_PROVIDER
    client = ClusterClient(config)

    phi = [0.92, 0.94, 0.91, 0.95, 0.93]
    logger.info(
        f"Provedor default: {config.default_provider}; custo/chamada: ${DEFAULT_PRICE_USDC}"
    )

    # Modo verificação hermética: sem CLUSTER_API_KEY, apenas auto-teste local.
    live = ("--live" in sys.argv) or bool(config.api_key)
    if not live:
        logger.info(
            "Modo off-line (sem rede): passe --live ou defina CLUSTER_API_KEY para inferência real."
        )
        sys.exit(0)

    feedback = client.governance_feedback(phi)
    if feedback:
        parsed = {}
        for key in ("gamma_B", "E0", "eta", "omega"):
            m = re.search(
                rf"(?:{re.escape(key)})\s*=\s*([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?)", feedback
            )
            if m:
                parsed[key] = float(m.group(1))
        logger.info("Feedback Cluster recebido.")
        logger.info(f"Parâmetros parseados: {parsed or 'nenhum (erro de formato)'}")
    else:
        logger.info(
            "Sem feedback (CLUSTER_API_KEY não definida ou rede indisponível) — modo off-line."
        )
