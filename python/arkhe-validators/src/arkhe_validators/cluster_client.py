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
import ipaddress
import json
import logging
import os
import re
import time
import urllib.parse
from collections.abc import Generator
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover - permite validação offline sem requests
    requests = None  # type: ignore[assignment]

from . import governance_validators

logger = logging.getLogger("ClusterClient")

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
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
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


class ClusterConfigError(ValueError):
    """Erro fail-closed de configuração inválida do cliente Cluster Protocol."""


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Retorna True para IPs de IMDS, privados, loopback, link-local ou não globais (O(1))."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_disallowed_ip(ip.ipv4_mapped):
            return True
    return (
        ip in _BLOCKED_METADATA_IPS
        or not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_cluster_base_url(base_url: str) -> str:
    """
    Valida o contrato de transporte de `base_url` em O(1) tempo/espaço:
    exige `https://`, sem userinfo (`@`), e rejeita IPs literais privados/IMDS.

    Risco residual explícito: não protege contra DNS rebinding.
    """
    if not isinstance(base_url, str) or not base_url or any(ch.isspace() for ch in base_url):
        raise ClusterConfigError("FAIL_CLOSED: base_url deve ser uma URL HTTPS não vazia.")

    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme.lower() != "https":
        raise ClusterConfigError(
            f"FAIL_CLOSED: base_url deve usar esquema https://, recebido {parsed.scheme!r}."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ClusterConfigError("FAIL_CLOSED: base_url não pode conter credenciais/userinfo (@).")
    if parsed.query or parsed.fragment:
        raise ClusterConfigError("FAIL_CLOSED: base_url não pode conter query ou fragmento.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ClusterConfigError(f"FAIL_CLOSED: porta inválida em base_url: {exc}") from exc

    hostname = parsed.hostname
    if not hostname:
        raise ClusterConfigError("FAIL_CLOSED: base_url deve especificar um host válido.")

    host_norm = hostname.rstrip(".").lower()
    if host_norm in _BLOCKED_METADATA_HOSTS:
        raise ClusterConfigError(
            f"FAIL_CLOSED: host bloqueado pela política de transporte ({host_norm!r})."
        )

    host_ip_str = host_norm.split("%", 1)[0]
    try:
        literal_ip = ipaddress.ip_address(host_ip_str)
    except ValueError:
        literal_ip = None

    if literal_ip is not None and _is_disallowed_ip(literal_ip):
        raise ClusterConfigError(
            f"FAIL_CLOSED: IP literal privado/IMDS bloqueado em base_url ({literal_ip})."
        )

    return base_url.rstrip("/")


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
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self.base_url = validate_cluster_base_url(base_url)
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
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise ClusterConfigError(
                "FAIL_CLOSED: max_response_bytes deve ser um inteiro positivo."
            )
        self.max_response_bytes = max_response_bytes

    @classmethod
    def from_env(cls) -> "ClusterConfig":
        return cls(
            api_key=os.environ.get("CLUSTER_API_KEY"),
            default_model=os.environ.get("CLUSTER_DEFAULT_MODEL", DEFAULT_MODEL),
            default_provider=os.environ.get("CLUSTER_DEFAULT_PROVIDER", "venice"),
            base_url=os.environ.get("CLUSTER_BASE_URL", DEFAULT_BASE_URL),
            timeout=int(os.environ.get("CLUSTER_TIMEOUT", "30")),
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
        self.session = requests.Session() if requests is not None else None
        if self.session is not None:
            self.session.trust_env = False
        self._cost_accumulator = {"requests": 0, "tokens": 0}

        if self.config.api_key and self.session is not None:
            self.session.headers.update({"Authorization": f"Bearer {self.config.api_key}"})
        elif not self.config.api_key and not self.config.use_x402:
            logger.warning(
                "Nenhuma autenticação configurada: defina CLUSTER_API_KEY "
                "ou habilite use_x402=True."
            )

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

    def _validate_content_length(self, response: Any) -> None:
        """
        Rejeita em O(1) respostas cujo cabeçalho `Content-Length` exceda `max_response_bytes`.

        Risco residual explícito: não cobre respostas `Transfer-Encoding: chunked` sem
        cabeçalho `Content-Length`.
        """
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
        if content_length > self.config.max_response_bytes:
            raise ClusterError(
                413,
                f"Content-Length ({content_length} bytes) excede o teto configurado de "
                f"{self.config.max_response_bytes} bytes.",
            )

    @staticmethod
    def _reject_redirect(response: Any) -> None:
        if 300 <= response.status_code <= 399:
            raise ClusterError(
                response.status_code,
                "Redirecionamento HTTP bloqueado pela política de transporte.",
            )

    def _chat_with_api_key(self, payload: dict[str, Any], url: str, stream: bool) -> dict[str, Any]:
        """Chamada com API Key (Bearer); retries com backoff exponencial."""
        last_error: str | None = None
        for attempt in range(self.config.max_retries):
            try:
                response = self.session.post(
                    url,
                    json=payload,
                    timeout=self.config.timeout,
                    allow_redirects=False,
                )
            except requests.exceptions.RequestException as exc:
                last_error = f"network: {exc}"
                logger.warning(f"Tentativa {attempt + 1} falhou: {exc}")
                self._sleep_backoff(attempt)
                continue

            self._reject_redirect(response)
            self._validate_content_length(response)

            if response.status_code == 200:
                return self._parse_json(response)
            if response.status_code == 402:
                raise ClusterError(402, f"Balance insuficiente: {response.text[:400]}")
            if response.status_code == 429:
                logger.warning(f"Rate limit (429); aguardando backoff. Tentativa {attempt + 1}")
                self._sleep_backoff(attempt, response)
                continue
            if 500 <= response.status_code <= 599:
                logger.warning(f"Erro 5xx ({response.status_code}); tentativa {attempt + 1}")
                self._sleep_backoff(attempt, response)
                continue

            raise ClusterError(response.status_code, response.text[:400])

        raise ClusterError(599, f"MAX_RETRIES_EXCEEDED ({last_error or 'sem resposta'})")

    def _chat_with_x402(self, payload: dict[str, Any], url: str) -> dict[str, Any]:
        """
        Fluxo x402: sem auth -> HTTP 402 com 'payment-required' (base64 JSON)
        -> assina pagamento USDC na Base -> resubmete com X-PAYMENT.
        A assinatura real (EIP-3009 transferWithAuthorization) exige carteira
        Base; esta implementação assina off-chain apenas em modo de teste.
        """
        headers = {"Content-Type": "application/json"}
        response = self.session.post(
            url,
            json=payload,
            headers=headers,
            timeout=self.config.timeout,
            allow_redirects=False,
        )
        self._reject_redirect(response)
        self._validate_content_length(response)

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
                retry = self.session.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=self.config.timeout,
                    allow_redirects=False,
                )
                self._reject_redirect(retry)
                self._validate_content_length(retry)
                if retry.status_code == 200:
                    return self._parse_json(retry)
                return {"error": f"HTTP_{retry.status_code}", "details": retry.text[:400]}

            logger.warning("Pagamento requerido e não pôde ser assinado (sem carteira).")
            return {"error": "PAYMENT_REQUIRED", "payment_info": payment_info, "status_code": 402}

        if response.status_code == 200:
            return self._parse_json(response)
        return {"error": f"HTTP_{response.status_code}", "details": response.text[:400]}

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

    @staticmethod
    def _parse_json(response: Any) -> dict[str, Any]:
        try:
            return response.json()
        except ValueError:
            logger.warning("Resposta 200 não-JSON; devolvendo texto cru.")
            return {"raw_text": response.text}

    # ------------------------------------------------------------------
    # STREAMING (SSE)
    # ------------------------------------------------------------------

    def stream_chunks(
        self, messages: list[dict[str, str]], **kwargs: Any
    ) -> Generator[str, None, None]:
        """
        Streaming SSE: produz os deltas de conteúdo conforme chegam.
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
        url = f"{self.config.base_url}/v1/chat/completions"
        with self.session.post(
            url,
            json=payload,
            timeout=self.config.timeout,
            stream=True,
            headers=self.session.headers,
            allow_redirects=False,
        ) as response:
            self._reject_redirect(response)
            self._validate_content_length(response)
            if response.status_code != 200:
                raise ClusterError(response.status_code, response.text[:400])
            for line in response.iter_lines(decode_unicode=True):
                if not line or not line.startswith("data: "):
                    continue
                data = line[len("data: ") :].strip()
                if data == "[DONE]":
                    return
                try:
                    chunk = json.loads(data)
                except json.JSONDecodeError:
                    continue
                delta = (chunk.get("choices") or [{}])[0].get("delta") or {}
                content = delta.get("content")
                if content:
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
