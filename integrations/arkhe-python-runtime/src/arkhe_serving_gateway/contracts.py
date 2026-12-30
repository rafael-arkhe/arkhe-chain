"""Contratos Pydantic de streaming (SSE/WebSocket), gate de citações e fila assíncrona."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import socket
from collections.abc import AsyncIterator, Callable, Sequence
from datetime import UTC, datetime
from enum import Enum
from http import HTTPStatus
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALLOWED_VISION_MIME_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/webp"})
PROBLEM_JSON_CONTENT_TYPE: str = "application/problem+json"
_HEX_LOWER: frozenset[str] = frozenset("0123456789abcdef")


def _validate_sha256_hex(value: str, field_name: str) -> str:
    """Valida e normaliza digest SHA-256 em 64 hexadecimais, rejeitando o placeholder zerado (`"0" * 64`)."""
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or any(ch not in _HEX_LOWER for ch in cleaned):
        raise ValueError(
            f"Campo '{field_name}' deve conter exatamente 64 caracteres hexadecimais (SHA-256)."
        )
    if cleaned == "0" * 64:
        raise ValueError(
            f"FAIL_CLOSED: Campo '{field_name}' não pode ser digest placeholder zerado."
        )
    return cleaned


_DEFAULT_V0_FORMAL_ANCHOR_DIGEST = hashlib.sha256(
    b"ARKHE:V0:H5:TTS:GOV4:FORMAL_ANCHOR:v7"
).hexdigest()
_DEFAULT_GOV2_MANDATE_DIGEST = hashlib.sha256(b"ARKHE:GOV2:TW4:TW5:TTS:MANDATE:v7").hexdigest()
_REQUIRED_GATE_CHAIN = frozenset({"G1", "G2", "G3", "G4", "G5", "G6"})

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_ALWAYS_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("169.254.0.0/16"),  # link-local / cloud IMDS (169.254.169.254)
    ipaddress.IPv4Network("0.0.0.0/8"),  # unspecified / "this network"
    ipaddress.IPv4Network("224.0.0.0/4"),  # multicast
)

_ALWAYS_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.IPv6Network("fe80::/10"),  # link-local
    ipaddress.IPv6Network("::/128"),  # unspecified
    ipaddress.IPv6Network("ff00::/8"),  # multicast
)

_PRIVATE_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC1918
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC1918
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
)

_PRIVATE_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC 4193)
)


def _assert_safe_ip_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
    field_name: str = "upstream_url",
) -> None:
    """Valida um endereço IP em O(1) bloqueando IMDS/link-local/multicast e redes privadas por padrão."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)

    for candidate in candidates:
        if isinstance(candidate, ipaddress.IPv4Address):
            if (
                any(candidate in net for net in _ALWAYS_BLOCKED_IPV4_NETWORKS)
                or candidate.is_link_local
                or candidate.is_unspecified
                or candidate.is_multicast
            ):
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} aponta para endereço link-local/IMDS/reservado bloqueado ({candidate})."
                )
            if not allow_private and any(candidate in net for net in _PRIVATE_IPV4_NETWORKS):
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} aponta para endereço privado/CGNAT bloqueado ({candidate}); "
                    "habilite allow_private_upstreams=True apenas para clusters internos confiáveis."
                )
        else:
            if (
                any(candidate in net for net in _ALWAYS_BLOCKED_IPV6_NETWORKS)
                or candidate.is_link_local
                or candidate.is_unspecified
                or candidate.is_multicast
            ):
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} aponta para endereço link-local/IMDS/reservado bloqueado ({candidate})."
                )
            if not allow_private and any(candidate in net for net in _PRIVATE_IPV6_NETWORKS):
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} aponta para endereço ULA/privado bloqueado ({candidate}); "
                    "habilite allow_private_upstreams=True apenas para clusters internos confiáveis."
                )


def validate_upstream_url(
    url: str,
    *,
    field_name: str = "upstream_url",
    allow_private: bool = False,
    resolve_dns: bool = False,
    dns_resolver: Callable[[str, int], Sequence[tuple[Any, ...]]] | None = None,
) -> str:
    """Valida URLs upstream HTTP(S) rejeitando caracteres de controle, credenciais embutidas, IMDS, redes privadas e DNS rebinding."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(
            f"FAIL_CLOSED: {field_name} não pode conter caracteres de controle ASCII (CR/LF/NUL/TAB)."
        )

    normalized = url.strip()
    if not normalized:
        raise ValueError(f"FAIL_CLOSED: {field_name} não pode ser vazio.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in normalized):
        raise ValueError(
            f"FAIL_CLOSED: {field_name} não pode conter caracteres de controle ou espaços internos."
        )

    parsed = urlsplit(normalized)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"FAIL_CLOSED: {field_name} exige esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"FAIL_CLOSED: {field_name} não pode conter credenciais embutidas na URL.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"FAIL_CLOSED: {field_name} exige hostname válido.")

    normalized_host = hostname.lower().rstrip(".")
    if normalized_host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"FAIL_CLOSED: {field_name} aponta para host de metadados bloqueado.")

    ip_literal = normalized_host.split("%", 1)[0]
    try:
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
            ip_literal
        )
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        _assert_safe_ip_address(ip_obj, allow_private=allow_private, field_name=field_name)
    elif resolve_dns:
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ValueError(f"FAIL_CLOSED: {field_name} possui porta inválida.") from exc

        resolver = dns_resolver or socket.getaddrinfo
        try:
            addrinfos = resolver(normalized_host, port)
        except OSError as exc:
            raise ValueError(
                f"FAIL_CLOSED: {field_name} falhou ao resolver DNS para '{normalized_host}'."
            ) from exc

        if not addrinfos:
            raise ValueError(
                f"FAIL_CLOSED: {field_name} não retornou endereços DNS para '{normalized_host}'."
            )

        for entry in addrinfos:
            try:
                raw_ip = str(entry[4][0]).split("%", 1)[0]
                resolved_ip = ipaddress.ip_address(raw_ip)
            except (IndexError, TypeError, ValueError) as exc:
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} retornou registro DNS inválido para '{normalized_host}'."
                ) from exc
            _assert_safe_ip_address(
                resolved_ip,
                allow_private=allow_private,
                field_name=field_name,
            )

    return normalized.rstrip("/")


class ServingBackend(str, Enum):
    """Runtime explícito de inferência suportado pelo gateway."""

    VLLM = "vllm"
    OLLAMA = "ollama"


class CitationGateMode(str, Enum):
    """Modo de verificação fail-closed de citações."""

    ARKHE_ASK = "arkhe_ask"
    ARKHE_NATIVE = "arkhe_native"


class StreamEventType(str, Enum):
    """Tipos de eventos emitidos nos canais SSE e WebSocket."""

    TOKEN = "token"
    CITATION_VERIFIED = "citation_verified"
    CITATION_REJECTED = "citation_rejected"
    DONE = "done"
    ERROR = "error"


class JobStatus(str, Enum):
    """Estados determinísticos de um job assíncrono na fila Redis/Celery."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    REJECTED = "rejected"
    FAILED = "failed"


def _parse_strict_serving_backend(value: Any) -> Any:
    """Converte exclusivamente strings exatas válidas de `ServingBackend` (compatibilidade JSON FastAPI em strict=True)."""
    if isinstance(value, ServingBackend):
        return value
    if type(value) is str:
        return ServingBackend(value)
    return value


class ChatMessage(BaseModel):
    """Mensagem de entrada compatível com APIs de chat (vLLM / Ollama)."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    role: str = Field(min_length=1, max_length=32)
    content: str = Field(min_length=1)


class EvidenceChunk(BaseModel):
    """Trecho de evidência associado a um tenant para verificação de citações."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    id: str = Field(min_length=1, max_length=256)
    text: str = Field(min_length=1)
    tenant_id: str | None = Field(default=None, max_length=128)


class CitationClaim(BaseModel):
    """Afirmação estruturada vinculada a um identificador de evidência."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    text: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1, max_length=256)


DerivedEpistemicState = Literal[
    "UNVERIFIED",
    "EMPIRICALLY_VALIDATED",
    "CALIBRATED_UNDER_SHIFT",
]


def derive_serving_epistemic_state(
    *,
    verified: bool,
    record_digest: str | None,
    evidence_ids: list[str] | tuple[str, ...],
    algorithm_card_digest: str | None = None,
) -> DerivedEpistemicState:
    """Deriva o estado epistêmico exclusivamente dos artefatos verificados de citação e card.

    Invariante fail-closed: `algorithm_card_digest` deve ser um SHA-256 hexadecimal válido
    e não zerado (rejeita o placeholder `"0" * 64`, com ou sem prefixo `0x`) para promover
    `derived_epistemic_state` para `CALIBRATED_UNDER_SHIFT`.
    """
    if not verified:
        return "UNVERIFIED"
    if not record_digest or not record_digest.strip():
        return "UNVERIFIED"
    if not evidence_ids or any(not str(eid).strip() for eid in evidence_ids):
        return "UNVERIFIED"
    if algorithm_card_digest is not None:
        _validate_sha256_hex(algorithm_card_digest, "algorithm_card_digest")
        return "CALIBRATED_UNDER_SHIFT"
    return "EMPIRICALLY_VALIDATED"


class CitationProofContract(BaseModel):
    """Prova determinística de citação compatível com o contrato `arkhe-ask`.

    Invariante fail-closed: `algorithm_card_digest`, quando informado, exige digest SHA-256
    hexadecimal válido e não zerado (rejeitando o placeholder `"0" * 64`).
    """

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    tenant_id: str = Field(min_length=1)
    evidence_ids: list[str] = Field(default_factory=list)
    record_digest: str = Field(min_length=1)
    verifier_backend: CitationGateMode
    algorithm_card_digest: str | None = Field(default=None, min_length=64, max_length=66)
    derived_epistemic_state: DerivedEpistemicState = Field(default="UNVERIFIED")

    @field_validator("algorithm_card_digest")
    @classmethod
    def _validate_algorithm_card_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_sha256_hex(value, "algorithm_card_digest")

    @model_validator(mode="after")
    def _validate_epistemic_state_invariants(self) -> CitationProofContract:
        expected = derive_serving_epistemic_state(
            verified=True,
            record_digest=self.record_digest,
            evidence_ids=self.evidence_ids,
            algorithm_card_digest=self.algorithm_card_digest,
        )
        if self.derived_epistemic_state == "CALIBRATED_UNDER_SHIFT" and (
            expected != "CALIBRATED_UNDER_SHIFT"
        ):
            raise ValueError(
                "FAIL_CLOSED: derived_epistemic_state='CALIBRATED_UNDER_SHIFT' exige "
                "algorithm_card_digest e evidências verificadas (rótulo auto-declarado rejeitado)."
            )
        if self.derived_epistemic_state == "EMPIRICALLY_VALIDATED" and expected == "UNVERIFIED":
            raise ValueError(
                "FAIL_CLOSED: derived_epistemic_state='EMPIRICALLY_VALIDATED' exige "
                "evidências e record_digest verificados (rótulo auto-declarado rejeitado)."
            )
        return self


class CitationVerificationResult(BaseModel):
    """Resultado tipado da verificação fail-closed de citações."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    verified: bool
    citation_proof: CitationProofContract | None = None
    error_code: str | None = None
    detail: str | None = None
    http_status: int = Field(default=200, ge=200, le=599)


QuantizationProfile = Literal[
    "fp16",
    "bf16",
    "fp8",
    "int8",
    "int4",
    "awq",
    "gptq",
    "q4_k_m",
    "q5_k_m",
    "q8_0",
]

ALLOWED_QUANTIZATION_PROFILES: frozenset[str] = frozenset(
    {
        "fp16",
        "bf16",
        "fp8",
        "int8",
        "int4",
        "awq",
        "gptq",
        "q4_k_m",
        "q5_k_m",
        "q8_0",
    }
)


class ServingStreamRequest(BaseModel):
    """Contrato de requisição para inferência em streaming (SSE ou WebSocket)."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    tenant_id: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    backend: ServingBackend = Field(default=ServingBackend.VLLM)
    prompt: str | None = Field(default=None)
    messages: list[ChatMessage] = Field(default_factory=list)
    evidence: list[EvidenceChunk] = Field(default_factory=list)
    claims: list[CitationClaim] = Field(default_factory=list)
    quantization: QuantizationProfile | None = Field(default=None)
    max_context_tokens: int = Field(default=4096, ge=128, le=1_048_576)
    max_tokens: int = Field(default=512, ge=1, le=32_768)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0, allow_inf_nan=False)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0, allow_inf_nan=False)
    buffer_until_verified: bool = Field(default=False)

    @field_validator(
        "max_context_tokens",
        "max_tokens",
        "temperature",
        "timeout_seconds",
        mode="before",
    )
    @classmethod
    def _reject_bool_numeric_fields(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError(
                "FAIL_CLOSED: campos numéricos de ServingStreamRequest não aceitam booleano."
            )
        return value

    @field_validator("backend", mode="before")
    @classmethod
    def _validate_backend_enum(cls, value: Any) -> Any:
        return _parse_strict_serving_backend(value)

    @field_validator("quantization", mode="before")
    @classmethod
    def _normalize_quantization(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @model_validator(mode="after")
    def _validate_prompt_or_messages(self) -> ServingStreamRequest:
        has_prompt = bool(self.prompt and self.prompt.strip())
        if not has_prompt and not self.messages:
            raise ValueError("Informe 'prompt' não vazio ou ao menos uma mensagem em 'messages'.")
        if self.max_tokens >= self.max_context_tokens:
            raise ValueError(
                "FAIL_CLOSED: 'max_tokens' deve ser estritamente menor que 'max_context_tokens'."
            )
        return self

    def effective_query(self) -> str:
        """Retorna o texto principal da consulta para o gate de citações."""
        if self.prompt and self.prompt.strip():
            return self.prompt.strip()
        for msg in reversed(self.messages):
            if msg.role == "user" and msg.content.strip():
                return msg.content.strip()
        return self.messages[-1].content.strip()

    def effective_messages(self) -> list[dict[str, str]]:
        """Normaliza a entrada para a lista de mensagens esperada por vLLM e Ollama."""
        if self.messages:
            return [{"role": m.role, "content": m.content} for m in self.messages]
        assert self.prompt is not None
        return [{"role": "user", "content": self.prompt}]

    def effective_prompt_text(self) -> str:
        """Concatena todos os turnos de `effective_messages()` em complexidade O(N) linear."""
        parts: list[str] = []
        for msg in self.effective_messages():
            role = msg["role"].strip()
            content = msg["content"].strip()
            if content:
                parts.append(f"{role}: {content}" if role else content)
        return "\n".join(parts)


class StreamEvent(BaseModel):
    """Evento serializado em JSON para transmissão via SSE ou WebSocket."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    event: StreamEventType
    sequence: int = Field(ge=0)
    delta: str | None = None
    answer: str | None = None
    citation_proof: CitationProofContract | None = None
    algorithm_card_digest: str | None = Field(default=None, min_length=64, max_length=66)
    derived_epistemic_state: DerivedEpistemicState = Field(default="UNVERIFIED")
    error_code: str | None = None
    detail: str | None = None
    http_status: int | None = Field(default=None, ge=200, le=599)
    ttft_ms: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    tpot_ms: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    fail_closed: bool = Field(default=True)

    @field_validator("ttft_ms", "tpot_ms", mode="before")
    @classmethod
    def _reject_bool_latency_metrics(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("FAIL_CLOSED: métricas numéricas de StreamEvent não aceitam booleano.")
        return value

    @field_validator("algorithm_card_digest")
    @classmethod
    def _validate_stream_algorithm_card_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_sha256_hex(value, "algorithm_card_digest")

    @model_validator(mode="after")
    def _validate_stream_epistemic_invariants(self) -> StreamEvent:
        if self.event not in {StreamEventType.CITATION_VERIFIED, StreamEventType.DONE}:
            if (
                self.derived_epistemic_state != "UNVERIFIED"
                or self.algorithm_card_digest is not None
            ):
                raise ValueError(
                    "FAIL_CLOSED: eventos não verificados exigem derived_epistemic_state='UNVERIFIED' "
                    "e algorithm_card_digest=None."
                )
            return self
        if self.citation_proof is None:
            if (
                self.derived_epistemic_state != "UNVERIFIED"
                or self.algorithm_card_digest is not None
            ):
                raise ValueError(
                    "FAIL_CLOSED: StreamEvent sem citation_proof não pode declarar estado epistêmico verificado."
                )
            return self
        if self.derived_epistemic_state != self.citation_proof.derived_epistemic_state:
            raise ValueError(
                "FAIL_CLOSED: derived_epistemic_state do StreamEvent diverge do citation_proof verificado."
            )
        if self.algorithm_card_digest != self.citation_proof.algorithm_card_digest:
            raise ValueError(
                "FAIL_CLOSED: algorithm_card_digest do StreamEvent diverge do citation_proof verificado."
            )
        return self


class AsyncInferenceJobRequest(BaseModel):
    """Requisição para agendamento de inferência assíncrona em fila Redis/Celery."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    request: ServingStreamRequest
    queue_name: str = Field(default="arkhe.serving.inference", min_length=1, max_length=128)
    priority: int = Field(default=5, ge=0, le=9)
    idempotency_key: str | None = Field(default=None, max_length=128)


class AsyncJobRecord(BaseModel):
    """Registro persistido de estado e resultado de um job assíncrono."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    job_id: str = Field(min_length=1)
    queue_name: str = Field(min_length=1)
    status: JobStatus
    backend: ServingBackend
    model: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    answer: str | None = None
    citation_proof: CitationProofContract | None = None
    error_code: str | None = None
    detail: str | None = None
    celery_task_id: str | None = None


class AsyncJobEnqueueResponse(BaseModel):
    """Resposta HTTP 202 retornada ao enfileirar um job assíncrono."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    job_id: str = Field(min_length=1)
    queue_name: str = Field(min_length=1)
    status: JobStatus
    celery_task_id: str | None = None


class ProblemDetails(BaseModel):
    """Envelope canônico de erro HTTP conforme RFC 9457 (`application/problem+json`)."""

    model_config = ConfigDict(
        extra="allow", populate_by_name=True, strict=True, allow_inf_nan=False
    )

    type: str = Field(
        min_length=1,
        description="URI RFC 9457 que identifica a categoria do problema.",
    )
    title: str = Field(
        min_length=1,
        description="Resumo curto e legível da categoria do erro HTTP.",
    )
    status: int = Field(
        ge=100,
        le=599,
        description="Código de status HTTP gerado pelo servidor de origem.",
    )
    detail: str = Field(
        min_length=1,
        description="Explicação sanitizada específica desta ocorrência (sem vazar detalhes internos).",
    )
    instance: str | None = Field(
        default=None,
        description="Referência URI da ocorrência específica (ex.: caminho da requisição).",
    )
    code: str = Field(
        min_length=1,
        description="Código de erro estável legível por máquina.",
    )
    error: str = Field(
        min_length=1,
        description="Alias retrocompatível de `code` para consumidores legados.",
    )
    fail_closed: bool = Field(
        default=True,
        description="Indica aplicação fail-closed do controle no gateway.",
    )

    @classmethod
    def from_error(
        cls,
        *,
        status: int,
        code: str,
        detail: str,
        instance: str | None = None,
        title: str | None = None,
        fail_closed: bool = True,
        **extensions: Any,
    ) -> ProblemDetails:
        """Constrói um envelope RFC 9457 determinístico a partir de status, código e detalhe."""
        cleaned_code = code.strip() or f"http_{status}"
        slug = cleaned_code.lower().replace("_", "-")
        if title is None:
            try:
                resolved_title = HTTPStatus(status).phrase
            except ValueError:
                resolved_title = "Error"
        else:
            resolved_title = title
        cleaned_detail = detail.strip() or resolved_title
        return cls(
            type=f"urn:arkhe:problem:{slug}",
            title=resolved_title,
            status=status,
            detail=cleaned_detail,
            instance=instance,
            code=cleaned_code,
            error=cleaned_code,
            fail_closed=fail_closed,
            **extensions,
        )


class ServingGatewayError(Exception):
    """Exceção base fail-closed do gateway de serving."""

    def __init__(self, error_code: str, detail: str, http_status: int) -> None:
        super().__init__(detail)
        self.error_code = error_code
        self.detail = detail
        self.http_status = http_status


class CitationGateRejectedError(ServingGatewayError):
    """Erro 422 levantado quando o gate de citações recusa afirmação sem suporte."""

    def __init__(self, error_code: str, detail: str) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=422)


class UpstreamServingError(ServingGatewayError):
    """Erro 503 levantado quando vLLM, Ollama ou verificador está indisponível."""

    def __init__(self, error_code: str, detail: str) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=503)


class QueueUnavailableError(ServingGatewayError):
    """Erro 503 levantado quando o broker Redis/Celery está indisponível."""

    def __init__(self, error_code: str, detail: str) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=503)


class IdempotencyConflictError(ServingGatewayError):
    """Erro 409 levantado quando a mesma chave de idempotência é reutilizada com payload divergente."""

    def __init__(
        self,
        error_code: str = "idempotency_conflict",
        detail: str = "Chave de idempotência já utilizada para este tenant com payload divergente.",
    ) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=409)


class ExecutionState(str, Enum):
    """Estado de execução H5 <-> FS para prevenção de replay e consumo único de R0."""

    IN_FLIGHT = "in-flight"
    CONSUMED = "consumed"
    ABORTED = "aborted"


class ContainmentLevel(str, Enum):
    """Níveis de contenção Ring 0-6 v7 com escalonamento severo L5 e downgrade L2 -> L1 -> L0."""

    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L4 = "L4"
    L5 = "L5"


class TtsVoicePolicy(BaseModel):
    """Política GOV1 -> G3 de allowlist de vozes sintéticas, consent_scope e dual-epoch no TTS."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    policy_epoch: int = Field(default=1, ge=1)
    safety_plane_epoch: int = Field(default=1, ge=1)
    allowed_tts_voices: tuple[str, ...] = Field(default=("pt_BR-faber-medium",))
    allowed_consent_scopes: tuple[str, ...] = Field(default=("tts.synthetic.approved_voice",))
    v0_formal_anchor_digest: str = Field(
        default=_DEFAULT_V0_FORMAL_ANCHOR_DIGEST,
        min_length=64,
        max_length=64,
    )
    gov2_mandate_digest: str = Field(
        default=_DEFAULT_GOV2_MANDATE_DIGEST,
        min_length=64,
        max_length=64,
    )
    mtace_attestation_id: str = Field(
        default="mtace-h4-fs-dual-tee-v7", min_length=1, max_length=128
    )
    require_c2pa_provenance: bool = Field(default=True)
    g3_signing_key: str = Field(
        default="arkhe-g3-safety-plane-independent-key-v7",
        min_length=16,
        repr=False,
    )
    gate_signing_key: str = Field(
        default="arkhe-g1-g6-receipt-chain-key-v7",
        min_length=16,
        repr=False,
    )

    @model_validator(mode="after")
    def _validate_policy_fail_closed(self) -> TtsVoicePolicy:
        if not self.allowed_tts_voices or any(not v.strip() for v in self.allowed_tts_voices):
            raise ValueError(
                "FAIL_CLOSED: allowed_tts_voices deve conter ao menos uma voz aprovada em GOV1."
            )
        if not self.allowed_consent_scopes or any(
            not s.strip() for s in self.allowed_consent_scopes
        ):
            raise ValueError(
                "FAIL_CLOSED: allowed_consent_scopes deve conter ao menos um escopo de consentimento válido."
            )
        if self.g3_signing_key == self.gate_signing_key:
            raise ValueError(
                "FAIL_CLOSED: g3_signing_key deve ser independente de gate_signing_key (G3 SafetyPlane)."
            )
        return self

    def is_voice_allowed(self, voice: str) -> bool:
        """Verifica se a voz solicitada pertence à allowlist GOV1."""
        normalized = voice.strip()
        return bool(normalized) and normalized in self.allowed_tts_voices

    def is_consent_scope_allowed(self, consent_scope: str | None) -> bool:
        """Verifica se o consent_scope é autorizado pelo G3 SafetyPlane."""
        if not consent_scope:
            return False
        normalized = consent_scope.strip()
        return bool(normalized) and normalized in self.allowed_consent_scopes


class SyntheticProvenanceTag(BaseModel):
    """Marcador C4/C2PA obrigatório anexado à saída sintética de áudio e metadados do TTS."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    ring_stage: Literal["C4"] = "C4"
    standard: Literal["C2PA-v2.1"] = "C2PA-v2.1"
    claim_generator: str = Field(default="arkhe-serving-gateway/tts-gate", min_length=1)
    digital_source_type: Literal[
        "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
    ] = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
    synthetic_audio: Literal[True] = True
    voice_id: str = Field(min_length=1, max_length=128)
    consent_scope: str = Field(min_length=1, max_length=128)
    audio_sha256: str = Field(min_length=64, max_length=64)
    c2pa_manifest_digest: str = Field(min_length=64, max_length=64)
    receipt_id: str = Field(min_length=1, max_length=128)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ReceiptEpochHeader(BaseModel):
    """Cabeçalho R0 com dual-epoch, cadeia completa G1-G6, G3 independente e estado H5 <-> FS."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    receipt_id: str = Field(min_length=1, max_length=128)
    candidate_act_stage: Literal["G0"] = "G0"
    non_effective_until_fs: Literal[True] = True
    policy_epoch: int = Field(ge=1)
    safety_plane_epoch: int = Field(ge=1)
    gate_signatures: dict[str, str]
    g3_independent_signature: str = Field(min_length=64, max_length=64)
    h5_fs_state: ExecutionState = Field(default=ExecutionState.IN_FLIGHT)
    h4_dual_tee_attestation: str = Field(min_length=1, max_length=128)
    v0_formal_anchor_digest: str = Field(min_length=64, max_length=64)
    gov2_tripwire_targets: tuple[Literal["TW4", "TW5"], ...] = ("TW4", "TW5")
    tripwire_audit_targets: tuple[str, ...] = ("TW1", "TW2", "TW3", "TW4", "TW5")
    fs_commit_targets: tuple[str, ...] = ("R6", "H5", "L5", "V1")
    canonical_recovery_route: Literal["L4 -> RING 6 (R1-R7)"] = "L4 -> RING 6 (R1-R7)"
    containment_level: ContainmentLevel = Field(default=ContainmentLevel.L0)
    downgrade_path: tuple[ContainmentLevel, ...] = (
        ContainmentLevel.L2,
        ContainmentLevel.L1,
        ContainmentLevel.L0,
    )
    receipt_digest: str = Field(min_length=64, max_length=64)

    @model_validator(mode="after")
    def _validate_gate_chain(self) -> ReceiptEpochHeader:
        if set(self.gate_signatures.keys()) != _REQUIRED_GATE_CHAIN:
            raise ValueError(
                "FAIL_CLOSED: ReceiptEpochHeader exige cadeia completa de assinaturas G1-G6."
            )
        for gate_id, sig in self.gate_signatures.items():
            if len(sig) != 64:
                raise ValueError(
                    f"FAIL_CLOSED: assinatura inválida para o portão {gate_id} em ReceiptEpochHeader."
                )
        if self.gate_signatures["G3"] != self.g3_independent_signature:
            raise ValueError(
                "FAIL_CLOSED: g3_independent_signature deve corresponder à assinatura G3 da cadeia."
            )
        return self


class TtsAntiDeepfakeRejectedError(ServingGatewayError):
    """Erro 403 fail-closed levantado pelo veto G3/GOV1/FS contra síntese TTS não autorizada."""

    def __init__(
        self,
        error_code: str,
        detail: str,
        *,
        containment_level: ContainmentLevel = ContainmentLevel.L5,
        recovery_route: str = "L4 -> RING 6 (R1-R7)",
    ) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=403)
        self.containment_level = containment_level
        self.recovery_route = recovery_route


class VisionPayloadError(ServingGatewayError):
    """Erro fail-closed (413/422) levantado quando o payload visual viola limites de segurança."""

    def __init__(self, error_code: str, detail: str, *, http_status: int = 422) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=http_status)


class GroundedRegion(BaseModel):
    """Região visual extraída por VLM/OCR ancorada ao `image_sha256` da imagem original."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    region_id: str = Field(min_length=1, max_length=128)
    label: str = Field(default="text", min_length=1, max_length=64)
    text: str = Field(min_length=1)
    bbox: tuple[float, float, float, float]
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    image_sha256: str = Field(min_length=64, max_length=66)

    @field_validator("image_sha256")
    @classmethod
    def _validate_region_image_sha256(cls, value: str) -> str:
        return _validate_sha256_hex(value, "image_sha256")

    @field_validator("bbox")
    @classmethod
    def _validate_bbox(
        cls, value: tuple[float, float, float, float]
    ) -> tuple[float, float, float, float]:
        x1, y1, x2, y2 = value
        if not all(math.isfinite(coord) for coord in (x1, y1, x2, y2)):
            raise ValueError("Coordenadas de 'bbox' devem ser números finitos.")
        if x1 < 0.0 or y1 < 0.0 or x2 > 1.0 or y2 > 1.0:
            raise ValueError(
                "Coordenadas de 'bbox' devem estar normalizadas no intervalo [0.0, 1.0]."
            )
        if x1 >= x2 or y1 >= y2:
            raise ValueError("Coordenadas de 'bbox' exigem x1 < x2 e y1 < y2.")
        return (x1, y1, x2, y2)


class GroundedDocumentResult(BaseModel):
    """Resultado estruturado de extração visual/OCR selado e assinado com `image_sha256`."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    tenant_id: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    backend: ServingBackend
    mime_type: str = Field(min_length=1, max_length=64)
    image_sha256: str = Field(min_length=64, max_length=66)
    width: int = Field(ge=1)
    height: int = Field(ge=1)
    payload_bytes: int = Field(ge=1)
    extracted_text: str = Field(min_length=1)
    regions: list[GroundedRegion] = Field(min_length=1)
    record_digest: str = Field(min_length=64, max_length=66)
    signature: str = Field(min_length=64, max_length=128)
    signature_alg: str = Field(min_length=1, max_length=64)

    @field_validator("mime_type")
    @classmethod
    def _validate_result_mime_type(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_VISION_MIME_TYPES:
            raise ValueError(
                f"Tipo MIME {value!r} não suportado. Permitidos: {sorted(ALLOWED_VISION_MIME_TYPES)}."
            )
        return normalized

    @field_validator("image_sha256")
    @classmethod
    def _validate_doc_image_sha256(cls, value: str) -> str:
        return _validate_sha256_hex(value, "image_sha256")

    @field_validator("record_digest")
    @classmethod
    def _validate_record_digest(cls, value: str) -> str:
        return _validate_sha256_hex(value, "record_digest")

    @model_validator(mode="after")
    def _validate_regions_anchored(self) -> GroundedDocumentResult:
        for region in self.regions:
            if region.image_sha256 != self.image_sha256:
                raise ValueError(
                    f"Região {region.region_id!r} possui image_sha256 divergente do documento."
                )
        return self


class VisionExtractRequest(BaseModel):
    """Requisição para extração documental/OCR via VLM em `POST /v1/serving/vision/extract`."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    tenant_id: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    backend: ServingBackend = Field(default=ServingBackend.VLLM)
    mime_type: str = Field(min_length=1, max_length=64)
    image_base64: str = Field(min_length=1)
    expected_image_sha256: str | None = Field(default=None, min_length=64, max_length=66)
    prompt: str = Field(
        default=(
            "Extraia o texto e as regiões ancoradas do documento em JSON com "
            "'extracted_text' e 'regions' ([{region_id, label, text, bbox, confidence}])."
        ),
        min_length=1,
    )
    max_tokens: int = Field(default=1024, ge=1, le=32_768)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)

    @field_validator("backend", mode="before")
    @classmethod
    def _validate_vision_backend_enum(cls, value: Any) -> Any:
        return _parse_strict_serving_backend(value)

    @field_validator("mime_type")
    @classmethod
    def _validate_request_mime_type(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_VISION_MIME_TYPES:
            raise ValueError(
                f"Tipo MIME {value!r} não suportado. Permitidos: {sorted(ALLOWED_VISION_MIME_TYPES)}."
            )
        return normalized

    @field_validator("expected_image_sha256")
    @classmethod
    def _validate_expected_sha256(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_sha256_hex(value, "expected_image_sha256")


class VisionExtractResponse(BaseModel):
    """Resposta HTTP 200 de `POST /v1/serving/vision/extract` com `GroundedDocumentResult` assinado."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    result: GroundedDocumentResult
    fail_closed: bool = Field(default=True)
    latency_ms: float = Field(ge=0.0)


@runtime_checkable
class AsyncClosableProtocol(Protocol):
    """Contrato assíncrono para liberação determinística de clientes e pools no shutdown."""

    async def aclose(self) -> None:
        """Libera clientes HTTP/Redis e recursos internos criados pela instância."""
        ...


@runtime_checkable
class CitationVerifierProtocol(Protocol):
    """Contrato assíncrono para verificadores de citação (`arkhe-ask` ou `arkhe-native`)."""

    async def verify(
        self,
        *,
        tenant_id: str,
        query: str,
        answer: str,
        evidence: list[EvidenceChunk],
        claims: list[CitationClaim],
    ) -> CitationVerificationResult:
        """Verifica se a resposta gerada possui suporte verificável nas evidências."""
        ...


@runtime_checkable
class AsyncJobQueueProtocol(Protocol):
    """Contrato assíncrono para fila de jobs pesados (Redis / Celery / em memória)."""

    async def enqueue(self, job_request: AsyncInferenceJobRequest) -> AsyncJobRecord:
        """Enfileira um job assíncrono e retorna seu registro inicial."""
        ...

    async def get(self, job_id: str) -> AsyncJobRecord | None:
        """Consulta o estado atual de um job pelo identificador."""
        ...

    async def update(self, record: AsyncJobRecord) -> None:
        """Atualiza o registro de estado do job."""
        ...

    async def ping(self) -> dict[str, Any]:
        """Retorna metadados de prontidão da fila sem expor credenciais."""
        ...


class VoiceEventType(str, Enum):
    """Tipos de eventos bidirecionais do canal WebSocket de voz (`/v1/serving/voice/ws`)."""

    AUDIO_CHUNK = "audio_chunk"
    TRANSCRIPT_DELTA = "transcript_delta"
    LLM_DELTA = "llm_delta"
    TTS_AUDIO_CHUNK = "tts_audio_chunk"
    BARGE_IN = "barge_in"
    TURN_INTERRUPTED = "turn_interrupted"
    TURN_COMPLETED = "turn_completed"
    ERROR = "error"


class VoiceLatencyBudget(BaseModel):
    """Orçamento determinístico de latência e tamanho de frame do pipeline de voz."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    max_barge_in_cancel_ms: float = Field(default=150.0, gt=0.0, le=5000.0)
    max_audio_frame_bytes: int = Field(default=65_536, ge=256, le=4_194_304)
    stt_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    tts_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    max_turn_audio_bytes: int = Field(default=10_485_760, ge=1024, le=52_428_800)


class VoiceSessionConfig(BaseModel):
    """Configuração inicial da sessão WebSocket bidirecional de voz."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    tenant_id: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    backend: ServingBackend = Field(default=ServingBackend.VLLM)
    mime_type: str = Field(default="audio/pcm;rate=16000", min_length=3, max_length=128)
    sample_rate_hz: int = Field(default=16000, ge=8000, le=48000)
    language: str = Field(default="pt-BR", min_length=2, max_length=16)
    voice: str = Field(default="pt_BR-faber-medium", min_length=1, max_length=128)
    consent_scope: str = Field(default="tts.synthetic.approved_voice", min_length=1, max_length=128)
    system_prompt: str | None = Field(default=None)
    max_tokens: int = Field(default=512, ge=1, le=32_768)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    latency_budget: VoiceLatencyBudget = Field(default_factory=VoiceLatencyBudget)

    @model_validator(mode="after")
    def _validate_audio_mime_type(self) -> VoiceSessionConfig:
        if not self.mime_type.strip().lower().startswith("audio/"):
            raise ValueError(
                f"FAIL_CLOSED: mime_type de voz deve iniciar com 'audio/', recebido: {self.mime_type!r}"
            )
        return self


class VoiceClientFrame(BaseModel):
    """Frame enviado pelo cliente no canal WebSocket `/v1/serving/voice/ws`."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    event: Literal[VoiceEventType.AUDIO_CHUNK, VoiceEventType.BARGE_IN]
    turn_id: str | None = Field(default=None, max_length=128)
    audio_b64: str | None = Field(default=None)
    mime_type: str | None = Field(default=None, max_length=128)
    vad_speech: bool = Field(default=False)
    end_of_turn: bool = Field(default=False)
    reason: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def _validate_client_frame(self) -> VoiceClientFrame:
        if (
            self.event is VoiceEventType.AUDIO_CHUNK
            and self.audio_b64 is None
            and not self.end_of_turn
        ):
            raise ValueError(
                "Frame 'audio_chunk' exige 'audio_b64' preenchido ou 'end_of_turn=true'."
            )
        if self.mime_type is not None and not self.mime_type.strip().lower().startswith("audio/"):
            raise ValueError(
                f"FAIL_CLOSED: mime_type de voz deve iniciar com 'audio/', recebido: {self.mime_type!r}"
            )
        return self


class VoiceStreamEvent(BaseModel):
    """Evento JSON emitido pelo gateway no canal WebSocket `/v1/serving/voice/ws`."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    event: VoiceEventType
    sequence: int = Field(ge=0)
    turn_id: str | None = None
    delta: str | None = None
    is_final: bool | None = None
    audio_b64: str | None = None
    mime_type: str | None = None
    chunk_index: int | None = Field(default=None, ge=0)
    audio_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    transcript: str | None = None
    answer: str | None = None
    cancel_latency_ms: float | None = Field(default=None, ge=0.0)
    dropped_chunks: int | None = Field(default=None, ge=0)
    reason: str | None = None
    error_code: str | None = None
    detail: str | None = None
    http_status: int | None = Field(default=None, ge=200, le=599)
    fail_closed: bool = Field(default=True)
    synthetic_provenance: SyntheticProvenanceTag | None = None
    receipt_header: ReceiptEpochHeader | None = None
    containment_level: ContainmentLevel | None = None


class TranscriptChunk(BaseModel):
    """Delta incremental emitido por um adaptador STT em streaming."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    text: str
    is_final: bool = False


class TtsAudioChunk(BaseModel):
    """Chunk incremental de áudio sintetizado por um adaptador TTS."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    audio_bytes: bytes
    mime_type: str = Field(default="audio/pcm;rate=16000", min_length=3, max_length=128)
    chunk_index: int = Field(default=0, ge=0)
    is_final: bool = False
    synthetic_provenance: SyntheticProvenanceTag | None = None
    receipt_header: ReceiptEpochHeader | None = None


@runtime_checkable
class StreamingSttAdapter(Protocol):
    """Contrato assíncrono para adaptadores STT em streaming (ex.: Whisper)."""

    def stream_transcribe(
        self,
        audio_chunks: AsyncIterator[bytes],
        *,
        mime_type: str,
        language: str,
        sample_rate_hz: int,
    ) -> AsyncIterator[TranscriptChunk]:
        """Transcreve frames de áudio incrementalmente em deltas de transcrição."""
        ...


@runtime_checkable
class StreamingTtsAdapter(Protocol):
    """Contrato assíncrono para adaptadores TTS chunked (ex.: Piper)."""

    def stream_synthesize(
        self,
        text_deltas: AsyncIterator[str],
        *,
        voice: str,
        language: str,
    ) -> AsyncIterator[TtsAudioChunk]:
        """Sintetiza deltas de texto do LLM em chunks incrementais de áudio."""
        ...


METRIC_GATEWAY_TENANT_TOKENS_TOTAL = "arkhe_gateway_tenant_tokens_total"
METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL = "arkhe_gateway_quota_rejections_total"
METRIC_SERVING_EGRESS_DLP_BLOCKS_TOTAL = "arkhe_serving_egress_dlp_blocks_total"
METRIC_SERVING_WS_REJECTIONS_TOTAL = "arkhe_serving_ws_rejections_total"
METRIC_RAG_CHAFF_REJECTIONS_TOTAL = "arkhe_rag_chaff_rejections_total"
METRIC_RAG_SECURITY_REJECTIONS_TOTAL = "arkhe_rag_security_rejections_total"

WS_REJECTION_REASONS: frozenset[str] = frozenset(
    {"origin_denied", "duplicate_key", "frame_too_large", "schema_invalid"}
)

SOC_REQUIRED_AI_ALERTS: tuple[tuple[str, str], ...] = (
    ("ArkheSocAiCostHarvestingSpike", METRIC_GATEWAY_TENANT_TOKENS_TOTAL),
    ("ArkheSocAiDenialOfServiceSaturation", METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL),
    ("ArkheSocAiEgressDlpExfiltrationDetected", METRIC_SERVING_EGRESS_DLP_BLOCKS_TOTAL),
    ("ArkheSocRagChaffPoisoningSpike", METRIC_RAG_CHAFF_REJECTIONS_TOTAL),
    ("ArkheSocRagSecurityCollectionSpike", METRIC_RAG_SECURITY_REJECTIONS_TOTAL),
)


class TraceEscalationLevel(str, Enum):
    """Níveis de escalonamento RING 3 (L0–L5) com downgrade explícito L2 -> L1 -> L0."""

    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"
    L5 = "L5"


class TripwireSignal(str, Enum):
    """Sinais TRIP (TW1–TW5 -> V1), incluindo GOV2 -> {TW4, TW5} com simetria severe -> L5."""

    TW1_ARI = "TW1_ARI"
    TW2_PRDS = "TW2_PRDS"
    TW3_TMD = "TW3_TMD"
    TW4 = "TW4"
    TW5 = "TW5"


class Ring6RecoveryStep(str, Enum):
    """Caminho canônico único L4 -> RING 6 (R1–R9), sem L4.5 paralelo."""

    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"
    R5 = "R5"
    R6 = "R6"
    R7 = "R7"
    R8 = "R8"
    R9 = "R9"


class FsHandoffState(str, Enum):
    """Estado de handoff H5 <-> FS para reserva e liquidação de orçamento."""

    IDLE = "idle"
    IN_FLIGHT = "in-flight"
    CONSUMED = "consumed"


class TenantBudgetPolicy(BaseModel):
    """Política dual-epoch (GOV1) de orçamento de tokens e concorrência por tenant."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    policy_epoch: int = Field(default=1, ge=1)
    safety_plane_epoch: int = Field(default=1, ge=1)
    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: float = Field(default=60.0, gt=0.0)
    tenant_token_budget_per_window: int = Field(default=64_000, ge=1)
    max_concurrent_streams_per_tenant: int = Field(default=4, ge=1)
    max_async_jobs_per_tenant: int = Field(default=8, ge=1)
    warning_threshold_ratio: float = Field(default=0.80, gt=0.0, lt=1.0)
    l2_max_tokens_cap: int = Field(default=128, ge=1)
    persistent_abuse_threshold: int = Field(default=3, ge=1)
    v0_formal_anchor_verified: bool = Field(default=True)

    def gov4_promotion_allowed(self) -> bool:
        """Promoções em GOV4 são condicionadas à ancoragem formal V0 -> H5 -> GOV4."""
        return (
            self.v0_formal_anchor_verified
            and self.policy_epoch >= 1
            and self.safety_plane_epoch >= 1
        )


class QuotaDecision(BaseModel):
    """Decisão determinística do guarda de cotas com rastreabilidade Ring 0–6 v7."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    allowed: bool
    tenant_id: str = Field(min_length=1, max_length=128)
    trace_level: TraceEscalationLevel = TraceEscalationLevel.L0
    previous_trace_level: TraceEscalationLevel = TraceEscalationLevel.L0
    downgrade_transition: str | None = None
    policy_epoch: int = Field(default=1, ge=1)
    safety_plane_epoch: int = Field(default=1, ge=1)
    effective_max_tokens: int = Field(default=512, ge=1)
    reserved_tokens: int = Field(default=0, ge=0)
    used_tokens: int = Field(default=0, ge=0)
    budget_tokens: int = Field(default=64_000, ge=1)
    budget_utilization_ratio: float = Field(default=0.0, ge=0.0)
    tripwires: list[TripwireSignal] = Field(default_factory=list)
    audit_v1_recorded: bool = False
    h5_fs_state: FsHandoffState = FsHandoffState.IDLE
    mtace_targets: tuple[str, str] = ("H4", "FS")
    v0_anchor_verified: bool = True
    gov4_promotion_allowed: bool = True
    ring6_path: list[Ring6RecoveryStep] = Field(default_factory=list)
    r8_context_fresh: bool | None = None
    r9_policy_valid: bool | None = None
    http_status: int = Field(default=200, ge=200, le=599)
    error_code: str | None = None
    detail: str | None = None
