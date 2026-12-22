"""Contratos Pydantic de streaming (SSE/WebSocket), gate de citações e fila assíncrona."""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)


def validate_upstream_url(url: str, *, field_name: str = "upstream_url") -> str:
    """Valida URLs upstream HTTP(S) rejeitando credenciais embutidas e hosts link-local/metadados."""
    normalized = url.strip()
    if not normalized:
        raise ValueError(f"FAIL_CLOSED: {field_name} não pode ser vazio.")

    parsed = urlsplit(normalized)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(f"FAIL_CLOSED: {field_name} exige esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"FAIL_CLOSED: {field_name} não pode conter credenciais embutidas na URL.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"FAIL_CLOSED: {field_name} exige hostname válido.")

    normalized_host = hostname.lower().rstrip(".")
    if normalized_host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"FAIL_CLOSED: {field_name} aponta para host de metadados bloqueado.")

    try:
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
            normalized_host
        )
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        candidate_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            candidate_ips.append(ip_obj.ipv4_mapped)
        for candidate in candidate_ips:
            if candidate.is_link_local or candidate.is_unspecified or candidate.is_multicast:
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} aponta para endereço link-local/metadados bloqueado."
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


class ChatMessage(BaseModel):
    """Mensagem de entrada compatível com APIs de chat (vLLM / Ollama)."""

    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=1, max_length=32)
    content: str = Field(min_length=1)


class EvidenceChunk(BaseModel):
    """Trecho de evidência associado a um tenant para verificação de citações."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=256)
    text: str = Field(min_length=1)
    tenant_id: str | None = Field(default=None, max_length=128)


class CitationClaim(BaseModel):
    """Afirmação estruturada vinculada a um identificador de evidência."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1, max_length=256)


class CitationProofContract(BaseModel):
    """Prova determinística de citação compatível com o contrato `arkhe-ask`."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1)
    evidence_ids: list[str] = Field(default_factory=list)
    record_digest: str = Field(min_length=1)
    verifier_backend: CitationGateMode


class CitationVerificationResult(BaseModel):
    """Resultado tipado da verificação fail-closed de citações."""

    model_config = ConfigDict(extra="forbid")

    verified: bool
    citation_proof: CitationProofContract | None = None
    error_code: str | None = None
    detail: str | None = None
    http_status: int = Field(default=200, ge=200, le=599)


class ServingStreamRequest(BaseModel):
    """Contrato de requisição para inferência em streaming (SSE ou WebSocket)."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    backend: ServingBackend = Field(default=ServingBackend.VLLM)
    prompt: str | None = Field(default=None)
    messages: list[ChatMessage] = Field(default_factory=list)
    evidence: list[EvidenceChunk] = Field(default_factory=list)
    claims: list[CitationClaim] = Field(default_factory=list)
    quantization: str | None = Field(default=None, max_length=64)
    max_context_tokens: int = Field(default=4096, ge=128, le=1_048_576)
    max_tokens: int = Field(default=512, ge=1, le=32_768)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    buffer_until_verified: bool = Field(default=False)

    @model_validator(mode="after")
    def _validate_prompt_or_messages(self) -> ServingStreamRequest:
        has_prompt = bool(self.prompt and self.prompt.strip())
        if not has_prompt and not self.messages:
            raise ValueError("Informe 'prompt' não vazio ou ao menos uma mensagem em 'messages'.")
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


class StreamEvent(BaseModel):
    """Evento serializado em JSON para transmissão via SSE ou WebSocket."""

    model_config = ConfigDict(extra="forbid")

    event: StreamEventType
    sequence: int = Field(ge=0)
    delta: str | None = None
    answer: str | None = None
    citation_proof: CitationProofContract | None = None
    error_code: str | None = None
    detail: str | None = None
    http_status: int | None = Field(default=None, ge=200, le=599)
    ttft_ms: float | None = Field(default=None, ge=0.0)
    fail_closed: bool = Field(default=True)


class AsyncInferenceJobRequest(BaseModel):
    """Requisição para agendamento de inferência assíncrona em fila Redis/Celery."""

    model_config = ConfigDict(extra="forbid")

    request: ServingStreamRequest
    queue_name: str = Field(default="arkhe.serving.inference", min_length=1, max_length=128)
    priority: int = Field(default=5, ge=0, le=9)
    idempotency_key: str | None = Field(default=None, max_length=128)


class AsyncJobRecord(BaseModel):
    """Registro persistido de estado e resultado de um job assíncrono."""

    model_config = ConfigDict(extra="forbid")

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

    model_config = ConfigDict(extra="forbid")

    job_id: str = Field(min_length=1)
    queue_name: str = Field(min_length=1)
    status: JobStatus
    celery_task_id: str | None = None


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

    model_config = ConfigDict(extra="forbid")

    max_barge_in_cancel_ms: float = Field(default=150.0, gt=0.0, le=5000.0)
    max_audio_frame_bytes: int = Field(default=65_536, ge=256, le=4_194_304)
    stt_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    tts_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    max_turn_audio_bytes: int = Field(default=10_485_760, ge=1024, le=52_428_800)


class VoiceSessionConfig(BaseModel):
    """Configuração inicial da sessão WebSocket bidirecional de voz."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    backend: ServingBackend = Field(default=ServingBackend.VLLM)
    mime_type: str = Field(default="audio/pcm;rate=16000", min_length=3, max_length=128)
    sample_rate_hz: int = Field(default=16000, ge=8000, le=48000)
    language: str = Field(default="pt-BR", min_length=2, max_length=16)
    voice: str = Field(default="pt_BR-faber-medium", min_length=1, max_length=128)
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

    model_config = ConfigDict(extra="forbid")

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

    model_config = ConfigDict(extra="forbid")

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


class TranscriptChunk(BaseModel):
    """Delta incremental emitido por um adaptador STT em streaming."""

    model_config = ConfigDict(extra="forbid")

    text: str
    is_final: bool = False


class TtsAudioChunk(BaseModel):
    """Chunk incremental de áudio sintetizado por um adaptador TTS."""

    model_config = ConfigDict(extra="forbid")

    audio_bytes: bytes
    mime_type: str = Field(default="audio/pcm;rate=16000", min_length=3, max_length=128)
    chunk_index: int = Field(default=0, ge=0)
    is_final: bool = False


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
METRIC_RAG_CHAFF_REJECTIONS_TOTAL = "arkhe_rag_chaff_rejections_total"

SOC_REQUIRED_AI_ALERTS: tuple[tuple[str, str], ...] = (
    ("ArkheSocAiCostHarvestingSpike", METRIC_GATEWAY_TENANT_TOKENS_TOTAL),
    ("ArkheSocAiDenialOfServiceSaturation", METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL),
    ("ArkheSocRagChaffPoisoningSpike", METRIC_RAG_CHAFF_REJECTIONS_TOTAL),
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

    model_config = ConfigDict(extra="forbid")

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

    model_config = ConfigDict(extra="forbid")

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
