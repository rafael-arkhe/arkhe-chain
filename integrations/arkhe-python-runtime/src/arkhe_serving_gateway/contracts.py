"""Contratos Pydantic de streaming (SSE/WebSocket), gate de citações e fila assíncrona."""

from __future__ import annotations

import ipaddress
import math
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALLOWED_VISION_MIME_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/webp"})
_HEX_LOWER: frozenset[str] = frozenset("0123456789abcdef")


def _validate_sha256_hex(value: str, field_name: str) -> str:
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or any(ch not in _HEX_LOWER for ch in cleaned):
        raise ValueError(
            f"Campo '{field_name}' deve conter exatamente 64 caracteres hexadecimais (SHA-256)."
        )
    return cleaned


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


class VisionPayloadError(ServingGatewayError):
    """Erro fail-closed (413/422) levantado quando o payload visual viola limites de segurança."""

    def __init__(self, error_code: str, detail: str, *, http_status: int = 422) -> None:
        super().__init__(error_code=error_code, detail=detail, http_status=http_status)


class GroundedRegion(BaseModel):
    """Região visual extraída por VLM/OCR ancorada ao `image_sha256` da imagem original."""

    model_config = ConfigDict(extra="forbid")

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

    model_config = ConfigDict(extra="forbid")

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

    model_config = ConfigDict(extra="forbid")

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

    model_config = ConfigDict(extra="forbid")

    result: GroundedDocumentResult
    fail_closed: bool = Field(default=True)
    latency_ms: float = Field(ge=0.0)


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
