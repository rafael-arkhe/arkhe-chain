"""Contratos Pydantic de streaming (SSE/WebSocket), gate de citações e fila assíncrona."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator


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
