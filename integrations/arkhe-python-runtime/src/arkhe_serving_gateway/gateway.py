"""Gateway FastAPI de serving com WebSocket/SSE (vLLM/Ollama), fila Redis/Celery e gate de citações."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import re
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError

from .contracts import (
    AsyncInferenceJobRequest,
    AsyncJobEnqueueResponse,
    AsyncJobQueueProtocol,
    AsyncJobRecord,
    CitationClaim,
    CitationGateMode,
    CitationProofContract,
    CitationVerificationResult,
    CitationVerifierProtocol,
    EvidenceChunk,
    JobStatus,
    QueueUnavailableError,
    ServingBackend,
    ServingStreamRequest,
    StreamEvent,
    StreamEventType,
    UpstreamServingError,
)

_ASK_PROOF_DOMAIN_V2 = b"AKG:ASK:PROOF:v2\0"
_NEGATION_TOKENS = frozenset(
    {
        "not",
        "no",
        "never",
        "neither",
        "nor",
        "none",
        "without",
        "cannot",
        "can't",
        "won't",
        "don't",
        "doesn't",
        "didn't",
        "nao",
        "não",
        "nunca",
        "jamais",
        "nenhum",
        "nenhuma",
        "sem",
    }
)
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "com",
        "da",
        "das",
        "de",
        "do",
        "dos",
        "e",
        "em",
        "for",
        "from",
        "in",
        "is",
        "it",
        "na",
        "nas",
        "no",
        "nos",
        "o",
        "of",
        "on",
        "or",
        "os",
        "para",
        "por",
        "que",
        "se",
        "that",
        "the",
        "to",
        "um",
        "uma",
        "with",
    }
)
_TOKEN_RE = re.compile(r"[A-Za-zÀ-ÿ0-9_'-]+")
_NUMERAL_RE = re.compile(r"\b\d+(?:[.,:/-]\d+)*%?\b")
_ACRONYM_RE = re.compile(r"\b[A-Z]{2,}[A-Z0-9-]*\b")
_PROPER_MID_RE = re.compile(r"(?<!^)(?<![.!?]\s)\b[A-Z][a-zà-ÿ]{2,}\b")


@dataclass(frozen=True)
class GatewayConfig:
    """Configuração explícita do gateway de serving FastAPI."""

    vllm_base_url: str = "http://127.0.0.1:8000"
    ollama_base_url: str = "http://127.0.0.1:11434"
    arkhe_ask_url: str = "http://127.0.0.1:8080"
    citation_gate_mode: CitationGateMode = CitationGateMode.ARKHE_ASK
    default_timeout_seconds: float = 30.0
    api_bearer_token: str | None = None
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    redis_url: str | None = None
    celery_task_name: str = "arkhe_serving_gateway.run_inference_job"
    default_quantization: str | None = None
    default_max_context_tokens: int = 4096


def _format_sse(event: StreamEvent) -> str:
    """Formata um evento tipado no protocolo Server-Sent Events (SSE)."""
    payload = event.model_dump_json(exclude_none=True)
    return f"event: {event.event.value}\ndata: {payload}\n\n"


def _compute_ask_proof_digest(
    tenant_id: str,
    evidence_ids: list[str],
    claims: list[CitationClaim],
    *,
    require_native: bool = False,
) -> str:
    """Calcula o digest `AKG:ASK:PROOF:v2\\0` via `arkhe-native` (BLAKE3 separado por domínio)."""
    buf = bytearray()

    def _push_bytes(raw: bytes) -> None:
        buf.extend(len(raw).to_bytes(8, "big"))
        buf.extend(raw)

    _push_bytes(tenant_id.encode("utf-8"))
    for eid in evidence_ids:
        _push_bytes(eid.encode("utf-8"))
    for claim in claims:
        _push_bytes(claim.text.encode("utf-8"))
        _push_bytes(claim.evidence_id.encode("utf-8"))

    try:
        arkhe_native = importlib.import_module("arkhe_native")
        domain_blake3_hex = arkhe_native.domain_blake3_hex
    except (ImportError, AttributeError) as exc:
        if require_native:
            raise UpstreamServingError(
                "arkhe_native_unavailable",
                "Extensão nativa `arkhe-native` indisponível para calcular digest BLAKE3.",
            ) from exc
        digest = hashlib.blake2b(_ASK_PROOF_DOMAIN_V2 + bytes(buf), digest_size=32).hexdigest()
        return digest

    return str(domain_blake3_hex(_ASK_PROOF_DOMAIN_V2, bytes(buf)))


class ArkheAskCitationVerifier:
    """Verificador de citações fail-closed que delega ao serviço HTTP `arkhe-ask`."""

    def __init__(
        self,
        base_url: str,
        *,
        client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._client = client
        self._timeout_seconds = timeout_seconds

    async def verify(
        self,
        *,
        tenant_id: str,
        query: str,
        answer: str,
        evidence: list[EvidenceChunk],
        claims: list[CitationClaim],
    ) -> CitationVerificationResult:
        url = f"{self._base_url}/v1/ask"
        payload: dict[str, Any] = {
            "query": query,
            "answer": answer,
            "evidence": [chunk.model_dump(exclude_none=True) for chunk in evidence],
            "claims": [claim.model_dump() for claim in claims],
        }
        headers = {"X-Tenant-Id": tenant_id}

        close_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self._timeout_seconds)
        try:
            response = await client.post(
                url,
                json=payload,
                headers=headers,
                timeout=self._timeout_seconds,
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise UpstreamServingError(
                "arkhe_ask_unavailable",
                f"Falha ao consultar o gate de citações arkhe-ask: {exc}",
            ) from exc
        finally:
            if close_client:
                await client.aclose()

        if response.status_code == 200:
            try:
                body = response.json()
                proof_raw = body["citation_proof"]
                proof = CitationProofContract(
                    tenant_id=str(proof_raw["tenant_id"]),
                    evidence_ids=[str(eid) for eid in proof_raw.get("evidence_ids", [])],
                    record_digest=str(proof_raw["record_digest"]),
                    verifier_backend=CitationGateMode.ARKHE_ASK,
                )
            except (ValueError, KeyError, TypeError, ValidationError) as exc:
                raise UpstreamServingError(
                    "invalid_verifier_response",
                    f"Resposta malformada do gate arkhe-ask: {exc}",
                ) from exc
            return CitationVerificationResult(
                verified=True,
                citation_proof=proof,
                http_status=200,
            )

        if response.status_code == 422:
            try:
                body = response.json()
            except ValueError:
                body = {}
            error_code = str(body.get("error", "unsupported_claim"))
            detail = str(
                body.get("detail")
                or body.get("entity")
                or body.get("claim")
                or "Afirmação recusada pelo gate de citações arkhe-ask."
            )
            return CitationVerificationResult(
                verified=False,
                error_code=error_code,
                detail=detail,
                http_status=422,
            )

        raise UpstreamServingError(
            "arkhe_ask_unavailable",
            f"Gate arkhe-ask retornou status inesperado HTTP {response.status_code}.",
        )


class ArkheNativeCitationVerifier:
    """Verificador local fail-closed alinhado a `arkhe-rag`/`arkhe-ask` com digest `arkhe-native`."""

    def __init__(
        self,
        *,
        min_overlap: float = 0.2,
        require_native: bool = False,
    ) -> None:
        self._min_overlap = min_overlap
        self._require_native = require_native

    @staticmethod
    def _extract_entities(text: str) -> list[str]:
        entities: list[str] = []
        for pattern in (_NUMERAL_RE, _ACRONYM_RE, _PROPER_MID_RE):
            for match in pattern.findall(text):
                if match not in entities:
                    entities.append(match)
        return entities

    @staticmethod
    def _keywords(text: str) -> set[str]:
        return {
            token.lower()
            for token in _TOKEN_RE.findall(text)
            if token.lower() not in _STOPWORDS and len(token) > 1
        }

    @staticmethod
    def _has_negation(text: str) -> bool:
        tokens = {token.lower() for token in _TOKEN_RE.findall(text)}
        return bool(tokens & _NEGATION_TOKENS)

    async def verify(
        self,
        *,
        tenant_id: str,
        query: str,
        answer: str,
        evidence: list[EvidenceChunk],
        claims: list[CitationClaim],
    ) -> CitationVerificationResult:
        del query  # Mantido na assinatura do protocolo para paridade com arkhe-ask.
        if not answer.strip():
            return CitationVerificationResult(
                verified=False,
                error_code="empty_answer",
                detail="Resposta vazia recusada pelo gate de citações fail-closed.",
                http_status=422,
            )
        if not evidence:
            return CitationVerificationResult(
                verified=False,
                error_code="no_evidence",
                detail="Nenhuma evidência fornecida para validar as citações.",
                http_status=422,
            )

        evidence_map: dict[str, EvidenceChunk] = {}
        for chunk in evidence:
            if chunk.tenant_id is not None and chunk.tenant_id != tenant_id:
                return CitationVerificationResult(
                    verified=False,
                    error_code="tenant_scope_mismatch",
                    detail=f"Evidência {chunk.id!r} pertence a outro tenant.",
                    http_status=422,
                )
            evidence_map[chunk.id] = chunk

        effective_claims = claims or [
            CitationClaim(text=answer.strip(), evidence_id=evidence[0].id)
        ]
        evidence_ids: list[str] = []

        for claim in effective_claims:
            chunk = evidence_map.get(claim.evidence_id)
            if chunk is None:
                return CitationVerificationResult(
                    verified=False,
                    error_code="unknown_evidence",
                    detail=f"Evidência citada não encontrada: {claim.evidence_id!r}.",
                    http_status=422,
                )
            if chunk.id not in evidence_ids:
                evidence_ids.append(chunk.id)

            for entity in self._extract_entities(claim.text):
                if entity not in chunk.text:
                    return CitationVerificationResult(
                        verified=False,
                        error_code="unsupported_claim",
                        detail=f"Entidade {entity!r} ausente na evidência {chunk.id!r}.",
                        http_status=422,
                    )

            if self._has_negation(claim.text) != self._has_negation(chunk.text):
                return CitationVerificationResult(
                    verified=False,
                    error_code="semantic_contradiction",
                    detail=f"Inversão de polaridade de negação em relação à evidência {chunk.id!r}.",
                    http_status=422,
                )

            claim_kw = self._keywords(claim.text)
            chunk_kw = self._keywords(chunk.text)
            if claim_kw:
                overlap = len(claim_kw & chunk_kw) / len(claim_kw)
                if overlap < self._min_overlap:
                    return CitationVerificationResult(
                        verified=False,
                        error_code="insufficient_support",
                        detail=(
                            f"Sobreposição lexical insuficiente ({overlap:.2f} < {self._min_overlap:.2f}) "
                            f"para a evidência {chunk.id!r}."
                        ),
                        http_status=422,
                    )

        record_digest = _compute_ask_proof_digest(
            tenant_id,
            evidence_ids,
            effective_claims,
            require_native=self._require_native,
        )
        return CitationVerificationResult(
            verified=True,
            citation_proof=CitationProofContract(
                tenant_id=tenant_id,
                evidence_ids=evidence_ids,
                record_digest=record_digest,
                verifier_backend=CitationGateMode.ARKHE_NATIVE,
            ),
            http_status=200,
        )


class UpstreamInferenceProxy:
    """Proxy assíncrono de streaming para vLLM (SSE OpenAI) e Ollama (NDJSON)."""

    def __init__(
        self,
        *,
        vllm_base_url: str,
        ollama_base_url: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._vllm_base_url = vllm_base_url.rstrip("/")
        self._ollama_base_url = ollama_base_url.rstrip("/")
        self._client = client

    @asynccontextmanager
    async def open_token_stream(
        self,
        request: ServingStreamRequest,
    ) -> AsyncIterator[AsyncIterator[str]]:
        """Abre a conexão upstream antes do streaming para falhar com HTTP 503 imediatamente."""
        close_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=request.timeout_seconds)
        stack = AsyncExitStack()
        try:
            if close_client:
                await stack.enter_async_context(client)

            if request.backend is ServingBackend.VLLM:
                url = f"{self._vllm_base_url}/v1/chat/completions"
                payload: dict[str, Any] = {
                    "model": request.model,
                    "messages": request.effective_messages(),
                    "stream": True,
                    "max_tokens": request.max_tokens,
                    "temperature": request.temperature,
                }
            else:
                url = f"{self._ollama_base_url}/api/chat"
                payload = {
                    "model": request.model,
                    "messages": request.effective_messages(),
                    "stream": True,
                    "options": {
                        "num_predict": request.max_tokens,
                        "num_ctx": request.max_context_tokens,
                        "temperature": request.temperature,
                    },
                }

            try:
                response = await stack.enter_async_context(
                    client.stream("POST", url, json=payload, timeout=request.timeout_seconds)
                )
            except (httpx.HTTPError, TimeoutError) as exc:
                raise UpstreamServingError(
                    f"{request.backend.value}_unavailable",
                    f"Runtime {request.backend.value} indisponível: {exc}",
                ) from exc

            if response.status_code != 200:
                await response.aread()
                raise UpstreamServingError(
                    f"{request.backend.value}_upstream_error",
                    f"Runtime {request.backend.value} retornou HTTP {response.status_code}.",
                )

            if request.backend is ServingBackend.VLLM:
                iterator = self._iter_vllm_tokens(response)
            else:
                iterator = self._iter_ollama_tokens(response)

            yield iterator
        finally:
            await stack.aclose()

    @staticmethod
    async def _iter_vllm_tokens(response: httpx.Response) -> AsyncIterator[str]:
        async for raw_line in response.aiter_lines():
            line = raw_line.strip()
            if not line or line.startswith(":"):
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[len("data:") :].strip()
            if data_str == "[DONE]":
                break
            try:
                chunk = json.loads(data_str)
            except ValueError as exc:
                raise UpstreamServingError(
                    "vllm_malformed_chunk",
                    f"Chunk SSE malformado recebido do vLLM: {exc}",
                ) from exc
            choices = chunk.get("choices") or []
            if not choices:
                continue
            first = choices[0]
            delta = first.get("delta") or {}
            text = delta.get("content")
            if text is None:
                text = first.get("text")
            if isinstance(text, str) and text:
                yield text

    @staticmethod
    async def _iter_ollama_tokens(response: httpx.Response) -> AsyncIterator[str]:
        async for raw_line in response.aiter_lines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                chunk = json.loads(line)
            except ValueError as exc:
                raise UpstreamServingError(
                    "ollama_malformed_chunk",
                    f"Chunk NDJSON malformado recebido do Ollama: {exc}",
                ) from exc
            message = chunk.get("message") or {}
            text = message.get("content")
            if text is None:
                text = chunk.get("response")
            if isinstance(text, str) and text:
                yield text
            if chunk.get("done") is True:
                break


class InMemoryJobQueue:
    """Fila assíncrona determinística em memória para desenvolvimento local e testes."""

    def __init__(self) -> None:
        self._records: dict[str, AsyncJobRecord] = {}
        self._idempotency: dict[str, str] = {}

    async def enqueue(self, job_request: AsyncInferenceJobRequest) -> AsyncJobRecord:
        if job_request.idempotency_key:
            existing_id = self._idempotency.get(job_request.idempotency_key)
            if existing_id and existing_id in self._records:
                return self._records[existing_id]

        job_id = f"job-{uuid.uuid4().hex[:16]}"
        record = AsyncJobRecord(
            job_id=job_id,
            queue_name=job_request.queue_name,
            status=JobStatus.QUEUED,
            backend=job_request.request.backend,
            model=job_request.request.model,
            tenant_id=job_request.request.tenant_id,
        )
        self._records[job_id] = record
        if job_request.idempotency_key:
            self._idempotency[job_request.idempotency_key] = job_id
        return record

    async def get(self, job_id: str) -> AsyncJobRecord | None:
        return self._records.get(job_id)

    async def update(self, record: AsyncJobRecord) -> None:
        updated = record.model_copy(update={"updated_at": datetime.now(UTC)})
        self._records[record.job_id] = updated

    async def ping(self) -> dict[str, Any]:
        return {"backend": "memory", "ready": True, "queued_jobs": len(self._records)}


class RedisJobQueue:
    """Fila assíncrona apoiada em Redis com despacho opcional para workers Celery."""

    def __init__(
        self,
        redis_url: str,
        *,
        key_prefix: str = "arkhe:serving:job:",
        ttl_seconds: int = 3600,
        celery_task_name: str = "arkhe_serving_gateway.run_inference_job",
        redis_client: Any = None,
        celery_dispatcher: Callable[..., Any] | None = None,
    ) -> None:
        self._redis_url = redis_url
        self._key_prefix = key_prefix
        self._ttl_seconds = ttl_seconds
        self._celery_task_name = celery_task_name
        self._redis_client = redis_client
        self._celery_dispatcher = celery_dispatcher

    def _get_redis(self) -> Any:
        if self._redis_client is not None:
            return self._redis_client
        try:
            redis_asyncio = importlib.import_module("redis.asyncio")
        except ImportError as exc:
            raise QueueUnavailableError(
                "redis_client_missing",
                "Pacote opcional `redis` não está instalado para usar RedisJobQueue.",
            ) from exc
        self._redis_client = redis_asyncio.from_url(self._redis_url, decode_responses=True)
        return self._redis_client

    async def enqueue(self, job_request: AsyncInferenceJobRequest) -> AsyncJobRecord:
        client = self._get_redis()
        job_id = f"job-{uuid.uuid4().hex[:16]}"
        celery_task_id: str | None = None
        record = AsyncJobRecord(
            job_id=job_id,
            queue_name=job_request.queue_name,
            status=JobStatus.QUEUED,
            backend=job_request.request.backend,
            model=job_request.request.model,
            tenant_id=job_request.request.tenant_id,
        )
        try:
            await client.set(
                f"{self._key_prefix}{job_id}",
                record.model_dump_json(),
                ex=self._ttl_seconds,
            )
            await client.rpush(job_request.queue_name, job_id)
            if self._celery_dispatcher is not None:
                task_result = self._celery_dispatcher(
                    self._celery_task_name,
                    kwargs={
                        "job_id": job_id,
                        "payload": job_request.request.model_dump(mode="json"),
                    },
                    queue=job_request.queue_name,
                    priority=job_request.priority,
                )
                celery_task_id = str(getattr(task_result, "id", task_result))
                record = record.model_copy(update={"celery_task_id": celery_task_id})
                await client.set(
                    f"{self._key_prefix}{job_id}",
                    record.model_dump_json(),
                    ex=self._ttl_seconds,
                )
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_enqueue_failed",
                f"Falha ao enfileirar job no Redis/Celery: {exc}",
            ) from exc
        return record

    async def get(self, job_id: str) -> AsyncJobRecord | None:
        client = self._get_redis()
        try:
            raw = await client.get(f"{self._key_prefix}{job_id}")
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_read_failed",
                f"Falha ao consultar job no Redis: {exc}",
            ) from exc
        if raw is None:
            return None
        return AsyncJobRecord.model_validate_json(raw)

    async def update(self, record: AsyncJobRecord) -> None:
        client = self._get_redis()
        updated = record.model_copy(update={"updated_at": datetime.now(UTC)})
        try:
            await client.set(
                f"{self._key_prefix}{record.job_id}",
                updated.model_dump_json(),
                ex=self._ttl_seconds,
            )
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_write_failed",
                f"Falha ao atualizar job no Redis: {exc}",
            ) from exc

    async def ping(self) -> dict[str, Any]:
        client = self._get_redis()
        try:
            pong = await client.ping()
        except Exception as exc:
            raise QueueUnavailableError(
                "redis_ping_failed",
                f"Broker Redis indisponível: {exc}",
            ) from exc
        return {"backend": "redis", "ready": bool(pong)}


class _SlidingWindowRateLimiter:
    """Limitador simples de janela deslizante por chave de cliente/tenant."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        bucket = self._hits.setdefault(key, deque())
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self._max_requests:
            return False
        bucket.append(now)
        return True


def create_serving_gateway_app(
    config: GatewayConfig | None = None,
    *,
    upstream_client: httpx.AsyncClient | None = None,
    verifier: CitationVerifierProtocol | None = None,
    job_queue: AsyncJobQueueProtocol | None = None,
    run_background_worker: bool = True,
) -> FastAPI:
    """Cria a aplicação FastAPI do gateway de serving com SSE, WebSocket e fila assíncrona."""
    cfg = config or GatewayConfig()
    proxy = UpstreamInferenceProxy(
        vllm_base_url=cfg.vllm_base_url,
        ollama_base_url=cfg.ollama_base_url,
        client=upstream_client,
    )
    if verifier is not None:
        active_verifier: CitationVerifierProtocol = verifier
    elif cfg.citation_gate_mode is CitationGateMode.ARKHE_NATIVE:
        active_verifier = ArkheNativeCitationVerifier()
    else:
        active_verifier = ArkheAskCitationVerifier(
            cfg.arkhe_ask_url,
            client=upstream_client,
            timeout_seconds=cfg.default_timeout_seconds,
        )

    if job_queue is not None:
        active_queue: AsyncJobQueueProtocol = job_queue
    elif cfg.redis_url:
        active_queue = RedisJobQueue(
            cfg.redis_url,
            celery_task_name=cfg.celery_task_name,
        )
    else:
        active_queue = InMemoryJobQueue()

    limiter = _SlidingWindowRateLimiter(cfg.rate_limit_requests, cfg.rate_limit_window_seconds)
    background_tasks: set[asyncio.Task[Any]] = set()

    app = FastAPI(
        title="Arkhe FastAPI Serving Gateway",
        version="0.1.0",
        description=(
            "Gateway FastAPI de inferência em streaming (SSE/WebSocket) para vLLM/Ollama "
            "com fila assíncrona Redis/Celery e gate de citações fail-closed."
        ),
    )

    def _enforce_auth(authorization: str | None) -> None:
        if not cfg.api_bearer_token:
            return
        expected = f"Bearer {cfg.api_bearer_token}"
        if authorization != expected:
            raise HTTPException(
                status_code=401,
                detail="Token de autorização ausente ou inválido.",
            )

    def _enforce_rate_limit(key: str) -> None:
        if not limiter.allow(key):
            raise HTTPException(
                status_code=429,
                detail="Limite de taxa excedido para o cliente atual.",
            )

    async def _run_job_worker(job_id: str, req: ServingStreamRequest) -> None:
        record = await active_queue.get(job_id)
        if record is None:
            return
        await active_queue.update(record.model_copy(update={"status": JobStatus.RUNNING}))
        try:
            tokens: list[str] = []
            async with proxy.open_token_stream(req) as stream:
                async for token in stream:
                    tokens.append(token)
            answer = "".join(tokens)
            result = await active_verifier.verify(
                tenant_id=req.tenant_id,
                query=req.effective_query(),
                answer=answer,
                evidence=req.evidence,
                claims=req.claims,
            )
            if result.verified and result.citation_proof is not None:
                await active_queue.update(
                    record.model_copy(
                        update={
                            "status": JobStatus.COMPLETED,
                            "answer": answer,
                            "citation_proof": result.citation_proof,
                        }
                    )
                )
            else:
                await active_queue.update(
                    record.model_copy(
                        update={
                            "status": JobStatus.REJECTED,
                            "error_code": result.error_code or "unsupported_claim",
                            "detail": result.detail or "Recusado pelo gate de citações.",
                        }
                    )
                )
        except Exception as exc:
            await active_queue.update(
                record.model_copy(
                    update={
                        "status": JobStatus.FAILED,
                        "error_code": getattr(exc, "error_code", "worker_error"),
                        "detail": str(exc),
                    }
                )
            )

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        try:
            queue_status = await active_queue.ping()
        except QueueUnavailableError as exc:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "degraded",
                    "error": exc.error_code,
                    "detail": exc.detail,
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "citation_gate_mode": cfg.citation_gate_mode.value,
                "default_quantization": cfg.default_quantization,
                "default_max_context_tokens": cfg.default_max_context_tokens,
                "queue": queue_status,
            },
        )

    @app.post("/v1/serving/stream")
    async def stream_sse(
        payload: ServingStreamRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _enforce_auth(authorization)
        client_host = request.client.host if request.client else "local"
        _enforce_rate_limit(f"{payload.tenant_id}:{client_host}")
        request_started = time.perf_counter()

        if payload.buffer_until_verified:
            try:
                tokens: list[str] = []
                async with proxy.open_token_stream(payload) as upstream_tokens:
                    async for token in upstream_tokens:
                        tokens.append(token)
                answer = "".join(tokens)
                verification = await active_verifier.verify(
                    tenant_id=payload.tenant_id,
                    query=payload.effective_query(),
                    answer=answer,
                    evidence=payload.evidence,
                    claims=payload.claims,
                )
            except UpstreamServingError as exc:
                return JSONResponse(
                    status_code=exc.http_status,
                    content={
                        "error": exc.error_code,
                        "detail": exc.detail,
                        "fail_closed": True,
                    },
                )

            if not verification.verified or verification.citation_proof is None:
                return JSONResponse(
                    status_code=422,
                    content={
                        "error": verification.error_code or "unsupported_claim",
                        "detail": verification.detail or "Recusado pelo gate de citações.",
                        "fail_closed": True,
                    },
                )

            verified_ttft_ms = round((time.perf_counter() - request_started) * 1000.0, 3)

            async def _buffered_sse() -> AsyncIterator[str]:
                seq = 0
                for tok in tokens:
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.TOKEN,
                            sequence=seq,
                            delta=tok,
                            ttft_ms=verified_ttft_ms if seq == 0 else None,
                        )
                    )
                    seq += 1
                yield _format_sse(
                    StreamEvent(
                        event=StreamEventType.CITATION_VERIFIED,
                        sequence=seq,
                        answer=answer,
                        citation_proof=verification.citation_proof,
                        http_status=200,
                    )
                )
                seq += 1
                yield _format_sse(
                    StreamEvent(
                        event=StreamEventType.DONE,
                        sequence=seq,
                        answer=answer,
                        citation_proof=verification.citation_proof,
                        http_status=200,
                        ttft_ms=verified_ttft_ms,
                    )
                )

            return StreamingResponse(
                _buffered_sse(),
                media_type="text/event-stream",
                headers={"X-Arkhe-Stream-Mode": "verified-only"},
            )

        # Modo SSE em tempo real: abre o upstream antes de enviar HTTP 200 para retornar 503 limpo.
        stack = AsyncExitStack()
        try:
            upstream_tokens = await stack.enter_async_context(proxy.open_token_stream(payload))
        except UpstreamServingError as exc:
            await stack.aclose()
            return JSONResponse(
                status_code=exc.http_status,
                content={
                    "error": exc.error_code,
                    "detail": exc.detail,
                    "fail_closed": True,
                },
            )

        async def _live_sse() -> AsyncIterator[str]:
            seq = 0
            collected: list[str] = []
            first_token_ttft_ms: float | None = None
            try:
                async for token in upstream_tokens:
                    if await request.is_disconnected():
                        return
                    collected.append(token)
                    if first_token_ttft_ms is None:
                        first_token_ttft_ms = round(
                            (time.perf_counter() - request_started) * 1000.0, 3
                        )
                        token_ttft = first_token_ttft_ms
                    else:
                        token_ttft = None
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.TOKEN,
                            sequence=seq,
                            delta=token,
                            ttft_ms=token_ttft,
                        )
                    )
                    seq += 1

                if await request.is_disconnected():
                    return

                answer = "".join(collected)
                verification = await active_verifier.verify(
                    tenant_id=payload.tenant_id,
                    query=payload.effective_query(),
                    answer=answer,
                    evidence=payload.evidence,
                    claims=payload.claims,
                )
                if verification.verified and verification.citation_proof is not None:
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.CITATION_VERIFIED,
                            sequence=seq,
                            answer=answer,
                            citation_proof=verification.citation_proof,
                            http_status=200,
                        )
                    )
                    seq += 1
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.DONE,
                            sequence=seq,
                            answer=answer,
                            citation_proof=verification.citation_proof,
                            http_status=200,
                            ttft_ms=first_token_ttft_ms,
                        )
                    )
                else:
                    yield _format_sse(
                        StreamEvent(
                            event=StreamEventType.CITATION_REJECTED,
                            sequence=seq,
                            error_code=verification.error_code or "unsupported_claim",
                            detail=verification.detail or "Recusado pelo gate de citações.",
                            http_status=422,
                            fail_closed=True,
                        )
                    )
            except UpstreamServingError as exc:
                yield _format_sse(
                    StreamEvent(
                        event=StreamEventType.ERROR,
                        sequence=seq,
                        error_code=exc.error_code,
                        detail=exc.detail,
                        http_status=exc.http_status,
                        fail_closed=True,
                    )
                )
            except asyncio.CancelledError:
                raise
            finally:
                await stack.aclose()

        return StreamingResponse(
            _live_sse(),
            media_type="text/event-stream",
            headers={"X-Arkhe-Stream-Mode": "low-ttft-live"},
        )

    @app.websocket("/v1/serving/ws")
    async def stream_websocket(websocket: WebSocket) -> None:
        if cfg.api_bearer_token:
            auth_header = websocket.headers.get("authorization")
            query_token = websocket.query_params.get("token")
            expected = f"Bearer {cfg.api_bearer_token}"
            if auth_header != expected and query_token != cfg.api_bearer_token:
                await websocket.close(code=1008, reason="Não autorizado")
                return

        await websocket.accept()
        seq = 0
        try:
            raw_payload = await websocket.receive_json()
            try:
                payload = ServingStreamRequest.model_validate(raw_payload)
            except ValidationError as exc:
                err_event = StreamEvent(
                    event=StreamEventType.ERROR,
                    sequence=seq,
                    error_code="invalid_request",
                    detail=str(exc),
                    http_status=422,
                    fail_closed=True,
                )
                await websocket.send_json(err_event.model_dump(mode="json", exclude_none=True))
                await websocket.close(code=1003)
                return

            collected: list[str] = []
            async with proxy.open_token_stream(payload) as upstream_tokens:
                async for token in upstream_tokens:
                    collected.append(token)
                    token_event = StreamEvent(
                        event=StreamEventType.TOKEN,
                        sequence=seq,
                        delta=token,
                    )
                    await websocket.send_json(
                        token_event.model_dump(mode="json", exclude_none=True)
                    )
                    seq += 1

            answer = "".join(collected)
            verification = await active_verifier.verify(
                tenant_id=payload.tenant_id,
                query=payload.effective_query(),
                answer=answer,
                evidence=payload.evidence,
                claims=payload.claims,
            )
            if verification.verified and verification.citation_proof is not None:
                verified_event = StreamEvent(
                    event=StreamEventType.CITATION_VERIFIED,
                    sequence=seq,
                    answer=answer,
                    citation_proof=verification.citation_proof,
                    http_status=200,
                )
                await websocket.send_json(verified_event.model_dump(mode="json", exclude_none=True))
                seq += 1
                done_event = StreamEvent(
                    event=StreamEventType.DONE,
                    sequence=seq,
                    answer=answer,
                    citation_proof=verification.citation_proof,
                    http_status=200,
                )
                await websocket.send_json(done_event.model_dump(mode="json", exclude_none=True))
            else:
                rejected_event = StreamEvent(
                    event=StreamEventType.CITATION_REJECTED,
                    sequence=seq,
                    error_code=verification.error_code or "unsupported_claim",
                    detail=verification.detail or "Recusado pelo gate de citações.",
                    http_status=422,
                    fail_closed=True,
                )
                await websocket.send_json(rejected_event.model_dump(mode="json", exclude_none=True))
            await websocket.close(code=1000)
        except WebSocketDisconnect:
            return
        except UpstreamServingError as exc:
            err_event = StreamEvent(
                event=StreamEventType.ERROR,
                sequence=seq,
                error_code=exc.error_code,
                detail=exc.detail,
                http_status=exc.http_status,
                fail_closed=True,
            )
            await websocket.send_json(err_event.model_dump(mode="json", exclude_none=True))
            await websocket.close(code=1011)

    @app.post("/v1/serving/jobs", status_code=202, response_model=AsyncJobEnqueueResponse)
    async def enqueue_job(
        job_request: AsyncInferenceJobRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _enforce_auth(authorization)
        client_host = request.client.host if request.client else "local"
        _enforce_rate_limit(f"{job_request.request.tenant_id}:{client_host}")

        try:
            record = await active_queue.enqueue(job_request)
        except QueueUnavailableError as exc:
            return JSONResponse(
                status_code=exc.http_status,
                content={
                    "error": exc.error_code,
                    "detail": exc.detail,
                    "fail_closed": True,
                },
            )

        if run_background_worker and isinstance(active_queue, InMemoryJobQueue):
            task = asyncio.create_task(_run_job_worker(record.job_id, job_request.request))
            background_tasks.add(task)
            task.add_done_callback(background_tasks.discard)

        return AsyncJobEnqueueResponse(
            job_id=record.job_id,
            queue_name=record.queue_name,
            status=record.status,
            celery_task_id=record.celery_task_id,
        )

    @app.get("/v1/serving/jobs/{job_id}", response_model=AsyncJobRecord)
    async def get_job_status(
        job_id: str,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _enforce_auth(authorization)
        try:
            record = await active_queue.get(job_id)
        except QueueUnavailableError as exc:
            return JSONResponse(
                status_code=exc.http_status,
                content={
                    "error": exc.error_code,
                    "detail": exc.detail,
                    "fail_closed": True,
                },
            )
        if record is None:
            raise HTTPException(status_code=404, detail="Job não encontrado.")
        return record

    return app
