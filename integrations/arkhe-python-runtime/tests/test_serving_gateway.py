"""Testes de integração httpx/WebSocket do gateway FastAPI de serving (`arkhe_serving_gateway`)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
from arkhe_serving_gateway import (
    ArkheAskCitationVerifier,
    ArkheNativeCitationVerifier,
    CitationGateMode,
    GatewayConfig,
    InMemoryJobQueue,
    JobStatus,
    PiperStreamingTtsAdapter,
    RedisJobQueue,
    ServingBackend,
    StreamEventType,
    TranscriptChunk,
    TtsAudioChunk,
    VoiceEventType,
    WhisperStreamingSttAdapter,
    create_serving_gateway_app,
)
from starlette.testclient import TestClient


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


def test_sse_stream_proxies_vllm_and_enforces_citation_gate() -> None:
    """Testa proxy SSE para vLLM + aplicação fail-closed do gate de citações `arkhe-ask`."""
    captured_requests: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((str(request.url), body))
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
        )
        app = create_serving_gateway_app(
            config,
            upstream_client=mock_client,
            verifier=ArkheAskCitationVerifier("http://arkhe-ask.local", client=mock_client),
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
            # 1) Caminho feliz: proxy SSE vLLM -> gate arkhe-ask aprova e emite citation_verified + done.
            ok_resp = await client.post(
                "/v1/serving/stream",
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
            events = _parse_sse_events(ok_resp.text)
            token_events = [e for e in events if e["event"] == StreamEventType.TOKEN.value]
            assert [e["delta"] for e in token_events] == ["O protocolo ", "usa ", "ML-DSA-65."]
            assert events[-2]["event"] == StreamEventType.CITATION_VERIFIED.value
            assert events[-2]["citation_proof"]["record_digest"] == "ab" * 32
            assert events[-1]["event"] == StreamEventType.DONE.value
            assert events[-1]["answer"] == "O protocolo usa ML-DSA-65."

            # 2) Caminho fail-closed (SSE live): gate rejeita e emite citation_rejected (422), sem done.
            rej_resp = await client.post(
                "/v1/serving/stream",
                json={
                    "tenant_id": "tenant-br",
                    "model": "qwen2.5-7b-instruct",
                    "backend": ServingBackend.VLLM.value,
                    "prompt": "Caso unsupported para testar recusa.",
                    "evidence": [{"id": "ev-1", "text": "O protocolo Arkhe usa ML-DSA-65."}],
                },
            )
            assert rej_resp.status_code == 200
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

        await mock_client.aclose()

    asyncio.run(_run())
    assert any("/v1/chat/completions" in url for url, _ in captured_requests)
    assert any("/v1/ask" in url for url, _ in captured_requests)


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
    """Valida streaming WebSocket com aprovação verificada e recusa fail-closed."""

    def handler(request: httpx.Request) -> httpx.Response:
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

    with TestClient(app) as client:
        with client.websocket_connect("/v1/serving/ws?token=segredo-ws") as ws:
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

        with client.websocket_connect("/v1/serving/ws?token=segredo-ws") as ws:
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

    asyncio.run(mock_client.aclose())


def test_async_jobs_enqueue_poll_redis_celery_and_fail_closed_503() -> None:
    """Valida fila assíncrona em memória, adaptador Redis/Celery e erro 503 fail-closed."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=_vllm_sse_bytes(["Usa BLAKE3."]))

    async def _run() -> None:
        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        queue = InMemoryJobQueue()
        app = create_serving_gateway_app(
            GatewayConfig(
                vllm_base_url="http://vllm.local",
                citation_gate_mode=CitationGateMode.ARKHE_NATIVE,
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
                poll = await client.get(f"/v1/serving/jobs/{job_id}")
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
            GatewayConfig(vllm_base_url="http://vllm.local"),
            upstream_client=mock_client,
            verifier=ArkheNativeCitationVerifier(),
            job_queue=redis_queue,
            run_background_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=redis_app), base_url="http://gateway.test"
        ) as client:
            r = await client.post(
                "/v1/serving/jobs",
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
            assert r.json()["celery_task_id"] == "celery-task-99"
            assert len(dispatched) == 1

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

        await mock_client.aclose()

    asyncio.run(_run())


def test_gateway_auth_rate_limit_and_upstream_503_fail_closed() -> None:
    """Valida autenticação 401, rate limit 429, validação 422 e falha upstream 503."""

    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream offline", request=request)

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

            # 2) Com token válido, mas upstream offline -> 503 fail-closed
            headers = {"Authorization": "Bearer token-secreto"}
            down = await client.post(
                "/v1/serving/stream",
                headers=headers,
                json={"tenant_id": "t1", "model": "m1", "prompt": "oi"},
            )
            assert down.status_code == 503
            assert down.json()["fail_closed"] is True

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

    with TestClient(app) as client:
        # 1) Turno completo: STT incremental -> LLM incremental -> TTS chunked -> turn_completed + audio_sha256.
        with client.websocket_connect("/v1/serving/voice/ws?token=segredo-voz") as ws:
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
        with client.websocket_connect("/v1/serving/voice/ws?token=segredo-voz") as ws:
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
        GatewayConfig(vllm_base_url="http://vllm.local"),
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
