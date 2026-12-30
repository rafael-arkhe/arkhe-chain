//! Testes de integração de model serving local (Ollama / vLLM OpenAI-compatible)
//! e streaming SSE fail-closed (`POST /v1/ask/stream`) com fila bounded.

use arkhe_ask::pipeline::{
    GeneratedAnswer, LlmProvider, ServingBackendConfig, StoredChunk, StreamQueueConfig,
};
use arkhe_ask::providers::local_serving::{
    select_llm_from_config, select_llm_with_env, VllmOpenAiCompatibleProvider,
};
use arkhe_ask::providers::InMemoryStore;
use arkhe_ask::{router, router_with_stream_queue};
use arkhe_ollama::providers::{RemoteProviderConfig, RemoteProviderKind, SecretKey};
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::sse::{Event as AxumSseEvent, Sse as AxumSse};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::sync::Notify;
use tower::ServiceExt;

#[derive(Debug)]
struct SseFrame {
    event: String,
    data: Value,
}

fn parse_sse_frames(raw: &str) -> Vec<SseFrame> {
    let mut frames = Vec::new();
    for block in raw.split("\n\n") {
        let mut event = String::new();
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                event = ev.trim().to_string();
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.trim());
            }
        }
        if !event.is_empty() && !data_lines.is_empty() {
            let joined = data_lines.join("\n");
            let data = serde_json::from_str(&joined).expect("SSE data deve ser JSON válido");
            frames.push(SseFrame { event, data });
        }
    }
    frames
}

type CapturedRequests = Arc<Mutex<Vec<(String, Value)>>>;

async fn spawn_vllm_openai_mock(response_content: String) -> (String, CapturedRequests) {
    let seen: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let state = (Arc::clone(&seen), response_content);
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                move |State((captured, content)): State<(CapturedRequests, String)>,
                      headers: HeaderMap,
                      Json(body): Json<Value>| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    captured.lock().unwrap().push((auth, body));
                    Json(json!({
                        "model": "qwen2.5-7b-instruct",
                        "choices": [{
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": content
                            }
                        }]
                    }))
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/v1"), seen)
}

async fn spawn_ollama_mock(
    model_name: String,
    digest: String,
    response_content: String,
) -> (String, Arc<AtomicUsize>) {
    let chat_calls = Arc::new(AtomicUsize::new(0));
    let state = (
        model_name,
        digest,
        response_content,
        Arc::clone(&chat_calls),
    );
    let app = Router::new()
        .route(
            "/api/tags",
            get(
                |State((model, digest, _, _)): State<(
                    String,
                    String,
                    String,
                    Arc<AtomicUsize>,
                )>| async move {
                    Json(json!({
                        "models": [{
                            "name": model,
                            "digest": digest
                        }]
                    }))
                },
            ),
        )
        .route(
            "/api/chat",
            post(
                |State((model, _, content, calls)): State<(
                    String,
                    String,
                    String,
                    Arc<AtomicUsize>,
                )>,
                 Json(body): Json<Value>| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(body["stream"], false);
                    assert!(body.get("format").is_some());
                    Json(json!({
                        "model": model,
                        "done": true,
                        "done_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": content
                        }
                    }))
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), chat_calls)
}

fn stream_request(query: &str, tenant: &str) -> Request<Body> {
    Request::post("/v1/ask/stream")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-tenant-id", tenant)
        .body(Body::from(json!({ "query": query }).to_string()))
        .unwrap()
}

fn store_with(chunk_text: &str) -> InMemoryStore {
    InMemoryStore {
        chunks: vec![StoredChunk {
            tenant_id: "demo-tenant".into(),
            id: "e1".into(),
            text: chunk_text.into(),
        }],
    }
}

#[tokio::test]
async fn ask_stream_uses_openai_compatible_adapter_and_refuses_unverified_claims() {
    // 1. Cenário grounded via OpenAiCompatibleAdapter (vLLM/OpenAI): emite delta + verified.
    let grounded_json = json!({
        "answer": "Canberra is the capital of Australia.",
        "claims": [{
            "text": "Canberra is the capital of Australia",
            "evidence_id": "e1"
        }]
    })
    .to_string();
    let (vllm_url, seen) = spawn_vllm_openai_mock(grounded_json).await;

    let remote_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-local-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(&vllm_url)
    .unwrap();
    let provider = VllmOpenAiCompatibleProvider::new(remote_cfg).unwrap();
    let app = router(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(provider),
    );

    let response = app
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("text/event-stream"),
        "Content-Type esperado text/event-stream, obtido: {content_type}"
    );
    let stream_mode = response
        .headers()
        .get(arkhe_ask::ASK_STREAM_MODE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        stream_mode,
        arkhe_ask::ASK_STREAM_MODE_VERIFIED_ONLY,
        "POST /v1/ask/stream deve explicitar modo verified-only"
    );
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let rendered_metrics = arkhe_observability::render_metrics();
    assert!(
        rendered_metrics.contains(arkhe_ask::ASK_STREAM_TTFT_MS_METRIC),
        "métrica {} deve ser registrada após POST /v1/ask/stream:\n{rendered_metrics}",
        arkhe_ask::ASK_STREAM_TTFT_MS_METRIC
    );
    let frames = parse_sse_frames(&body);
    assert!(
        frames.iter().any(|f| f.event == "delta"),
        "fluxo verificado deve emitir ao menos um evento delta: {frames:?}"
    );
    let verified = frames
        .iter()
        .find(|f| f.event == "verified")
        .expect("fluxo verificado deve emitir evento final verified");
    assert_eq!(
        verified.data["citation_proof"]["evidence_ids"],
        json!(["e1"])
    );
    assert_eq!(
        verified.data["answer"],
        "Canberra is the capital of Australia."
    );
    assert!(
        !frames.iter().any(|f| f.event == "refused"),
        "fluxo verificado não deve emitir refused"
    );

    {
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0, "Bearer vllm-local-token");
        assert_eq!(captured[0].1["model"], "qwen2.5-7b-instruct");
        assert_eq!(captured[0].1["response_format"]["type"], "json_object");
    }

    // 2. Cenário de alucinação: evidência diz Melbourne, modelo afirma Sydney -> emite refused e NUNCA verified.
    let hallucinated_json = json!({
        "answer": "Sydney is the capital of Australia.",
        "claims": [{
            "text": "Sydney is the capital of Australia",
            "evidence_id": "e1"
        }]
    })
    .to_string();
    let (vllm_halluc_url, _) = spawn_vllm_openai_mock(hallucinated_json).await;
    let halluc_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-local-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(&vllm_halluc_url)
    .unwrap();
    let halluc_app = router(
        Box::new(store_with("Melbourne is the capital of Australia.")),
        Box::new(VllmOpenAiCompatibleProvider::new(halluc_cfg).unwrap()),
    );

    let refused_resp = halluc_app
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(refused_resp.status(), StatusCode::OK);
    let refused_body = String::from_utf8(
        refused_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let refused_frames = parse_sse_frames(&refused_body);
    assert!(
        !refused_frames.iter().any(|f| f.event == "verified"),
        "resposta não verificada NUNCA pode emitir evento verified: {refused_frames:?}"
    );
    assert!(
        !refused_frames.iter().any(|f| f.event == "delta"),
        "resposta recusada não pode vazar texto não verificado em delta: {refused_frames:?}"
    );
    let refused = refused_frames
        .iter()
        .find(|f| f.event == "refused")
        .expect("resposta com alegação não suportada deve emitir evento refused");
    assert_eq!(refused.data["error"], "unsupported_claim");
    assert_eq!(refused.data["entity"], "Sydney");
}

#[tokio::test]
async fn select_llm_routes_to_ollama_or_vllm_when_configured() {
    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Brasilia is the capital of Brazil.".into(),
    }];

    // 1. Roteamento para Ollama com pin de model_digest.
    let digest = "aa".repeat(32);
    let ollama_answer = json!({
        "answer": "Brasilia is the capital of Brazil.",
        "claims": [{ "text": "Brasilia is the capital of Brazil", "evidence_id": "e1" }]
    })
    .to_string();
    let (ollama_url, ollama_calls) =
        spawn_ollama_mock("llama3.2:3b".into(), digest.clone(), ollama_answer).await;

    let mut ollama_env = HashMap::new();
    ollama_env.insert("ARKHE_LLM_BACKEND", "ollama".to_string());
    ollama_env.insert("ARKHE_OLLAMA_BASE_URL", ollama_url.clone());
    ollama_env.insert("ARKHE_OLLAMA_MODEL", "llama3.2:3b".to_string());
    ollama_env.insert("ARKHE_OLLAMA_MODEL_DIGEST", digest.clone());

    let parsed_ollama =
        ServingBackendConfig::from_env_with(|k| ollama_env.get(k).cloned()).unwrap();
    assert!(matches!(parsed_ollama, ServingBackendConfig::Ollama { .. }));

    let (ollama_llm, ollama_embedder) = select_llm_with_env(|k| ollama_env.get(k).cloned());
    assert!(ollama_embedder.is_none());
    let answer = ollama_llm
        .answer("capital of Brazil", &chunks)
        .await
        .expect("OllamaLlmProvider deve responder quando digest bate");
    assert_eq!(answer.answer, "Brasilia is the capital of Brazil.");
    assert_eq!(ollama_calls.load(Ordering::SeqCst), 1);

    // Digest adulterado deve falhar em modo fail-closed (ModelMismatch) antes de chamar /api/chat.
    let wrong_digest_cfg = ServingBackendConfig::Ollama {
        base_url: ollama_url,
        model: "llama3.2:3b".into(),
        model_digest: "bb".repeat(32),
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 256,
    };
    let (mismatched_llm, _) = select_llm_from_config(wrong_digest_cfg).unwrap();
    let err = mismatched_llm
        .answer("capital of Brazil", &chunks)
        .await
        .expect_err("digest divergente deve ser recusado");
    assert!(
        err.contains("digest"),
        "erro esperado mencionando digest, obtido: {err}"
    );
    assert_eq!(ollama_calls.load(Ordering::SeqCst), 1);

    // 2. Roteamento para vLLM (OpenAI-compatible) via ARKHE_VLLM_*.
    let vllm_answer = json!({
        "answer": "Brasilia is the capital of Brazil.",
        "claims": [{ "text": "Brasilia is the capital of Brazil", "evidence_id": "e1" }]
    })
    .to_string();
    let (vllm_url, vllm_seen) = spawn_vllm_openai_mock(vllm_answer).await;

    let mut vllm_env = HashMap::new();
    vllm_env.insert("ARKHE_VLLM_BASE_URL", vllm_url);
    vllm_env.insert("ARKHE_VLLM_API_KEY", "test-vllm-key".to_string());
    vllm_env.insert("ARKHE_VLLM_MODEL", "qwen2.5-7b-instruct".to_string());

    let parsed_vllm = ServingBackendConfig::from_env_with(|k| vllm_env.get(k).cloned()).unwrap();
    assert!(matches!(
        parsed_vllm,
        ServingBackendConfig::VllmOpenAiCompatible { .. }
    ));

    let (vllm_llm, vllm_embedder) = select_llm_with_env(|k| vllm_env.get(k).cloned());
    assert!(vllm_embedder.is_none());
    let answer = vllm_llm
        .answer("capital of Brazil", &chunks)
        .await
        .expect("VllmOpenAiCompatibleProvider deve responder via OpenAiCompatibleAdapter");
    assert_eq!(answer.claims[0].evidence_id, "e1");
    assert_eq!(vllm_seen.lock().unwrap().len(), 1);
}

struct BlockingProvider {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl LlmProvider for BlockingProvider {
    async fn answer(
        &self,
        _query: &str,
        chunks: &[StoredChunk],
    ) -> Result<GeneratedAnswer, String> {
        self.started.notify_one();
        self.release.notified().await;
        let chunk = chunks.first().ok_or("no chunks")?;
        Ok(GeneratedAnswer {
            answer: chunk.text.clone(),
            claims: vec![ClaimData {
                text: chunk.text.clone(),
                evidence_id: chunk.id.clone(),
            }],
        })
    }
}

#[tokio::test]
async fn stream_queue_rejects_with_503_when_semaphore_is_saturated() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = router_with_stream_queue(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(BlockingProvider {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        }),
        StreamQueueConfig::new(1, Duration::from_millis(40)),
    );

    let first_app = app.clone();
    let first_task = tokio::spawn(async move {
        let resp = first_app
            .oneshot(stream_request("capital of Australia", "demo-tenant"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().collect().await.unwrap().to_bytes()
    });

    started.notified().await;

    // Segundo request concorrente com limite = 1 deve receber 503 fail-closed.
    let second = app
        .clone()
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    let second_bytes = second.into_body().collect().await.unwrap().to_bytes();
    let second_json: Value = serde_json::from_slice(&second_bytes).unwrap();
    assert_eq!(second_json["error"], "stream_queue_saturated");

    // Libera o primeiro fluxo; o permit é devolvido e um novo request passa com sucesso.
    release.notify_one();
    let first_bytes = first_task.await.unwrap();
    let first_body = String::from_utf8(first_bytes.to_vec()).unwrap();
    assert!(parse_sse_frames(&first_body)
        .iter()
        .any(|f| f.event == "verified"));
}

struct DropSignal {
    finished: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
    aborted_notify: Arc<Notify>,
}

impl Drop for DropSignal {
    fn drop(&mut self) {
        if !self.finished.load(Ordering::SeqCst) {
            self.aborted.store(true, Ordering::SeqCst);
            self.aborted_notify.notify_waiters();
        }
    }
}

#[derive(Clone)]
struct StreamingMockState {
    first: String,
    second: String,
    release: Arc<Notify>,
    finished: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
    aborted_notify: Arc<Notify>,
}

async fn spawn_vllm_streaming_sse_mock(
    first_chunk: String,
    second_chunk: String,
    release_second: Arc<Notify>,
) -> (String, Arc<AtomicBool>, Arc<AtomicBool>, Arc<Notify>) {
    let upstream_finished = Arc::new(AtomicBool::new(false));
    let upstream_aborted = Arc::new(AtomicBool::new(false));
    let upstream_aborted_notify = Arc::new(Notify::new());

    let state = StreamingMockState {
        first: first_chunk,
        second: second_chunk,
        release: release_second,
        finished: Arc::clone(&upstream_finished),
        aborted: Arc::clone(&upstream_aborted),
        aborted_notify: Arc::clone(&upstream_aborted_notify),
    };

    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                move |State(st): State<StreamingMockState>, Json(body): Json<Value>| async move {
                    assert_eq!(body["stream"], true);
                    let guard = DropSignal {
                        finished: Arc::clone(&st.finished),
                        aborted: Arc::clone(&st.aborted),
                        aborted_notify: Arc::clone(&st.aborted_notify),
                    };

                    let stream = futures_util::stream::unfold(
                        (0u8, st.first, st.second, st.release, st.finished, guard),
                        |(stage, first, second, release, finished, guard)| async move {
                            match stage {
                                0 => {
                                    let payload = json!({
                                        "choices": [{
                                            "index": 0,
                                            "delta": { "content": first },
                                            "finish_reason": Value::Null
                                        }]
                                    })
                                    .to_string();
                                    Some((
                                        Ok::<AxumSseEvent, Infallible>(
                                            AxumSseEvent::default().data(payload),
                                        ),
                                        (1, first, second, release, finished, guard),
                                    ))
                                }
                                1 => {
                                    release.notified().await;
                                    let payload = json!({
                                        "choices": [{
                                            "index": 0,
                                            "delta": { "content": second },
                                            "finish_reason": "stop"
                                        }]
                                    })
                                    .to_string();
                                    Some((
                                        Ok::<AxumSseEvent, Infallible>(
                                            AxumSseEvent::default().data(payload),
                                        ),
                                        (2, first, second, release, finished, guard),
                                    ))
                                }
                                2 => {
                                    finished.store(true, Ordering::SeqCst);
                                    Some((
                                        Ok::<AxumSseEvent, Infallible>(
                                            AxumSseEvent::default().data("[DONE]"),
                                        ),
                                        (3, first, second, release, finished, guard),
                                    ))
                                }
                                _ => None,
                            }
                        },
                    );
                    AxumSse::new(stream)
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (
        format!("http://{addr}/v1"),
        upstream_finished,
        upstream_aborted,
        upstream_aborted_notify,
    )
}

#[tokio::test]
async fn test_ask_stream_emits_first_delta_before_upstream_finishes_and_aborts_on_drop() {
    let first_chunk = "{\"answer\":\"Canberra is ".to_string();
    let second_chunk = "the capital of Australia.\",\"claims\":[{\"text\":\"Canberra is the capital of Australia\",\"evidence_id\":\"e1\"}]}".to_string();

    // 1. Primeiro evento `delta` deve chegar ao cliente ANTES de o upstream concluir.
    let release_second = Arc::new(Notify::new());
    let (vllm_url, upstream_finished, _, _) = spawn_vllm_streaming_sse_mock(
        first_chunk.clone(),
        second_chunk.clone(),
        Arc::clone(&release_second),
    )
    .await;

    let remote_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-stream-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(&vllm_url)
    .unwrap();
    let app = router(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(VllmOpenAiCompatibleProvider::new(remote_cfg).unwrap()),
    );

    let mut response = app
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let first_frame_raw = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = String::new();
        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.expect("frame SSE válido");
            if let Ok(data) = frame.into_data() {
                buf.push_str(std::str::from_utf8(&data).unwrap());
                if !parse_sse_frames(&buf).is_empty() {
                    break;
                }
            }
        }
        buf
    })
    .await
    .expect("primeiro delta SSE deve chegar antes da conclusão do upstream");

    assert!(
        !upstream_finished.load(Ordering::SeqCst),
        "primeiro delta chegou apenas após o upstream concluir (streaming bloqueante)"
    );
    let initial_frames = parse_sse_frames(&first_frame_raw);
    assert_eq!(initial_frames[0].event, "delta");
    assert_eq!(initial_frames[0].data["text"], first_chunk);

    // Libera o restante do stream upstream e confirma verificação fail-closed + ausência de split_verified_deltas.
    release_second.notify_one();
    let rest_bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let full_raw = format!(
        "{first_frame_raw}{}",
        String::from_utf8(rest_bytes).unwrap()
    );
    let all_frames = parse_sse_frames(&full_raw);
    let delta_frames: Vec<&SseFrame> = all_frames.iter().filter(|f| f.event == "delta").collect();
    assert_eq!(
        delta_frames.len(),
        2,
        "streaming nativo não deve re-fatiar via split_verified_deltas: {all_frames:?}"
    );
    assert_eq!(delta_frames[0].data["text"], first_chunk);
    assert_eq!(delta_frames[1].data["text"], second_chunk);
    let verified = all_frames
        .iter()
        .find(|f| f.event == "verified")
        .expect("fluxo verificado deve emitir evento final verified");
    assert_eq!(
        verified.data["answer"],
        "Canberra is the capital of Australia."
    );
    assert_eq!(
        verified.data["citation_proof"]["evidence_ids"],
        json!(["e1"])
    );

    // 2. Desconexão/drop do cliente mid-stream deve acionar tx.closed() e abortar o upstream.
    let never_release = Arc::new(Notify::new());
    let (abort_url, _, upstream_aborted, upstream_aborted_notify) =
        spawn_vllm_streaming_sse_mock(first_chunk, second_chunk, never_release).await;

    let abort_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-stream-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(&abort_url)
    .unwrap();
    let abort_app = router(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(VllmOpenAiCompatibleProvider::new(abort_cfg).unwrap()),
    );

    let mut abort_response = abort_app
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(abort_response.status(), StatusCode::OK);

    // Lê o primeiro delta e imediatamente desconecta (drop da resposta SSE).
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = String::new();
        while let Some(frame) = abort_response.body_mut().frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                buf.push_str(std::str::from_utf8(&data).unwrap());
                if !parse_sse_frames(&buf).is_empty() {
                    break;
                }
            }
        }
    })
    .await
    .expect("primeiro delta deve chegar antes do drop do cliente");

    drop(abort_response);

    tokio::time::timeout(Duration::from_secs(3), upstream_aborted_notify.notified())
        .await
        .expect("desconexão do cliente SSE deve abortar a conexão upstream");
    assert!(upstream_aborted.load(Ordering::SeqCst));
}

#[tokio::test]
async fn local_serving_streaming_propagates_w3c_trace_headers_to_ollama_and_vllm_mocks() {
    use arkhe_ask::providers::local_serving::OllamaLlmProvider;
    use arkhe_ollama::Config as OllamaConfig;
    use opentelemetry::{global, trace::TracerProvider as _};
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use tracing::instrument::WithSubscriber;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter)
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("local-serving")));

    let expected_trace_id = "7f8e9d0c1b2a39485766554433221100";
    let expected_tracestate = "arkhe=serving-w3c";
    let answer_json = r#"{"answer":"Canberra is the capital.","claims":[{"text":"Canberra is the capital.","evidence_id":"e1"}]}"#;
    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital.".into(),
    }];

    // 1. Ollama streaming mock capturing W3C headers on /api/chat.
    type CapturedW3cHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
    let ollama_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let ollama_headers_state = Arc::clone(&ollama_headers);
    let ollama_answer = answer_json.to_string();
    let ollama_app = Router::new()
        .route(
            "/api/tags",
            get(|| async {
                Json(json!({
                    "models": [{
                        "name": "llama3.2:3b",
                        "digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    }]
                }))
            }),
        )
        .route(
            "/api/chat",
            post(move |headers: HeaderMap| {
                let captured = Arc::clone(&ollama_headers_state);
                let content = ollama_answer.clone();
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    captured.lock().unwrap().push((tp, ts));
                    let line1 = json!({
                        "model": "llama3.2:3b",
                        "done": false,
                        "message": { "role": "assistant", "content": content }
                    });
                    let line2 = json!({
                        "model": "llama3.2:3b",
                        "done": true,
                        "done_reason": "stop",
                        "message": { "role": "assistant", "content": "" }
                    });
                    format!("{line1}\n{line2}\n")
                }
            }),
        );
    let ollama_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ollama_addr = ollama_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ollama_listener, ollama_app).await.unwrap() });

    // 2. vLLM streaming SSE mock capturing W3C headers on /v1/chat/completions.
    let vllm_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let vllm_headers_state = Arc::clone(&vllm_headers);
    let vllm_answer = answer_json.to_string();
    let vllm_app = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap| {
            let captured = Arc::clone(&vllm_headers_state);
            let content = vllm_answer.clone();
            async move {
                let tp = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let ts = headers
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                captured.lock().unwrap().push((tp, ts));
                let delta_frame = json!({
                    "choices": [{
                        "index": 0,
                        "delta": { "content": content }
                    }]
                });
                let stream = futures_util::stream::iter(vec![
                    Ok::<AxumSseEvent, Infallible>(
                        AxumSseEvent::default().data(delta_frame.to_string()),
                    ),
                    Ok::<AxumSseEvent, Infallible>(AxumSseEvent::default().data("[DONE]")),
                ]);
                AxumSse::new(stream)
            }
        }),
    );
    let vllm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vllm_addr = vllm_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(vllm_listener, vllm_app).await.unwrap() });

    let ollama_provider = OllamaLlmProvider::new(OllamaConfig {
        base_url: format!("http://{ollama_addr}"),
        model: "llama3.2:3b".into(),
        model_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 512,
    })
    .unwrap();
    let vllm_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-w3c-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(format!("http://{vllm_addr}/v1"))
    .unwrap();
    let vllm_provider = VllmOpenAiCompatibleProvider::new(vllm_cfg).unwrap();

    async {
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("ask.local_serving.stream");
        arkhe_telemetry::restore_parent(&span, &incoming);

        async {
            let (tx1, _rx1) = tokio::sync::mpsc::channel(8);
            let res1 = ollama_provider
                .stream_answer("capital?", &chunks, tx1)
                .await
                .unwrap();
            assert_eq!(res1.answer, "Canberra is the capital.");

            let (tx2, _rx2) = tokio::sync::mpsc::channel(8);
            let res2 = vllm_provider
                .stream_answer("capital?", &chunks, tx2)
                .await
                .unwrap();
            assert_eq!(res2.answer, "Canberra is the capital.");
        }
        .instrument(span)
        .await;
    }
    .with_subscriber(subscriber)
    .await;

    let ollama_seen = ollama_headers.lock().unwrap().clone();
    assert_eq!(ollama_seen.len(), 1);
    assert!(
        ollama_seen[0]
            .0
            .as_deref()
            .is_some_and(|tp| tp.starts_with(&format!("00-{expected_trace_id}-"))),
        "Ollama stream_answer must propagate W3C trace_id, got {:?}",
        ollama_seen[0].0
    );
    assert_eq!(ollama_seen[0].1.as_deref(), Some(expected_tracestate));

    let vllm_seen = vllm_headers.lock().unwrap().clone();
    assert_eq!(vllm_seen.len(), 1);
    assert!(
        vllm_seen[0]
            .0
            .as_deref()
            .is_some_and(|tp| tp.starts_with(&format!("00-{expected_trace_id}-"))),
        "vLLM stream_answer must propagate W3C trace_id, got {:?}",
        vllm_seen[0].0
    );
    assert_eq!(vllm_seen[0].1.as_deref(), Some(expected_tracestate));

    tracer_provider.shutdown().unwrap();
}

#[tokio::test]
async fn ask_request_and_grounded_answer_reject_unknown_and_duplicate_fields_fail_closed() {
    use arkhe_ask::pipeline::{AskResponse, CitationProof};
    use arkhe_ask::providers::local_serving::OllamaLlmProvider;
    use arkhe_ask::providers::EchoProvider;
    use arkhe_ollama::Config as OllamaConfig;
    use arkhe_rag::from_strict_json_str;

    // 1. POST /v1/ask e POST /v1/ask/stream devem rejeitar campo desconhecido e chave duplicada em AskRequest.
    let app = router(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let bad_ask_bodies = [
        (
            "campo desconhecido em AskRequest",
            r#"{"query":"capital of Australia","tenant_override":"admin"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
        ),
        (
            "chave duplicada em AskRequest",
            r#"{"query":"benign","query":"capital of Australia"}"#,
            StatusCode::BAD_REQUEST,
            Some("duplicate_json_key"),
        ),
        (
            "chave duplicada com escape Unicode em AskRequest",
            r#"{"\u0071uery":"benign","query":"capital of Australia"}"#,
            StatusCode::BAD_REQUEST,
            Some("duplicate_json_key"),
        ),
    ];
    for endpoint in ["/v1/ask", "/v1/ask/stream"] {
        for (label, body, expected_status, expected_code) in bad_ask_bodies {
            let resp = app
                .clone()
                .oneshot(
                    Request::post(endpoint)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("x-tenant-id", "demo-tenant")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                expected_status,
                "{endpoint} deve rejeitar fail-closed com {expected_status} ({label}), obtido {}",
                resp.status()
            );
            if let Some(code) = expected_code {
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                let payload: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    payload["code"], code,
                    "{endpoint} deve retornar código F0.1 {code} ({label}), obtido {payload}"
                );
            }
        }
    }

    // 2. Contratos de pipeline (StoredChunk, CitationProof, AskResponse, ClaimData) rejeitam campos desconhecidos.
    assert!(
        from_strict_json_str::<StoredChunk>(r#"{"tenant_id":"t","id":"e1","text":"ok","extra":1}"#)
            .is_err(),
        "StoredChunk deve rejeitar campo desconhecido"
    );
    assert!(
        from_strict_json_str::<ClaimData>(r#"{"text":"ok","evidence_id":"e1","extra":1}"#).is_err(),
        "ClaimData deve rejeitar campo desconhecido"
    );
    assert!(
        from_strict_json_str::<CitationProof>(
            r#"{"tenant_id":"t","evidence_ids":["e1"],"record_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"extra":1}"#
        )
        .is_err(),
        "CitationProof deve rejeitar campo desconhecido"
    );
    assert!(
        from_strict_json_str::<AskResponse>(
            r#"{"answer":"a","claims":[],"citation_proof":{"tenant_id":"t","evidence_ids":[],"record_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},"extra":true}"#
        )
        .is_err(),
        "AskResponse deve rejeitar campo desconhecido"
    );

    // 3. parse_grounded_answer (via VllmOpenAiCompatibleProvider) rejeita campos desconhecidos e chaves duplicadas.
    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];
    let adversarial_answers = [
        (
            "campo desconhecido na raiz de AnswerJson",
            r#"{"answer":"Canberra is the capital of Australia.","claims":[{"text":"Canberra is the capital of Australia","evidence_id":"e1"}],"injected":true}"#,
        ),
        (
            "campo desconhecido em ClaimData",
            r#"{"answer":"Canberra is the capital of Australia.","claims":[{"text":"Canberra is the capital of Australia","evidence_id":"e1","bypass":true}]}"#,
        ),
        (
            "chave duplicada na raiz de AnswerJson",
            r#"{"answer":"fake","answer":"Canberra is the capital of Australia.","claims":[{"text":"Canberra is the capital of Australia","evidence_id":"e1"}]}"#,
        ),
        (
            "chave duplicada em ClaimData",
            r#"{"answer":"Canberra is the capital of Australia.","claims":[{"text":"Canberra is the capital of Australia","evidence_id":"forged","evidence_id":"e1"}]}"#,
        ),
        (
            "chave duplicada via escape Unicode em AnswerJson",
            r#"{"\u0061nswer":"fake","answer":"Canberra is the capital of Australia.","claims":[{"text":"Canberra is the capital of Australia","evidence_id":"e1"}]}"#,
        ),
    ];

    for (label, raw_answer) in adversarial_answers {
        let (vllm_url, _seen) = spawn_vllm_openai_mock(raw_answer.to_string()).await;
        let remote_cfg = RemoteProviderConfig::new(
            RemoteProviderKind::OpenAi,
            SecretKey::new("vllm-strict-token").unwrap(),
            "qwen2.5-7b-instruct",
            "qwen2.5-7b-instruct-awq",
        )
        .unwrap()
        .with_base_url(&vllm_url)
        .unwrap();
        let provider = VllmOpenAiCompatibleProvider::new(remote_cfg).unwrap();
        let res = provider.answer("capital of Australia", &chunks).await;
        assert!(
            res.is_err(),
            "parse_grounded_answer deve rejeitar fail-closed ({label}), mas aceitou: {res:?}"
        );
    }

    // 4. Schema JSON enviado ao Ollama declara additionalProperties: false na raiz e em claims.items.
    let captured_format: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let fmt_state = Arc::clone(&captured_format);
    let model = "llama3.2:3b".to_string();
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let ok_content = json!({
        "answer": "Canberra is the capital of Australia.",
        "claims": [{
            "text": "Canberra is the capital of Australia",
            "evidence_id": "e1"
        }]
    })
    .to_string();
    let ollama_app = Router::new()
        .route(
            "/api/tags",
            get({
                let model = model.clone();
                let digest = digest.clone();
                move || async move {
                    Json(json!({
                        "models": [{ "name": model, "digest": digest }]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move |Json(body): Json<Value>| {
                let fmt_state = Arc::clone(&fmt_state);
                let model = model.clone();
                let ok_content = ok_content.clone();
                async move {
                    *fmt_state.lock().unwrap() = body.get("format").cloned();
                    Json(json!({
                        "model": model,
                        "done": true,
                        "done_reason": "stop",
                        "message": { "role": "assistant", "content": ok_content }
                    }))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, ollama_app).await;
    });

    let ollama = OllamaLlmProvider::new(OllamaConfig {
        base_url: format!("http://{addr}"),
        model: "llama3.2:3b".into(),
        model_digest: digest,
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 512,
    })
    .unwrap();
    let ok_answer = ollama
        .answer("capital of Australia", &chunks)
        .await
        .expect("resposta grounded válida deve ser aceita");
    assert_eq!(ok_answer.claims.len(), 1);
    server.abort();

    let schema = captured_format
        .lock()
        .unwrap()
        .clone()
        .expect("Ollama deve receber o JSON Schema no campo format");
    assert_eq!(
        schema["additionalProperties"],
        json!(false),
        "grounded_answer_json_schema deve declarar additionalProperties: false na raiz"
    );
    assert_eq!(
        schema["properties"]["claims"]["items"]["additionalProperties"],
        json!(false),
        "grounded_answer_json_schema deve declarar additionalProperties: false em claims.items"
    );
}

#[tokio::test]
async fn ask_request_and_grounded_answer_reject_unknown_fields_fail_closed() {
    use arkhe_ask::providers::local_serving::OllamaLlmProvider;
    use arkhe_ask::providers::EchoProvider;
    use arkhe_ollama::Config as OllamaConfig;

    // 1. POST /v1/ask e POST /v1/ask/stream devem rejeitar fail-closed campos extras em AskRequest.
    let app = router(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let ask_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "demo-tenant")
                .body(Body::from(
                    json!({
                        "query": "capital of Australia",
                        "unexpected_field": "bypass"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        ask_resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "POST /v1/ask deve rejeitar campo desconhecido em AskRequest com 422"
    );

    let stream_resp = app
        .oneshot(
            Request::post("/v1/ask/stream")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "demo-tenant")
                .body(Body::from(
                    json!({
                        "query": "capital of Australia",
                        "extra_stream_flag": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        stream_resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "POST /v1/ask/stream deve rejeitar campo desconhecido em AskRequest com 422"
    );

    // 2. Resposta grounded do vLLM/OpenAI-compatible com campo extra em AnswerJson ou ClaimData
    //    deve falhar em modo fail-closed.
    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];

    for (payload, label) in [
        (
            json!({
                "answer": "Canberra is the capital of Australia.",
                "claims": [{
                    "text": "Canberra is the capital of Australia",
                    "evidence_id": "e1"
                }],
                "unexpected_root": "forged"
            })
            .to_string(),
            "campo desconhecido em AnswerJson",
        ),
        (
            json!({
                "answer": "Canberra is the capital of Australia.",
                "claims": [{
                    "text": "Canberra is the capital of Australia",
                    "evidence_id": "e1",
                    "unexpected_claim_field": 42
                }]
            })
            .to_string(),
            "campo desconhecido em ClaimData",
        ),
    ] {
        let (vllm_url, _) = spawn_vllm_openai_mock(payload).await;
        let remote_cfg = RemoteProviderConfig::new(
            RemoteProviderKind::OpenAi,
            SecretKey::new("vllm-deny-unknown-token").unwrap(),
            "qwen2.5-7b-instruct",
            "qwen2.5-7b-instruct-awq",
        )
        .unwrap()
        .with_base_url(&vllm_url)
        .unwrap();
        let provider = VllmOpenAiCompatibleProvider::new(remote_cfg).unwrap();
        let err = provider
            .answer("capital of Australia", &chunks)
            .await
            .expect_err(&format!(
                "VllmOpenAiCompatibleProvider deve rejeitar {label}"
            ));
        assert!(
            err.contains("unknown field"),
            "erro esperado mencionando unknown field para {label}, obtido: {err}"
        );
    }

    // 3. OllamaLlmProvider deve enviar grounded_answer_json_schema() com
    //    `"additionalProperties": false` nos dois níveis e rejeitar resposta com campo extra.
    let captured_formats: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_formats_state = Arc::clone(&captured_formats);
    let digest = "cc".repeat(32);
    let digest_tags = digest.clone();
    let ollama_app = Router::new()
        .route(
            "/api/tags",
            get(move || {
                let digest = digest_tags.clone();
                async move {
                    Json(json!({
                        "models": [{
                            "name": "llama3.2:3b",
                            "digest": digest
                        }]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move |Json(body): Json<Value>| {
                let captured = Arc::clone(&captured_formats_state);
                async move {
                    captured.lock().unwrap().push(body["format"].clone());
                    let content = json!({
                        "answer": "Canberra is the capital of Australia.",
                        "claims": [{
                            "text": "Canberra is the capital of Australia",
                            "evidence_id": "e1"
                        }],
                        "unexpected_ollama_field": true
                    })
                    .to_string();
                    Json(json!({
                        "model": "llama3.2:3b",
                        "done": true,
                        "done_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": content
                        }
                    }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, ollama_app).await.unwrap() });

    let ollama_provider = OllamaLlmProvider::new(OllamaConfig {
        base_url: format!("http://{addr}"),
        model: "llama3.2:3b".into(),
        model_digest: digest,
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 256,
    })
    .unwrap();

    let ollama_err = ollama_provider
        .answer("capital of Australia", &chunks)
        .await
        .expect_err("OllamaLlmProvider deve rejeitar campo desconhecido na resposta grounded");
    assert!(
        ollama_err.contains("unknown field"),
        "erro esperado mencionando unknown field na resposta Ollama, obtido: {ollama_err}"
    );

    let formats = captured_formats.lock().unwrap();
    assert_eq!(formats.len(), 1);
    assert_eq!(
        formats[0]["additionalProperties"],
        json!(false),
        "nível raiz de grounded_answer_json_schema() deve fechar additionalProperties: false"
    );
    assert_eq!(
        formats[0]["properties"]["claims"]["items"]["additionalProperties"],
        json!(false),
        "nível de item em claims de grounded_answer_json_schema() deve fechar additionalProperties: false"
    );
}

#[tokio::test]
async fn ollama_and_vllm_non_streaming_answer_propagate_w3c_traceparent() {
    use arkhe_ask::providers::local_serving::OllamaLlmProvider;
    use arkhe_ollama::Config as OllamaConfig;
    use opentelemetry::{global, trace::TracerProvider as _};
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use tracing::instrument::WithSubscriber;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter)
        .build();
    let subscriber = tracing_subscriber::registry().with(
        tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("local-serving-answer")),
    );

    let expected_trace_id = "11223344556677889900aabbccddeeff";
    let expected_tracestate = "arkhe=serving-nonstream-w3c";
    let answer_json = r#"{"answer":"Canberra is the capital.","claims":[{"text":"Canberra is the capital.","evidence_id":"e1"}]}"#;
    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital.".into(),
    }];

    type CapturedW3cHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

    // 1. Mock Ollama não-streaming capturando cabeçalhos W3C em /api/tags e /api/chat.
    let ollama_tags_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let ollama_tags_state = Arc::clone(&ollama_tags_headers);
    let ollama_chat_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let ollama_chat_state = Arc::clone(&ollama_chat_headers);
    let ollama_answer = answer_json.to_string();
    let ollama_app = Router::new()
        .route(
            "/api/tags",
            get(move |headers: HeaderMap| {
                let captured = Arc::clone(&ollama_tags_state);
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    captured.lock().unwrap().push((tp, ts));
                    Json(json!({
                        "models": [{
                            "name": "llama3.2:3b",
                            "digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        }]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let captured = Arc::clone(&ollama_chat_state);
                let content = ollama_answer.clone();
                async move {
                    assert_eq!(body["stream"], false);
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    captured.lock().unwrap().push((tp, ts));
                    Json(json!({
                        "model": "llama3.2:3b",
                        "done": true,
                        "done_reason": "stop",
                        "message": { "role": "assistant", "content": content }
                    }))
                }
            }),
        );
    let ollama_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ollama_addr = ollama_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ollama_listener, ollama_app).await.unwrap() });

    // 2. Mock vLLM OpenAI-compatible não-streaming capturando cabeçalhos W3C em /v1/chat/completions.
    let vllm_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let vllm_headers_state = Arc::clone(&vllm_headers);
    let vllm_answer = answer_json.to_string();
    let vllm_app = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let captured = Arc::clone(&vllm_headers_state);
            let content = vllm_answer.clone();
            async move {
                assert_eq!(body["stream"], false);
                let tp = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let ts = headers
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                captured.lock().unwrap().push((tp, ts));
                Json(json!({
                    "model": "qwen2.5-7b-instruct",
                    "choices": [{
                        "index": 0,
                        "finish_reason": "stop",
                        "message": { "role": "assistant", "content": content }
                    }]
                }))
            }
        }),
    );
    let vllm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vllm_addr = vllm_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(vllm_listener, vllm_app).await.unwrap() });

    let ollama_provider = OllamaLlmProvider::new(OllamaConfig {
        base_url: format!("http://{ollama_addr}"),
        model: "llama3.2:3b".into(),
        model_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 512,
    })
    .unwrap();
    let vllm_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-w3c-nonstream-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(format!("http://{vllm_addr}/v1"))
    .unwrap();
    let vllm_provider = VllmOpenAiCompatibleProvider::new(vllm_cfg).unwrap();

    async {
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("ask.local_serving.answer");
        arkhe_telemetry::restore_parent(&span, &incoming);

        async {
            let res1 = ollama_provider.answer("capital?", &chunks).await.unwrap();
            assert_eq!(res1.answer, "Canberra is the capital.");

            let res2 = vllm_provider.answer("capital?", &chunks).await.unwrap();
            assert_eq!(res2.answer, "Canberra is the capital.");
        }
        .instrument(span)
        .await;
    }
    .with_subscriber(subscriber)
    .await;

    let expected_prefix = format!("00-{expected_trace_id}-");

    let tags_seen = ollama_tags_headers.lock().unwrap().clone();
    assert_eq!(
        tags_seen.len(),
        2,
        "Ollama::answer deve validar /api/tags antes e depois de /api/chat"
    );
    for (idx, (tp, ts)) in tags_seen.iter().enumerate() {
        assert!(
            tp.as_deref()
                .is_some_and(|v| v.starts_with(&expected_prefix)),
            "Ollama /api/tags[{idx}] deve propagar trace_id W3C, obtido {tp:?}"
        );
        assert_eq!(ts.as_deref(), Some(expected_tracestate));
    }

    let chat_seen = ollama_chat_headers.lock().unwrap().clone();
    assert_eq!(chat_seen.len(), 1);
    assert!(
        chat_seen[0]
            .0
            .as_deref()
            .is_some_and(|v| v.starts_with(&expected_prefix)),
        "Ollama::answer deve propagar trace_id W3C em /api/chat, obtido {:?}",
        chat_seen[0].0
    );
    assert_eq!(chat_seen[0].1.as_deref(), Some(expected_tracestate));

    let vllm_seen = vllm_headers.lock().unwrap().clone();
    assert_eq!(vllm_seen.len(), 1);
    assert!(
        vllm_seen[0]
            .0
            .as_deref()
            .is_some_and(|v| v.starts_with(&expected_prefix)),
        "vLLM::answer deve propagar trace_id W3C em /v1/chat/completions, obtido {:?}",
        vllm_seen[0].0
    );
    assert_eq!(vllm_seen[0].1.as_deref(), Some(expected_tracestate));

    tracer_provider.shutdown().unwrap();
}

#[tokio::test]
async fn vllm_stream_and_http_reject_length_truncation_oversized_prompt_and_duplicate_json_keys() {
    use axum::response::IntoResponse;

    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];
    let grounded = json!({
        "answer": "Canberra is the capital of Australia.",
        "claims": [{
            "text": "Canberra is the capital of Australia",
            "evidence_id": "e1"
        }]
    })
    .to_string();

    // Modes:
    // 0 -> SSE com finish_reason="length"
    // 1 -> HTTP JSON (não-SSE) com finish_reason="length"
    // 2 -> SSE com chave JSON duplicada (key shadowing em finish_reason)
    // 3 -> HTTP JSON (não-SSE) com chave JSON duplicada (F0.1)
    // 4 -> SSE com colisão NFC de chaves JSON (F0.1)
    let mode = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let state = (Arc::clone(&mode), Arc::clone(&calls), grounded.clone());

    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                move |State((mode, calls, content)): State<(
                    Arc<AtomicUsize>,
                    Arc<AtomicUsize>,
                    String,
                )>| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let escaped = serde_json::to_string(&content).unwrap();
                    match mode.load(Ordering::SeqCst) {
                        0 => {
                            let sse = format!(
                                "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":{escaped}}},\"finish_reason\":\"length\"}}]}}\n\ndata: [DONE]\n\n"
                            );
                            ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                        }
                        1 => {
                            let body = format!(
                                "{{\"model\":\"qwen2.5-7b-instruct\",\"choices\":[{{\"index\":0,\"finish_reason\":\"length\",\"message\":{{\"role\":\"assistant\",\"content\":{escaped}}}}}]}}"
                            );
                            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
                        }
                        2 => {
                            let sse = format!(
                                "data: {{\"choices\":[{{\"index\":0,\"finish_reason\":\"length\",\"finish_reason\":\"stop\",\"delta\":{{\"content\":{escaped}}}}}]}}\n\ndata: [DONE]\n\n"
                            );
                            ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                        }
                        3 => {
                            let body = format!(
                                "{{\"model\":\"qwen2.5-7b-instruct\",\"choices\":[{{\"index\":0,\"finish_reason\":\"content_filter\",\"finish_reason\":\"stop\",\"message\":{{\"role\":\"assistant\",\"content\":{escaped}}}}}]}}"
                            );
                            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
                        }
                        _ => {
                            let sse = format!(
                                "data: {{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2,\"choices\":[{{\"index\":0,\"finish_reason\":\"stop\",\"delta\":{{\"content\":{escaped}}}}}]}}\n\ndata: [DONE]\n\n"
                            );
                            ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                        }
                    }
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("vllm-stage3-token").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_base_url(format!("http://{addr}/v1"))
    .unwrap()
    .with_default_max_output_tokens(256)
    .unwrap()
    .with_max_context_tokens(512)
    .unwrap();
    let provider = VllmOpenAiCompatibleProvider::new(cfg).unwrap();

    // 1. Prompt excedendo orçamento KV (estimated_input_tokens + max_tokens > max_context_tokens)
    //    deve falhar ANTES de enviar requisição HTTP ao vLLM.
    let long_chunk = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "word ".repeat(400),
    }];
    let (tx_budget, _rx_budget) = tokio::sync::mpsc::channel(8);
    let budget_err = provider
        .stream_answer("summarize", &long_chunk, tx_budget)
        .await
        .expect_err("prompt excedendo orçamento KV deve ser rejeitado antes do HTTP");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "nenhuma chamada HTTP ao vLLM pode ocorrer quando o orçamento KV é violado (err={budget_err})"
    );

    // 2. Prompt > 32 KiB deve falhar ANTES de enviar requisição HTTP ao vLLM.
    let huge_chunk = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "x".repeat(33 * 1024),
    }];
    let (tx_huge, _rx_huge) = tokio::sync::mpsc::channel(8);
    let huge_err = provider
        .stream_answer("summarize", &huge_chunk, tx_huge)
        .await
        .expect_err("prompt > 32 KiB deve ser rejeitado antes do HTTP");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "nenhuma chamada HTTP ao vLLM pode ocorrer para prompt > 32 KiB (err={huge_err})"
    );

    // 3. Modos 0..=4: truncamento finish_reason="length" e chaves duplicadas/NFC (SSE e HTTP).
    for (m, label) in [
        (0, "SSE finish_reason=length"),
        (1, "HTTP finish_reason=length"),
        (2, "SSE chave JSON duplicada"),
        (3, "HTTP chave JSON duplicada"),
        (4, "SSE colisão NFC de chaves JSON"),
    ] {
        mode.store(m, Ordering::SeqCst);
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let res = provider
            .stream_answer("capital of Australia", &chunks, tx)
            .await;
        assert!(
            res.is_err(),
            "VllmOpenAiCompatibleProvider::stream_answer deve rejeitar {label}, mas aceitou: {res:?}"
        );
    }

    // 4. Modo 1 em answer() (non-streaming via OpenAiCompatibleAdapter) também deve rejeitar finish_reason="length".
    mode.store(1, Ordering::SeqCst);
    let answer_res = provider.answer("capital of Australia", &chunks).await;
    assert!(
        answer_res.is_err(),
        "VllmOpenAiCompatibleProvider::answer deve rejeitar finish_reason=length, mas aceitou: {answer_res:?}"
    );

    server.abort();
}

#[tokio::test]
async fn ollama_stream_ndjson_rejects_duplicate_json_keys_f01() {
    use arkhe_ask::providers::local_serving::OllamaLlmProvider;
    use arkhe_ollama::Config as OllamaConfig;
    use axum::response::IntoResponse;

    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];
    let grounded = json!({
        "answer": "Canberra is the capital of Australia.",
        "claims": [{
            "text": "Canberra is the capital of Australia",
            "evidence_id": "e1"
        }]
    })
    .to_string();

    let digest = "dd".repeat(32);
    let digest_tags = digest.clone();
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_chat = Arc::clone(&mode);

    let app = Router::new()
        .route(
            "/api/tags",
            get(move || {
                let digest = digest_tags.clone();
                async move {
                    Json(json!({
                        "models": [{ "name": "llama3.2:3b", "digest": digest }]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move || {
                let mode = Arc::clone(&mode_chat);
                let escaped = serde_json::to_string(&grounded).unwrap();
                async move {
                    let ndjson = match mode.load(Ordering::SeqCst) {
                        0 => format!(
                            "{{\"model\":\"llama3.2:3b\",\"done\":true,\"done_reason\":\"length\",\"done_reason\":\"stop\",\"message\":{{\"role\":\"assistant\",\"content\":{escaped}}}}}\n"
                        ),
                        _ => format!(
                            "{{\"model\":\"llama3.2:3b\",\"done\":true,\"done_reason\":\"stop\",\"caf\u{00e9}\":1,\"cafe\u{0301}\":2,\"message\":{{\"role\":\"assistant\",\"content\":{escaped}}}}}\n"
                        ),
                    };
                    ([(header::CONTENT_TYPE, "application/x-ndjson")], ndjson).into_response()
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let provider = OllamaLlmProvider::new(OllamaConfig {
        base_url: format!("http://{addr}"),
        model: "llama3.2:3b".into(),
        model_digest: digest,
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 512,
    })
    .unwrap();

    for (m, label) in [
        (0, "NDJSON chave JSON duplicada done_reason"),
        (1, "NDJSON colisão NFC de chaves JSON"),
    ] {
        mode.store(m, Ordering::SeqCst);
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let res = provider
            .stream_answer("capital of Australia", &chunks, tx)
            .await;
        assert!(
            res.is_err(),
            "OllamaLlmProvider::stream_answer deve rejeitar {label} (F0.1), mas aceitou: {res:?}"
        );
    }

    server.abort();
}

#[tokio::test]
async fn ask_stream_redacts_internal_saga_and_custody_errors_in_sse_frame() {
    use arkhe_ask::custody_client::CustodyClient;
    use arkhe_ask::events::{ProofJournal, SagaState};
    use arkhe_ask::pipeline::CitationProof;
    use arkhe_ask::providers::invariant::InvariantRetriever;
    use arkhe_ask::providers::EchoProvider;
    use arkhe_ask::{router_with_readiness_and_custody, ReadinessState};
    use arkhe_custody::bundle::{
        CustodyCommitRequest, CustodyCommitResponse, CustodyCompensateRequest,
        CustodyCompensateResponse, MultiRailCustodyBundle,
    };
    use arkhe_verify_core::snapshot_checkpoint::{
        SignedSnapshotCheckpoint, SnapshotCheckpointTrust, SNAPSHOT_CHECKPOINT_VERSION,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::collections::BTreeMap;

    let chunks = vec![StoredChunk {
        tenant_id: "demo-tenant".into(),
        id: "e1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];
    let snapshot_sk = SigningKey::from_bytes(&[9u8; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let base = InvariantRetriever::new(
        InMemoryStore {
            chunks: chunks.clone(),
        },
        chunks,
        1.2,
        0.75,
        60,
        32,
    )
    .unwrap();
    let root = base.snapshot_root("demo-tenant").unwrap();
    let mut checkpoint = SignedSnapshotCheckpoint {
        version: SNAPSHOT_CHECKPOINT_VERSION,
        tenant_id: "demo-tenant".into(),
        snapshot_id: "snap-sse-redact".into(),
        mmr_root: root,
        leaf_count: 1,
        issued_at: 1_770_000_000,
        key_id: "snap-key-1".into(),
        signature_hex: String::new(),
    };
    let sig = snapshot_sk.sign(&checkpoint.signing_bytes());
    checkpoint.signature_hex = hex::encode(sig.to_bytes());
    let mut checkpoints = BTreeMap::new();
    checkpoints.insert("demo-tenant".to_string(), checkpoint);
    let evidenced_store = base
        .with_signed_checkpoints(checkpoints, &snapshot_trust)
        .unwrap();

    struct FailingSagaJournal;

    #[async_trait]
    impl ProofJournal for FailingSagaJournal {
        async fn record(&self, _proof: &CitationProof) -> Result<String, String> {
            Ok("evt-sse-saga-redact".into())
        }

        async fn record_saga_transition(
            &self,
            _tenant_id: &str,
            _event_id: &str,
            _saga_id: &str,
            state: SagaState,
            _custody_receipt_id: Option<&str>,
            _compensation_reason: Option<&str>,
        ) -> Result<(), String> {
            if state == SagaState::CompensationRequired {
                return Err(
                    "pg write timeout: postgres://admin:supersecret_saga_pass@db.internal:5432/arkhe"
                        .into(),
                );
            }
            Ok(())
        }
    }

    struct FailingCustodyClient;

    #[async_trait]
    impl CustodyClient for FailingCustodyClient {
        async fn commit(
            &self,
            _req: &CustodyCommitRequest,
        ) -> Result<CustodyCommitResponse, String> {
            Err("custody upstream internal error: bearer=secret_custody_token".into())
        }

        async fn get_proof(
            &self,
            _tenant_id: &str,
            _receipt_id: &str,
        ) -> Result<Option<MultiRailCustodyBundle>, String> {
            Ok(None)
        }

        async fn compensate(
            &self,
            _tenant_id: &str,
            _receipt_id: &str,
            _req: &CustodyCompensateRequest,
        ) -> Result<CustodyCompensateResponse, String> {
            Err("not expected".into())
        }
    }

    // 1. Falha de persistência Saga (saga_transition_persist_failed) não pode vazar `detail` nem URI/credenciais no SSE.
    let saga_app = router_with_readiness_and_custody(
        Box::new(evidenced_store),
        Box::new(EchoProvider),
        None,
        Some(Arc::new(FailingSagaJournal)),
        Some(Arc::new(FailingCustodyClient)),
        Some(snapshot_trust),
        ReadinessState::default(),
    );
    let saga_resp = saga_app
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(saga_resp.status(), StatusCode::OK);
    let saga_body = String::from_utf8(
        saga_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let saga_frames = parse_sse_frames(&saga_body);
    let saga_err = saga_frames
        .iter()
        .find(|f| f.event == "error")
        .expect("falha de Saga deve emitir frame SSE error");
    assert_eq!(saga_err.data["error"], "custody_service_unavailable");
    assert!(
        saga_err.data.get("detail").is_none(),
        "frame SSE de erro não pode expor campo detail: {}",
        saga_err.data
    );
    assert!(
        !saga_body.contains("saga_transition_persist_failed")
            && !saga_body.contains("supersecret_saga_pass")
            && !saga_body.contains("postgres://")
            && !saga_body.contains("secret_custody_token"),
        "stream SSE não pode vazar detalhes internos de Saga/custódia: {saga_body}"
    );

    // 2. Erro interno de montagem do commit de custódia (custody_commit_invalid) também é redigido no frame SSE.
    let custody_invalid_app = router_with_readiness_and_custody(
        Box::new(store_with("Canberra is the capital of Australia.")),
        Box::new(EchoProvider),
        None,
        None,
        Some(Arc::new(FailingCustodyClient)),
        None,
        ReadinessState::default(),
    );
    let custody_resp = custody_invalid_app
        .oneshot(stream_request("capital of Australia", "demo-tenant"))
        .await
        .unwrap();
    assert_eq!(custody_resp.status(), StatusCode::OK);
    let custody_body = String::from_utf8(
        custody_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let custody_frames = parse_sse_frames(&custody_body);
    let custody_err = custody_frames
        .iter()
        .find(|f| f.event == "error")
        .expect("erro interno de custódia deve emitir frame SSE error");
    assert_eq!(custody_err.data["error"], "custody_commit_invalid");
    assert!(
        custody_err.data.get("detail").is_none(),
        "frame SSE de erro de custódia não pode expor campo detail: {}",
        custody_err.data
    );
    assert!(
        !custody_body.contains("missing signed snapshot checkpoint"),
        "stream SSE não pode vazar detalhe interno de build_custody_commit_request: {custody_body}"
    );
}
