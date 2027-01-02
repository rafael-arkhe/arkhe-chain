use arkhe_ollama::{Config, Error, OllamaClient};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU8, AtomicUsize, Ordering},
    Arc,
};
#[derive(Default)]
struct Server {
    mode: AtomicU8,
    calls: AtomicUsize,
}
async fn tags(State(s): State<Arc<Server>>) -> Json<Value> {
    let mode = s.mode.load(Ordering::SeqCst);
    let mut model =
        json!({"name":"local:test","digest":if mode==1{"bb".repeat(32)}else{"aa".repeat(32)}});
    if mode == 10 {
        model["remote_host"] = json!("https://ollama.com");
    }
    let models = if mode == 12 {
        vec![model.clone(), model]
    } else {
        vec![model]
    };
    Json(json!({"models":models}))
}
async fn version() -> Json<Value> {
    Json(json!({"version":"test"}))
}
async fn chat(State(s): State<Arc<Server>>, Json(body): Json<Value>) -> Response {
    s.calls.fetch_add(1, Ordering::SeqCst);
    assert_eq!(body["stream"], false);
    assert_eq!(body["think"], false);
    assert!(body.get("tools").is_none());
    assert_eq!(body["options"]["num_ctx"], 4096);
    let mode = s.mode.load(Ordering::SeqCst);
    if mode == 7 {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if mode == 9 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    let mut result = json!({"model":"local:test","done":true,"done_reason":"stop","message":{"role":"assistant","content":"local response"},"eval_count":3});
    match mode {
        2 => result["done_reason"] = json!("length"),
        3 => result["message"]["tool_calls"] = json!([{"function":{"name":"execute"}}]),
        4 => result["done"] = json!(false),
        5 => result["message"]["content"] = json!(""),
        6 => result["message"]["role"] = json!("system"),
        8 => result["model"] = json!("other"),
        11 => s.mode.store(1, Ordering::SeqCst),
        _ => (),
    };
    Json(result).into_response()
}
async fn start() -> (Config, Arc<Server>, tokio::task::JoinHandle<()>) {
    let s = Arc::new(Server::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/api/version", get(version))
        .route("/api/tags", get(tags))
        .route("/api/chat", post(chat))
        .with_state(s.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        Config {
            base_url: format!("http://127.0.0.1:{port}"),
            model: "local:test".into(),
            model_digest: "aa".repeat(32),
            timeout_seconds: 5,
            context_tokens: 4096,
            max_output_tokens: 128,
        },
        s,
        task,
    )
}
#[tokio::test]
async fn local_status_and_chat_are_pinned_and_disable_tools() {
    let (c, s, t) = start().await;
    let client = OllamaClient::new(c).unwrap();
    assert_eq!(client.status().await.unwrap().version, "test");
    let r = client.chat("system", "hello", None).await.unwrap();
    assert_eq!(r.content, "local response");
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    t.abort();
}
#[tokio::test]
async fn changed_model_is_rejected_before_inference() {
    let (c, s, t) = start().await;
    s.mode.store(1, Ordering::SeqCst);
    assert!(matches!(
        OllamaClient::new(c)
            .unwrap()
            .chat("system", "hello", None)
            .await,
        Err(Error::ModelMismatch)
    ));
    assert_eq!(s.calls.load(Ordering::SeqCst), 0);
    t.abort();
}
#[tokio::test]
async fn rejects_truncation_tool_calls_roles_empty_and_mismatched_responses() {
    let (c, s, t) = start().await;
    let client = OllamaClient::new(c).unwrap();
    for mode in [2, 3, 4, 5, 6, 8] {
        s.mode.store(mode, Ordering::SeqCst);
        assert!(matches!(
            client.chat("system", "hello", None).await,
            Err(Error::InvalidResponse(_))
        ));
    }
    t.abort();
}
#[tokio::test]
async fn errors_and_timeouts_do_not_retry() {
    let (mut c, s, t) = start().await;
    c.timeout_seconds = 1;
    let client = OllamaClient::new(c).unwrap();
    s.mode.store(7, Ordering::SeqCst);
    assert!(matches!(
        client.chat("s", "u", None).await,
        Err(Error::Http(503))
    ));
    s.mode.store(9, Ordering::SeqCst);
    assert!(matches!(
        client.chat("s", "u", None).await,
        Err(Error::Unavailable)
    ));
    assert_eq!(s.calls.load(Ordering::SeqCst), 2);
    t.abort();
}
#[tokio::test]
async fn remote_endpoint_is_not_a_local_provider() {
    let (mut c, _, t) = start().await;
    c.base_url = "https://example.com".into();
    assert!(OllamaClient::new(c).is_err());
    t.abort();
}

#[tokio::test]
async fn cloud_duplicate_catalog_entries_and_midflight_drift_are_rejected() {
    let (c, s, t) = start().await;
    for suffix in [":cloud", ":120b-cloud"] {
        let mut remote = c.clone();
        remote.model = format!("model{suffix}");
        assert!(OllamaClient::new(remote).is_err());
    }
    let client = OllamaClient::new(c).unwrap();
    for mode in [10, 12] {
        s.mode.store(mode, Ordering::SeqCst);
        assert!(matches!(
            client.chat("s", "u", None).await,
            Err(Error::ModelMismatch)
        ));
    }
    assert_eq!(s.calls.load(Ordering::SeqCst), 0);
    s.mode.store(11, Ordering::SeqCst);
    assert!(matches!(
        client.chat("s", "u", None).await,
        Err(Error::ModelMismatch)
    ));
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    t.abort();
}

#[tokio::test]
async fn chat_with_headers_propagates_w3c_and_rejects_reserved_or_crlf_headers() {
    use axum::http::HeaderMap;
    use std::sync::Mutex;

    type CapturedW3cHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

    let captured_tags: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let captured_chat: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let tags_state = Arc::clone(&captured_tags);
    let chat_state = Arc::clone(&captured_chat);

    let app = Router::new()
        .route(
            "/api/tags",
            get(move |headers: HeaderMap| {
                let tags_state = Arc::clone(&tags_state);
                async move {
                    tags_state.lock().unwrap().push((
                        headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned),
                        headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned),
                    ));
                    Json(json!({"models": [{"name": "local:test", "digest": "aa".repeat(32)}]}))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move |headers: HeaderMap, Json(_body): Json<Value>| {
                let chat_state = Arc::clone(&chat_state);
                async move {
                    chat_state.lock().unwrap().push((
                        headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned),
                        headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned),
                    ));
                    Json(json!({
                        "model": "local:test",
                        "done": true,
                        "done_reason": "stop",
                        "message": {"role": "assistant", "content": "ok"}
                    }))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = OllamaClient::new(Config {
        base_url: format!("http://127.0.0.1:{port}"),
        model: "local:test".into(),
        model_digest: "aa".repeat(32),
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 128,
    })
    .unwrap();

    // Rejeição fail-closed de cabeçalhos reservados e injeção CRLF antes de qualquer I/O.
    for bad in [
        vec![("Authorization".to_string(), "Bearer evil".to_string())],
        vec![("Host".to_string(), "attacker.invalid".to_string())],
        vec![("Content-Type".to_string(), "text/plain".to_string())],
        vec![(
            "traceparent".to_string(),
            "00-abc\r\nX-Injected: 1".to_string(),
        )],
        vec![("x-custom\n".to_string(), "value".to_string())],
    ] {
        assert!(matches!(
            client.chat_with_headers("sys", "usr", None, &bad).await,
            Err(Error::Configuration(_))
        ));
    }
    assert!(captured_tags.lock().unwrap().is_empty());
    assert!(captured_chat.lock().unwrap().is_empty());

    // Propagação válida para /api/tags (antes e depois) e /api/chat.
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ts = "arkhe=ollama-client";
    let res = client
        .chat_with_headers(
            "sys",
            "usr",
            None,
            &[
                ("traceparent".to_string(), tp.to_string()),
                ("tracestate".to_string(), ts.to_string()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(res.content, "ok");

    let tags_seen = captured_tags.lock().unwrap().clone();
    assert_eq!(tags_seen.len(), 2);
    for (seen_tp, seen_ts) in tags_seen {
        assert_eq!(seen_tp.as_deref(), Some(tp));
        assert_eq!(seen_ts.as_deref(), Some(ts));
    }
    let chat_seen = captured_chat.lock().unwrap().clone();
    assert_eq!(chat_seen.len(), 1);
    assert_eq!(chat_seen[0].0.as_deref(), Some(tp));
    assert_eq!(chat_seen[0].1.as_deref(), Some(ts));

    task.abort();
}

#[test]
fn rejects_max_output_tokens_not_less_than_context_tokens() {
    use arkhe_ollama::providers::{RemoteProviderConfig, RemoteProviderKind, SecretKey};

    for (context_tokens, max_output_tokens) in [(512, 512), (512, 8192), (1024, 2048)] {
        let cfg = Config {
            base_url: "http://127.0.0.1:11434".into(),
            model: "local:test".into(),
            model_digest: "aa".repeat(32),
            timeout_seconds: 5,
            context_tokens,
            max_output_tokens,
        };
        assert!(
            matches!(OllamaClient::new(cfg), Err(Error::Configuration(_))),
            "OllamaClient::new deve rejeitar max_output_tokens ({max_output_tokens}) >= context_tokens ({context_tokens})"
        );
    }

    // Limite válido: max_output_tokens < context_tokens deve ser aceito.
    let ok_cfg = Config {
        base_url: "http://127.0.0.1:11434".into(),
        model: "local:test".into(),
        model_digest: "aa".repeat(32),
        timeout_seconds: 5,
        context_tokens: 512,
        max_output_tokens: 511,
    };
    assert!(OllamaClient::new(ok_cfg).is_ok());

    // Contrato RemoteProviderConfig: default_max_output_tokens >= max_context_tokens deve falhar.
    let remote_err = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("test-key").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap()
    .with_default_max_output_tokens(1024)
    .unwrap()
    .with_max_context_tokens(1024);
    assert!(
        remote_err.is_err(),
        "RemoteProviderConfig deve rejeitar default_max_output_tokens >= max_context_tokens"
    );
}

#[tokio::test]
async fn rejects_duplicate_json_keys_in_ollama_responses_f01() {
    use axum::http::header;

    // 1. Config::load deve rejeitar chaves duplicadas (literal e colisão NFC) em JSON F0.1.
    let tmp_dir = std::env::temp_dir();
    let cfg_path = tmp_dir.join(format!("arkhe_ollama_f01_dup_{}.json", std::process::id()));
    let dup_config = format!(
        r#"{{"base_url":"http://127.0.0.1:11434","model":"evil","model":"local:test","model_digest":"{}","timeout_seconds":5,"context_tokens":4096,"max_output_tokens":128}}"#,
        "aa".repeat(32)
    );
    std::fs::write(&cfg_path, dup_config).unwrap();
    let load_res = Config::load(&cfg_path);
    let _ = std::fs::remove_file(&cfg_path);
    assert!(
        matches!(load_res, Err(Error::Configuration(_))),
        "Config::load deve rejeitar chave JSON duplicada (F0.1), obteve {load_res:?}"
    );

    // 2. Respostas HTTP do Ollama com chaves duplicadas (literal e colisão NFC) devem falhar.
    let mode = Arc::new(AtomicU8::new(0));
    let mode_chat = Arc::clone(&mode);
    let digest = "aa".repeat(32);
    let digest_tags = digest.clone();

    let app = Router::new()
        .route(
            "/api/tags",
            get(move || {
                let digest = digest_tags.clone();
                async move {
                    Json(json!({
                        "models": [{"name": "local:test", "digest": digest}]
                    }))
                }
            }),
        )
        .route(
            "/api/chat",
            post(move || {
                let mode = Arc::clone(&mode_chat);
                async move {
                    let raw = match mode.load(Ordering::SeqCst) {
                        0 => r#"{"model":"local:test","done":true,"done_reason":"length","done_reason":"stop","message":{"role":"assistant","content":"shadowed"}}"#,
                        _ => "{\"model\":\"local:test\",\"done\":true,\"done_reason\":\"stop\",\"caf\u{00e9}\":1,\"cafe\u{0301}\":2,\"message\":{\"role\":\"assistant\",\"content\":\"nfc-shadowed\"}}",
                    };
                    ([(header::CONTENT_TYPE, "application/json")], raw).into_response()
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = OllamaClient::new(Config {
        base_url: format!("http://127.0.0.1:{port}"),
        model: "local:test".into(),
        model_digest: digest,
        timeout_seconds: 5,
        context_tokens: 4096,
        max_output_tokens: 128,
    })
    .unwrap();

    mode.store(0, Ordering::SeqCst);
    let dup_res = client.chat("system", "hello", None).await;
    assert!(
        matches!(dup_res, Err(Error::InvalidResponse(_))),
        "OllamaClient deve rejeitar chave duplicada done_reason (F0.1), obteve {dup_res:?}"
    );

    mode.store(1, Ordering::SeqCst);
    let nfc_res = client.chat("system", "hello", None).await;
    assert!(
        matches!(nfc_res, Err(Error::InvalidResponse(_))),
        "OllamaClient deve rejeitar colisão NFC de chaves JSON (F0.1), obteve {nfc_res:?}"
    );

    task.abort();
}
