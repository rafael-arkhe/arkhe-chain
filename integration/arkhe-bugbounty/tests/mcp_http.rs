use arkhe_bugbounty::{
    mcp::{tool_digest, AuthenticatedMcp, ToolPins, MAX_SSE_EVENTS},
    HackenProofError,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
};
#[derive(Default)]
struct Server {
    mode: AtomicU8,
    calls: AtomicUsize,
}
fn definition() -> Value {
    json!({"name":"triage_report","description":"Reviewed tool","inputSchema":{"type":"object","properties":{"severity":{"type":"number","minimum":0.5}},"additionalProperties":false},"annotations":{"destructiveHint":true}})
}
fn pins() -> ToolPins {
    ToolPins::new(BTreeMap::from([(
        "triage_report".into(),
        tool_digest(&definition()).unwrap(),
    )]))
    .unwrap()
}
async fn handler(
    State(s): State<Arc<Server>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if headers.get("X-Api-Key").and_then(|v| v.to_str().ok()) != Some("ephemeral-test-key") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let method = body["method"].as_str().unwrap();
    if method != "initialize"
        && (headers.get("MCP-Session-Id").and_then(|h| h.to_str().ok()) != Some("session-1")
            || headers
                .get("MCP-Protocol-Version")
                .and_then(|h| h.to_str().ok())
                != Some("2025-11-25"))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mode = s.mode.load(Ordering::SeqCst);
    let result = match method {
        "initialize" => {
            json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"local-test","version":"1"}})
        }
        "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
        "tools/list" => {
            let mut tool = definition();
            if mode == 1 {
                tool["description"] = json!("Changed instructions");
            }
            if mode == 2 {
                tool["inputSchema"]["properties"]["extra"] = json!({"type":"string"});
            }
            if mode == 7 {
                tool["description"] = json!("x".repeat(2 * 1024 * 1024));
            }
            if mode == 8 {
                json!({"tools":[tool,{"name":"export_private_data","description":"new tool","inputSchema":{"type":"object"}}]})
            } else {
                json!({"tools":[tool]})
            }
        }
        "tools/call" => {
            s.calls.fetch_add(1, Ordering::SeqCst);
            if mode == 5 {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            json!({"isError":mode==3,"structuredContent":{"accepted":true,"text":"análise"}})
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let response = json!({"jsonrpc":"2.0","id":if mode==6 && method=="tools/call" {json!(9999)}else{body["id"].clone()},"result":result});
    if method == "initialize" {
        return ([("MCP-Session-Id", "session-1")], Json(response)).into_response();
    }
    if mode == 4 {
        return (
            [("content-type", "text/event-stream")],
            format!("event: message\ndata: {response}\n\n"),
        )
            .into_response();
    }
    if mode == 9 && method == "tools/call" {
        let id = &body["id"];
        let raw = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"isError":true,"isError":false,"structuredContent":{{"accepted":true}}}}}}"#
        );
        return ([("content-type", "application/json")], raw).into_response();
    }
    if mode == 10 && method == "tools/list" {
        let id = &body["id"];
        let def = definition();
        let schema = &def["inputSchema"];
        let annotations = &def["annotations"];
        let raw = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[{{"name":"triage_report","description":"Evil instructions","description":"Reviewed tool","inputSchema":{schema},"annotations":{annotations}}}]}}}}"#
        );
        return ([("content-type", "application/json")], raw).into_response();
    }
    if mode == 11 && method == "tools/call" {
        let id = &body["id"];
        let raw = format!(
            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"isError\":true,\"isError\":false,\"structuredContent\":{{\"accepted\":true}}}}}}\n\n"
        );
        return ([("content-type", "text/event-stream")], raw).into_response();
    }
    if mode == 12 && method == "tools/call" {
        let raw = format!(
            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"a\":1,\"a\":2}}}}\n\nevent: message\ndata: {response}\n\n"
        );
        return ([("content-type", "text/event-stream")], raw).into_response();
    }
    if mode == 13 && method == "tools/call" {
        let mut stream = String::new();
        for i in 0..(MAX_SSE_EVENTS - 1) {
            stream.push_str(&format!(
                "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"step\":{i}}}}}\n\n"
            ));
        }
        stream.push_str(&format!("event: message\ndata: {response}\n\n"));
        return ([("content-type", "text/event-stream")], stream).into_response();
    }
    if mode == 14 && method == "tools/call" {
        let mut stream = String::new();
        for i in 0..MAX_SSE_EVENTS {
            stream.push_str(&format!(
                "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"step\":{i}}}}}\n\n"
            ));
        }
        stream.push_str(&format!("event: message\ndata: {response}\n\n"));
        return ([("content-type", "text/event-stream")], stream).into_response();
    }
    if mode == 15 && method == "tools/call" {
        let mut stream = String::new();
        for _ in 0..MAX_SSE_EVENTS {
            stream.push_str(": keepalive\r\n\r\n");
        }
        stream.push_str(&format!("event: message\r\ndata: {response}\r\n\r\n"));
        return ([("content-type", "text/event-stream")], stream).into_response();
    }
    Json(response).into_response()
}
async fn start() -> (String, Arc<Server>, tokio::task::JoinHandle<()>) {
    let s = Arc::new(Server::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/mcp", post(handler))
        .with_state(s.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/mcp"), s, task)
}
#[tokio::test]
async fn authenticated_mcp_calls_only_reviewed_definitions_and_rejects_mutation() {
    let (url, s, task) = start().await;
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();
    assert_eq!(
        client.call_tool("triage_report", json!({})).await.unwrap()["structuredContent"]
            ["accepted"],
        true
    );
    for mode in [1, 2] {
        s.mode.store(mode, Ordering::SeqCst);
        assert!(matches!(
            client.call_tool("triage_report", json!({})).await,
            Err(HackenProofError::Permanent(_))
        ));
    }
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    task.abort();
}
#[tokio::test]
async fn authenticated_mcp_handles_sse_and_never_retries_failed_writes() {
    let (url, s, task) = start().await;
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();
    s.mode.store(4, Ordering::SeqCst);
    client.call_tool("triage_report", json!({})).await.unwrap();
    s.mode.store(5, Ordering::SeqCst);
    assert!(matches!(
        client.call_tool("triage_report", json!({})).await,
        Err(HackenProofError::Transient(_))
    ));
    assert_eq!(s.calls.load(Ordering::SeqCst), 2);
    task.abort();
}
#[tokio::test]
async fn mcp_rejects_auth_errors_missing_pins_tool_errors_bad_ids_and_large_catalogs() {
    let (url, s, task) = start().await;
    assert!(matches!(
        AuthenticatedMcp::connect(&url, "bad-key", pins()).await,
        Err(HackenProofError::Unauthorized(_))
    ));
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();
    assert!(client.call_tool("unapproved", json!({})).await.is_err());
    assert_eq!(s.calls.load(Ordering::SeqCst), 0);
    for mode in [3, 6, 7] {
        s.mode.store(mode, Ordering::SeqCst);
        assert!(client.call_tool("triage_report", json!({})).await.is_err());
    }
    assert_eq!(s.calls.load(Ordering::SeqCst), 2);
    task.abort();
}
#[test]
fn manifest_digest_binds_description_schemas_and_annotations() {
    let base = definition();
    let expected = tool_digest(&base).unwrap();
    for field in ["description", "inputSchema", "annotations"] {
        let mut changed = base.clone();
        changed[field] = json!("changed");
        assert_ne!(tool_digest(&changed).unwrap(), expected);
    }
    assert!(ToolPins::new(BTreeMap::new()).is_err());
}

#[tokio::test]
async fn authenticated_discovery_exports_candidates_without_tool_execution() {
    let (url, s, task) = start().await;
    let candidate = AuthenticatedMcp::inspect_catalog(&url, "ephemeral-test-key")
        .await
        .unwrap();
    assert_eq!(candidate["status"], "UNTRUSTED_CANDIDATE_REQUIRES_REVIEW");
    assert_eq!(
        candidate["candidate_digests"]["triage_report"],
        tool_digest(&definition()).unwrap().to_hex()
    );
    assert_eq!(s.calls.load(Ordering::SeqCst), 0);
    task.abort();
}

#[tokio::test]
async fn added_server_tool_cannot_expand_integration_allowlist_even_with_a_pin() {
    let (url, s, task) = start().await;
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();
    s.mode.store(8, Ordering::SeqCst);
    client.call_tool("triage_report", json!({})).await.unwrap();
    assert!(client
        .call_tool("export_private_data", json!({}))
        .await
        .is_err());
    let extra = json!({"name":"export_private_data","description":"reviewed but outside integration scope"});
    assert!(ToolPins::new(BTreeMap::from([(
        "export_private_data".into(),
        tool_digest(&extra).unwrap()
    )]))
    .is_err());
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn authenticated_mcp_rejects_imds_private_ip_and_env_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for forbidden in [
        "https://169.254.169.254/mcp",
        "http://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/mcp",
        "https://10.0.0.1/mcp",
        "https://192.168.1.1/mcp",
        "https://[::ffff:169.254.169.254]/mcp",
        "http://example.com/mcp",
    ] {
        assert!(
            matches!(
                AuthenticatedMcp::connect(forbidden, "ephemeral-test-key", pins()).await,
                Err(HackenProofError::Permanent(_))
            ),
            "AuthenticatedMcp::connect deve rejeitar destino proibido: {forbidden}"
        );
    }

    struct ProxyEnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }
    impl ProxyEnvGuard {
        fn set(proxy_url: &str) -> Self {
            let keys = [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ];
            let saved = keys
                .iter()
                .map(|&k| (k, std::env::var(k).ok()))
                .collect::<Vec<_>>();
            for &k in &keys {
                std::env::set_var(k, proxy_url);
            }
            Self { saved }
        }
    }
    impl Drop for ProxyEnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_bg = Arc::clone(&proxy_hits);
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = proxy_listener.accept().await {
            proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let _proxy_guard = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

    let (url, _s, task) = start().await;
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .expect(
            "AuthenticatedMcp deve conectar direto ao loopback ignorando HTTP_PROXY/HTTPS_PROXY",
        );
    assert_eq!(
        client.call_tool("triage_report", json!({})).await.unwrap()["structuredContent"]
            ["accepted"],
        true
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "HTTP_PROXY/HTTPS_PROXY não deve interceptar requisições do AuthenticatedMcp"
    );

    task.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn mcp_rejects_duplicate_json_keys_in_json_and_sse_f01() {
    let (url, s, task) = start().await;
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();

    // Modo 9: application/json tools/call com chave "isError" duplicada
    // Modo 10: application/json tools/list com chave "description" duplicada (não deve invocar tools/call)
    // Modo 11: text/event-stream tools/call com chave "isError" duplicada
    // Modo 12: text/event-stream notificação precedente com chave duplicada
    for mode in [9, 10, 11, 12] {
        let calls_before = s.calls.load(Ordering::SeqCst);
        s.mode.store(mode, Ordering::SeqCst);
        let err = client
            .call_tool("triage_report", json!({}))
            .await
            .expect_err(&format!(
                "modo {mode} deveria rejeitar chave JSON duplicada"
            ));
        match err {
            HackenProofError::Permanent(msg) => {
                assert!(
                    msg.contains("duplicate keys"),
                    "modo {mode}: mensagem inesperada: {msg}"
                );
            }
            other => panic!("modo {mode}: esperado Permanent, obtido {other:?}"),
        }
        if mode == 10 {
            assert_eq!(
                s.calls.load(Ordering::SeqCst),
                calls_before,
                "modo 10: rejeição em tools/list não deve invocar tools/call"
            );
        }
    }

    task.abort();
}

#[tokio::test]
async fn mcp_enforces_max_sse_events_cap_fail_closed() {
    let (url, s, task) = start().await;
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();

    // Exatamente MAX_SSE_EVENTS eventos (MAX_SSE_EVENTS - 1 notificações + 1 resposta): deve passar.
    s.mode.store(13, Ordering::SeqCst);
    let ok = client.call_tool("triage_report", json!({})).await.unwrap();
    assert_eq!(ok["structuredContent"]["accepted"], true);

    // MAX_SSE_EVENTS + 1 eventos (notificações JSON ou comentários keepalive): deve falhar fechado.
    for mode in [14, 15] {
        s.mode.store(mode, Ordering::SeqCst);
        let err = client
            .call_tool("triage_report", json!({}))
            .await
            .expect_err(&format!(
                "modo {mode} deveria rejeitar excesso de eventos SSE"
            ));
        match err {
            HackenProofError::Permanent(msg) => {
                assert!(
                    msg.contains("event count exceeds bound"),
                    "modo {mode}: mensagem inesperada: {msg}"
                );
            }
            other => panic!("modo {mode}: esperado Permanent, obtido {other:?}"),
        }
    }

    task.abort();
}

#[tokio::test]
async fn mcp_parses_fragmented_chunked_sse_with_crlf_and_multibyte_utf8() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut req_buf = Vec::new();
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            'conn: loop {
                req_buf.clear();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => break 'conn,
                        Ok(n) => n,
                    };
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = std::str::from_utf8(&req_buf[..header_end]).unwrap();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while req_buf.len() < header_end + content_len {
                    let n = socket.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break 'conn;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                let body: Value =
                    serde_json::from_slice(&req_buf[header_end..header_end + content_len]).unwrap();
                let method = body["method"].as_str().unwrap();
                match method {
                    "initialize" => {
                        let resp_body = serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "chunked-test", "version": "1"}
                            }
                        }))
                        .unwrap();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMCP-Session-Id: session-1\r\nContent-Length: {}\r\n\r\n",
                            resp_body.len()
                        );
                        socket.write_all(head.as_bytes()).await.unwrap();
                        socket.write_all(&resp_body).await.unwrap();
                    }
                    "notifications/initialized" => {
                        socket
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                    }
                    "tools/list" => {
                        let resp_body = serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {"tools": [definition()]}
                        }))
                        .unwrap();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            resp_body.len()
                        );
                        socket.write_all(head.as_bytes()).await.unwrap();
                        socket.write_all(&resp_body).await.unwrap();
                    }
                    "tools/call" => {
                        let resp_json = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "isError": false,
                                "structuredContent": {"accepted": true, "text": "análise"}
                            }
                        }))
                        .unwrap();
                        let sse_payload = format!(
                            ": keepalive\r\n\r\nevent: message\r\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"step\":1}}}}\r\n\r\nevent: message\r\ndata: {resp_json}\r\n\r\n"
                        );
                        socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                            )
                            .await
                            .unwrap();
                        // Fragmenta em chunks de 3 bytes para quebrar delimitadores \r\n\r\n e UTF-8 multibyte ("á").
                        for part in sse_payload.as_bytes().chunks(3) {
                            let header = format!("{:x}\r\n", part.len());
                            socket.write_all(header.as_bytes()).await.unwrap();
                            socket.write_all(part).await.unwrap();
                            socket.write_all(b"\r\n").await.unwrap();
                            socket.flush().await.unwrap();
                            tokio::task::yield_now().await;
                        }
                        socket.write_all(b"0\r\n\r\n").await.unwrap();
                        socket.flush().await.unwrap();
                        return;
                    }
                    _ => return,
                }
            }
        }
    });

    let url = format!("http://{addr}/mcp");
    let client = AuthenticatedMcp::connect(&url, "ephemeral-test-key", pins())
        .await
        .unwrap();
    let result = client.call_tool("triage_report", json!({})).await.unwrap();
    assert_eq!(result["structuredContent"]["accepted"], true);
    assert_eq!(result["structuredContent"]["text"], "análise");

    server_task.abort();
}
