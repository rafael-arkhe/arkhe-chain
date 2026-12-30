use arkhe_ask::{
    auth::{self, KeycloakAuth, Tenant},
    pipeline::StoredChunk,
    providers::{EchoProvider, InMemoryStore},
    router_with_auth,
};
use axum::{
    body::Body,
    extract::Extension,
    http::{Request, StatusCode},
    middleware,
    routing::get,
    Json, Router,
};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

async fn setup() -> (Router, String) {
    setup_with_store(Box::new(InMemoryStore {
        chunks: vec![StoredChunk {
            tenant_id: "tenant-a".into(),
            id: "e1".into(),
            text: "Melbourne is in Victoria.".into(),
        }],
    }))
    .await
}

async fn setup_with_store(store: Box<dyn arkhe_ask::pipeline::ChunkStore>) -> (Router, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let issuer = format!("{server}/realms/test");
    let metadata = json!({"issuer": issuer, "authorization_endpoint": format!("{server}/auth"),
        "jwks_uri": format!("{server}/keys"), "response_types_supported": ["code"],
        "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]});
    let keys: Value = serde_json::from_str(include_str!("fixtures/jwks.json")).unwrap();
    let oidc = Router::new()
        .route(
            "/realms/test/.well-known/openid-configuration",
            get(move || async move { Json(metadata) }),
        )
        .route("/keys", get(move || async move { Json(keys) }));
    tokio::spawn(async move {
        axum::serve(listener, oidc).await.unwrap();
    });
    let auth = KeycloakAuth::connect(&server, "test", "arkhe-ask")
        .await
        .unwrap();
    let app = router_with_auth(store, Box::new(EchoProvider), auth.clone());
    // Test-only probe proves the exact tenant placed in request extensions.
    let probe = Router::new()
        .route(
            "/tenant",
            get(|Extension(Tenant(tenant)): Extension<Tenant>| async move { tenant }),
        )
        .route_layer(middleware::from_fn_with_state(auth, auth::authenticate));
    (app.merge(probe), issuer)
}

fn claims(issuer: &str) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"iss":issuer,"aud":"arkhe-ask","sub":"service-account","jti":"test",
        "iat":now,"exp":now+300,"typ":"Bearer","azp":"test-client","tenant_id":"tenant-a"})
}

fn sign(claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test".into());
    encode(
        &header,
        claims,
        &EncodingKey::from_rsa_pem(include_bytes!("fixtures/test-only-rsa.pem")).unwrap(),
    )
    .unwrap()
}

fn request(token: Option<&str>, path: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method(if path == "/v1/ask" { "POST" } else { "GET" })
        .uri(path)
        .header("content-type", "application/json")
        .header("x-tenant-id", "spoofed");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    req.body(Body::from(r#"{"query":"evidence"}"#)).unwrap()
}

#[tokio::test]
async fn jwt_tenant_overrides_untrusted_header_and_health_is_public() {
    let (app, issuer) = setup().await;
    let token = sign(&claims(&issuer));
    let response = app
        .clone()
        .oneshot(request(Some(&token), "/tenant"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "tenant-a"
    );
    assert_eq!(
        app.clone()
            .oneshot(request(Some(&token), "/v1/ask"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.oneshot(request(None, "/healthz"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn invalid_tokens_never_reach_the_pipeline() {
    let (app, issuer) = setup().await;
    let base = claims(&issuer);
    let mut cases = vec![("missing", None), ("malformed", Some("not-a-jwt".into()))];
    for (name, field, value) in [
        ("issuer", "iss", json!("https://other/realms/test")),
        ("audience", "aud", json!("other-service")),
        ("expired", "exp", json!(1)),
        ("future", "nbf", json!(u64::MAX / 2)),
        ("tenant-empty", "tenant_id", json!(" ")),
        ("tenant-type", "tenant_id", json!(123)),
        ("id-token", "typ", json!("ID")),
        ("subject", "sub", json!("")),
    ] {
        let mut altered = base.clone();
        altered[field] = value;
        cases.push((name, Some(sign(&altered))));
    }
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("tenant_id");
    cases.push(("tenant-missing", Some(sign(&missing))));
    let valid = sign(&base);
    let parts: Vec<_> = valid.split('.').collect();
    cases.push((
        "signature",
        Some(format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            "a".repeat(parts[2].len())
        )),
    ));
    for (name, token) in cases {
        let response = app
            .clone()
            .oneshot(request(token.as_deref(), "/v1/ask"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "case {name}");
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json"),
            "case {name}"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], 401, "case {name}");
        assert_eq!(json["code"], "unauthorized", "case {name}");
        assert_eq!(json["error"], "unauthorized", "case {name}");
        assert!(
            json["type"].as_str().is_some_and(|v| !v.is_empty()),
            "case {name}"
        );
        assert!(
            json["title"].as_str().is_some_and(|v| !v.is_empty()),
            "case {name}"
        );
        assert!(
            json["detail"].as_str().is_some_and(|v| !v.is_empty()),
            "case {name}"
        );
    }
}

#[tokio::test]
#[ignore = "requires a live pgvector Postgres"]
async fn jwt_tenant_scopes_real_pgvector_evidence_despite_spoofed_header() {
    use arkhe_ask::{pipeline::Embedder, providers::pgvector::PgVectorStore};
    use std::sync::Arc;
    struct Fixed;
    #[async_trait::async_trait]
    impl Embedder for Fixed {
        async fn embed(&self, _: &str) -> Result<Vec<f32>, String> {
            let mut vector = vec![0.0; 1536];
            vector[0] = 1.0;
            Ok(vector)
        }
    }
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
        .await
        .unwrap();
    sqlx::query("CREATE TEMP TABLE chunks (tenant_id TEXT NOT NULL, id TEXT NOT NULL, text TEXT NOT NULL, embedding vector(1536) NOT NULL, PRIMARY KEY(tenant_id,id))")
        .execute(&pool).await.unwrap();
    let store = PgVectorStore::new(pool.clone(), Arc::new(Fixed));
    store
        .insert("tenant-a", "same", "Melbourne is in Victoria.")
        .await
        .unwrap();
    store
        .insert("tenant-b", "same", "Sydney is in Australia.")
        .await
        .unwrap();
    let (app, issuer) = setup_with_store(Box::new(store)).await;
    for (tenant, expected) in [("tenant-a", "Melbourne"), ("tenant-b", "Sydney")] {
        let mut payload = claims(&issuer);
        payload["tenant_id"] = json!(tenant);
        let response = app
            .clone()
            .oneshot(request(Some(&sign(&payload)), "/v1/ask"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body["answer"].as_str().unwrap().starts_with(expected));
        assert_eq!(body["citation_proof"]["tenant_id"], tenant);
    }
    pool.close().await;
}

/// Inicia servidor HTTP real do `arkhe-ask` (router de produção `router_with_auth`) em porta efêmera local.
async fn spawn_real_http_server() -> (String, String) {
    let oidc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", oidc_listener.local_addr().unwrap());
    let issuer = format!("{server}/realms/test");
    let metadata = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{server}/auth"),
        "jwks_uri": format!("{server}/keys"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"]
    });
    let keys: Value = serde_json::from_str(include_str!("fixtures/jwks.json")).unwrap();
    let oidc = Router::new()
        .route(
            "/realms/test/.well-known/openid-configuration",
            get(move || async move { Json(metadata) }),
        )
        .route("/keys", get(move || async move { Json(keys) }));
    tokio::spawn(async move {
        axum::serve(oidc_listener, oidc).await.unwrap();
    });
    let auth = KeycloakAuth::connect(&server, "test", "arkhe-ask")
        .await
        .unwrap();
    let app = router_with_auth(
        Box::new(InMemoryStore {
            chunks: vec![StoredChunk {
                tenant_id: "tenant-a".into(),
                id: "e1".into(),
                text: "Melbourne is in Victoria.".into(),
            }],
        }),
        Box::new(EchoProvider),
        auth,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, issuer)
}

#[tokio::test]
async fn dast_http_auth_fail_closed_rejects_missing_and_forged_tokens() {
    let (base_url, issuer) = spawn_real_http_server().await;
    let client = reqwest::Client::new();

    // JWT forjado com alg=none (sem assinatura válida).
    let forged_alg_none = format!(
        "{}.{}.",
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            r#"{"alg":"none","typ":"JWT"}"#
        ),
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_string(&claims(&issuer)).unwrap()
        ),
    );
    let valid_token = sign(&claims(&issuer));
    let parts: Vec<_> = valid_token.split('.').collect();
    let tampered_sig = format!("{}.{}.{}", parts[0], parts[1], "Z".repeat(parts[2].len()));

    for (method, path) in [
        ("POST", "/v1/ask"),
        ("GET", "/v1/ask/receipts/rcpt-valid-1"),
        ("GET", "/v1/proofs/rcpt-valid-1"),
    ] {
        for (case_name, auth_header) in [
            ("missing", None),
            ("empty-bearer", Some("Bearer ")),
            ("alg-none", Some(forged_alg_none.as_str())),
            ("tampered-sig", Some(tampered_sig.as_str())),
        ] {
            let mut req = if method == "POST" {
                client
                    .post(format!("{base_url}{path}"))
                    .json(&json!({"query": "evidence"}))
            } else {
                client.get(format!("{base_url}{path}"))
            };
            req = req.header("x-tenant-id", "spoofed-tenant");
            if let Some(val) = auth_header {
                let header_val = if val.starts_with("Bearer ") {
                    val.to_string()
                } else {
                    format!("Bearer {val}")
                };
                req = req.header("authorization", header_val);
            }
            let resp = req.send().await.unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "rota {method} {path} caso {case_name} deve falhar fechado com 401"
            );
            assert_eq!(
                resp.headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok()),
                Some("Bearer"),
                "rota {method} {path} caso {case_name} deve retornar WWW-Authenticate: Bearer"
            );
        }
    }
}

#[tokio::test]
async fn dast_http_ssrf_validator_blocks_loopback_metadata_and_non_http_schemes() {
    use arkhe_ask::{
        custody_client::HttpCustodyClient, providers::azure::AzureOpenAiProvider,
        validate_outbound_url,
    };
    use std::time::Duration;

    // Modo estrito (produção): bloqueia loopback, metadata, RFC1918 e esquemas não-HTTP.
    for blocked in [
        "http://127.0.0.1:8080/internal",
        "http://localhost:8080/admin",
        "http://sub.localhost/secret",
        "http://[::1]:8080/",
        "http://0.0.0.0:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]/",
        "http://10.0.0.1/internal",
        "http://172.16.0.5/internal",
        "http://192.168.1.1/router",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/secret",
        "javascript:alert(1)",
        "https://user:pass@example.com/api",
        "https://example.com/ok\r\nX-Injected: 1",
    ] {
        assert!(
            validate_outbound_url(blocked, false).is_err(),
            "validador SSRF estrito deveria rejeitar: {blocked}"
        );
    }

    // URL pública HTTPS válida é aceita.
    assert!(validate_outbound_url("https://custody.arkhe.example/v1", false).is_ok());

    // Construtores reais de clientes HTTP rejeitam metadata e esquemas não-HTTP antes de qualquer chamada de rede.
    for always_blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://user:pass@custody.arkhe.example",
    ] {
        assert!(
            HttpCustodyClient::new(always_blocked, "tok", Duration::from_secs(1)).is_err(),
            "HttpCustodyClient::new deveria rejeitar {always_blocked}"
        );
        assert!(
            AzureOpenAiProvider::new(always_blocked, "gpt-4o", "2024-10-21", "key").is_err(),
            "AzureOpenAiProvider::new deveria rejeitar {always_blocked}"
        );
        assert!(
            KeycloakAuth::connect(always_blocked, "realm", "aud")
                .await
                .is_err(),
            "KeycloakAuth::connect deveria rejeitar {always_blocked}"
        );
    }
}

#[tokio::test]
async fn dast_http_input_validation_blocks_traversal_injection_and_crlf_without_stack_traces() {
    let (base_url, issuer) = spawn_real_http_server().await;
    let client = reqwest::Client::new();
    let token = sign(&claims(&issuer));

    // Path traversal, SQLi, command/template injection e CRLF em receipt_id são rejeitados com 400 (ou 404 na normalização HTTP).
    for malicious_id in [
        "..%2F..%2Fetc%2Fpasswd",
        "rcpt..traversal",
        "rcpt'%20OR%20'1'='1;--",
        "rcpt$(id)",
        "rcpt%7B%7B7*7%7D%7D",
        "rcpt%0d%0aX-Injected:1",
    ] {
        for prefix in ["/v1/ask/receipts/", "/v1/proofs/"] {
            let resp = client
                .get(format!("{base_url}{prefix}{malicious_id}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    resp.status(),
                    reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::NOT_FOUND
                ),
                "payload {prefix}{malicious_id} deveria retornar 400/404, obteve {}",
                resp.status()
            );
            assert!(
                resp.headers().get("x-injected").is_none(),
                "CRLF não pode injetar header na resposta"
            );
            let body = resp.text().await.unwrap();
            assert!(
                !body.contains("panicked at")
                    && !body.contains("stack backtrace")
                    && !body.contains("src/lib.rs"),
                "resposta não deve vazar stack trace: {body}"
            );
        }
    }

    // Query com NUL, CRLF ou tamanho acima do limite é rejeitada com 400 sem vazar stack trace
    // tanto em POST /v1/ask quanto em POST /v1/ask/stream.
    for endpoint in ["/v1/ask", "/v1/ask/stream"] {
        for malicious_query in [
            "hello\r\nX-Injected: true".to_string(),
            "hello\0world".to_string(),
            "a".repeat(arkhe_ask::MAX_ASK_QUERY_BYTES + 1),
        ] {
            let resp = client
                .post(format!("{base_url}{endpoint}"))
                .bearer_auth(&token)
                .json(&json!({"query": malicious_query}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "endpoint {endpoint} deveria rejeitar query maliciosa com 400"
            );
            let body = resp.text().await.unwrap();
            assert!(!body.contains("panicked at") && !body.contains("src/"));
        }

        // JSON malformado retorna 400 sem vazar stack trace.
        let resp = client
            .post(format!("{base_url}{endpoint}"))
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body("{malformed-json")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{endpoint} deveria rejeitar JSON malformado com 400"
        );
        let body = resp.text().await.unwrap();
        assert!(!body.contains("panicked at") && !body.contains("backtrace"));
    }
}

#[tokio::test]
async fn dast_http_security_headers_enforced_on_success_and_error_responses() {
    let (base_url, issuer) = spawn_real_http_server().await;
    let client = reqwest::Client::new();
    let token = sign(&claims(&issuer));

    let responses = vec![
        (
            "healthz-200",
            client
                .get(format!("{base_url}/healthz"))
                .send()
                .await
                .unwrap(),
            reqwest::StatusCode::OK,
        ),
        (
            "ask-200",
            client
                .post(format!("{base_url}/v1/ask"))
                .bearer_auth(&token)
                .json(&json!({"query": "evidence"}))
                .send()
                .await
                .unwrap(),
            reqwest::StatusCode::OK,
        ),
        (
            "ask-401",
            client
                .post(format!("{base_url}/v1/ask"))
                .json(&json!({"query": "evidence"}))
                .send()
                .await
                .unwrap(),
            reqwest::StatusCode::UNAUTHORIZED,
        ),
        (
            "receipt-400",
            client
                .get(format!("{base_url}/v1/ask/receipts/rcpt..bad"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap(),
            reqwest::StatusCode::BAD_REQUEST,
        ),
        (
            "not-found-404",
            client
                .get(format!("{base_url}/v1/nao-existe"))
                .send()
                .await
                .unwrap(),
            reqwest::StatusCode::NOT_FOUND,
        ),
    ];

    for (label, resp, expected_status) in responses {
        assert_eq!(
            resp.status(),
            expected_status,
            "status inesperado em {label}"
        );
        let h = resp.headers();
        assert_eq!(
            h.get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "X-Content-Type-Options ausente em {label}"
        );
        assert_eq!(
            h.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY"),
            "X-Frame-Options ausente em {label}"
        );
        assert_eq!(
            h.get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "Referrer-Policy ausente em {label}"
        );
        let csp = h
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"),
            "Content-Security-Policy fraca/ausente em {label}: {csp}"
        );
        assert_eq!(
            h.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "Cache-Control: no-store ausente em {label}"
        );
    }
}

#[tokio::test]
async fn egress_resolver_blocks_private_dns_and_redirects() {
    use arkhe_ask::{
        build_egress_client,
        custody::{HttpOtsCalendarClient, OtsCalendarClient},
        custody_client::{CustodyClient, HttpCustodyClient},
        providers::invariant::ReqwestCrossEncoderTransport,
        SafeEgressResolver,
    };
    use arkhe_rag::retrieval::{CrossEncoderRequest, CrossEncoderTransport};
    use axum::{
        http::header,
        response::IntoResponse,
        routing::{get, post},
        Router,
    };
    use reqwest::dns::Resolve;
    use std::net::SocketAddr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    // 1. SafeEgressResolver bloqueia nomes de metadata, localhost (em modo estrito) e IPs privados/rebinding.
    let strict_resolver = SafeEgressResolver::new(false);
    assert!(
        strict_resolver
            .resolve("localhost".parse().unwrap())
            .await
            .is_err(),
        "SafeEgressResolver estrito deve rejeitar resolução DNS de localhost"
    );
    assert!(
        SafeEgressResolver::new(true)
            .resolve("metadata.google.internal".parse().unwrap())
            .await
            .is_err(),
        "SafeEgressResolver deve rejeitar metadata.google.internal mesmo com allow_loopback=true"
    );

    for blocked_ip in [
        "127.0.0.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "192.168.1.1:80",
        "100.64.0.1:80",
        "169.254.169.254:80",
        "[::1]:80",
        "[fe80::1]:80",
        "[fd00:ec2::254]:80",
    ] {
        let addr: SocketAddr = blocked_ip.parse().unwrap();
        assert!(
            strict_resolver.validate_addrs(vec![addr]).is_err(),
            "SafeEgressResolver estrito deveria rejeitar {blocked_ip}"
        );
    }
    assert!(
        strict_resolver.validate_addrs(vec![]).is_err(),
        "lista DNS vazia deve falhar fechado"
    );
    // DNS rebinding misto (1 IP público + 1 IP metadata) deve falhar fechado.
    assert!(
        strict_resolver
            .validate_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "169.254.169.254:80".parse().unwrap(),
            ])
            .is_err(),
        "resposta DNS mista contendo IP metadata deve falhar fechado"
    );
    assert!(strict_resolver
        .validate_addrs(vec!["93.184.216.34:443".parse().unwrap()])
        .is_ok());

    // 2. Servidor HTTP real local com rotas de redirecionamento e alvo sensível.
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&direct_hits);
    let sh_get = Arc::clone(&secret_hits);
    let sh_post = Arc::clone(&secret_hits);

    let redirect_302 =
        || async { (StatusCode::FOUND, [(header::LOCATION, "/secret")]).into_response() };

    let app = Router::new()
        .route(
            "/ok",
            get(move || {
                let dh = Arc::clone(&dh);
                async move {
                    dh.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "ok")
                }
            }),
        )
        .route("/redirect", get(redirect_302).post(redirect_302))
        .route("/digest", post(redirect_302))
        .route("/v1/custody/proofs/r1", get(redirect_302))
        .route(
            "/realms/test/.well-known/openid-configuration",
            get(redirect_302),
        )
        .route(
            "/secret",
            get(move || {
                let sh = Arc::clone(&sh_get);
                async move {
                    sh.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "secret-leaked")
                }
            })
            .post(move || {
                let sh = Arc::clone(&sh_post);
                async move {
                    sh.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "secret-leaked")
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 3. Cliente estrito bloqueia `http://localhost:<port>/ok` via SafeEgressResolver antes de conectar.
    let strict_client = build_egress_client(Duration::from_secs(2), false, None).unwrap();
    let dns_res = strict_client
        .get(format!("http://localhost:{port}/ok"))
        .send()
        .await;
    assert!(
        dns_res.is_err(),
        "build_egress_client estrito deve bloquear localhost no resolvedor DNS"
    );
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        0,
        "nenhuma requisição deve atingir o servidor local quando o resolvedor DNS bloqueia"
    );

    // 4. Cliente com Policy::none() NÃO segue redirecionamento 302 para /secret.
    let local_client = build_egress_client(Duration::from_secs(2), true, None).unwrap();
    let redirect_resp = local_client
        .get(format!("{base}/redirect"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        redirect_resp.status(),
        reqwest::StatusCode::FOUND,
        "build_egress_client deve aplicar Policy::none() e não seguir 302"
    );
    assert_eq!(
        secret_hits.load(Ordering::SeqCst),
        0,
        "Policy::none() deve impedir o acesso a /secret via redirect"
    );

    // 5. Consumidores reais rejeitam URLs de metadata e não seguem redirecionamentos.
    assert!(
        HttpOtsCalendarClient::new_with_policy(vec!["http://169.254.169.254".into()], true)
            .is_err(),
        "HttpOtsCalendarClient deve rejeitar IP metadata"
    );
    let ots = HttpOtsCalendarClient::new_with_policy(vec![base.clone()], true).unwrap();
    assert!(ots.submit_digest(&[0u8; 32]).await.is_err());
    assert!(ots
        .upgrade_commitment("http://169.254.169.254", &[1, 2, 3])
        .await
        .is_err());

    let custody_client = HttpCustodyClient::new(&base, "tok", Duration::from_secs(2)).unwrap();
    assert!(custody_client.get_proof("tenant-a", "r1").await.is_err());

    let ce_req = CrossEncoderRequest {
        query: "evidencia".into(),
        documents: vec![],
    };
    assert!(
        ReqwestCrossEncoderTransport::new_with_policy(
            "http://169.254.169.254/latest/meta-data/",
            Duration::from_secs(2),
            None,
            true,
        )
        .is_err(),
        "ReqwestCrossEncoderTransport deve rejeitar URL metadata"
    );
    let redirect_ce = ReqwestCrossEncoderTransport::new_with_policy(
        format!("{base}/redirect"),
        Duration::from_secs(2),
        None,
        true,
    )
    .unwrap();
    let redirect_ce_res = tokio::task::spawn_blocking(move || redirect_ce.score(&ce_req))
        .await
        .expect("spawn_blocking do cross-encoder não deve entrar em pânico");
    assert!(
        redirect_ce_res.is_err(),
        "ReqwestCrossEncoderTransport não deve seguir redirect 302"
    );

    assert!(
        KeycloakAuth::connect(&base, "test", "arkhe-ask")
            .await
            .is_err(),
        "KeycloakAuth::connect deve rejeitar redirect 302 na descoberta OIDC"
    );

    assert_eq!(
        secret_hits.load(Ordering::SeqCst),
        0,
        "nenhum consumidor deve seguir redirecionamento para /secret"
    );
}

static SSRF_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvRestore {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvRestore {
    fn capture(keys: &[&'static str]) -> Self {
        let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        Self { saved }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (key, val) in &self.saved {
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[tokio::test]
async fn reranker_from_env_rejects_metadata_and_plaintext_non_loopback_urls() {
    use arkhe_ask::providers::invariant::{
        async_reranker_from_env, reranker_from_env, ReqwestCrossEncoderTransport,
    };
    use std::time::Duration;

    let _lock = SSRF_ENV_LOCK.lock().await;
    let _restore = EnvRestore::capture(&[
        "ARKHE_RERANKER",
        "ARKHE_RERANKER_URL",
        "ARKHE_RERANKER_TOKEN",
        "ARKHE_ALLOW_LOOPBACK_UPSTREAMS",
    ]);

    std::env::remove_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS");
    std::env::set_var("ARKHE_RERANKER", "http-fail-closed");
    std::env::set_var("ARKHE_RERANKER_TOKEN", "secret-reranker-token");

    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://reranker.example.com/score",
        "http://127.0.0.1:8080/score",
    ] {
        std::env::set_var("ARKHE_RERANKER_URL", blocked);
        assert!(
            reranker_from_env().is_err(),
            "reranker_from_env deveria rejeitar URL insegura: {blocked}"
        );
        assert!(
            async_reranker_from_env().is_err(),
            "async_reranker_from_env deveria rejeitar URL insegura: {blocked}"
        );
        assert!(
            ReqwestCrossEncoderTransport::new(
                blocked,
                Duration::from_secs(1),
                Some("secret-reranker-token".into()),
            )
            .is_err(),
            "ReqwestCrossEncoderTransport::new deveria rejeitar URL insegura: {blocked}"
        );
    }

    // Mesmo com ARKHE_ALLOW_LOOPBACK_UPSTREAMS=1, metadata e HTTP em texto claro não-loopback continuam bloqueados.
    std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", "1");
    for always_blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://reranker.example.com/score",
    ] {
        std::env::set_var("ARKHE_RERANKER_URL", always_blocked);
        assert!(
            reranker_from_env().is_err(),
            "reranker_from_env deveria rejeitar mesmo com loopback habilitado: {always_blocked}"
        );
        assert!(
            async_reranker_from_env().is_err(),
            "async_reranker_from_env deveria rejeitar mesmo com loopback habilitado: {always_blocked}"
        );
    }

    // URL HTTPS pública válida é aceita.
    std::env::remove_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS");
    std::env::set_var("ARKHE_RERANKER_URL", "https://reranker.example.com/score");
    assert!(
        reranker_from_env().is_ok(),
        "reranker_from_env deveria aceitar URL HTTPS pública válida"
    );
    assert!(
        async_reranker_from_env().is_ok(),
        "async_reranker_from_env deveria aceitar URL HTTPS pública válida"
    );
}

#[tokio::test]
async fn reranker_and_ots_clients_reject_http_3xx_redirects() {
    use arkhe_ask::{
        custody::{HttpOtsCalendarClient, OtsCalendarClient},
        providers::invariant::ReqwestCrossEncoderTransport,
    };
    use arkhe_rag::retrieval::{CrossEncoderDocument, CrossEncoderRequest, CrossEncoderTransport};
    use axum::{http::header, routing::post};
    use std::time::Duration;

    let redirect_app = Router::new()
        .route(
            "/score",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                )
            }),
        )
        .route(
            "/digest",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                )
            }),
        )
        .route(
            "/timestamp/{commitment}",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, redirect_app).await.unwrap();
    });

    let (reranker_err, ots_submit_err, ots_upgrade_err) = {
        let _lock = SSRF_ENV_LOCK.lock().await;
        let _restore = EnvRestore::capture(&["ARKHE_ALLOW_LOOPBACK_UPSTREAMS"]);
        std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", "1");

        let transport = ReqwestCrossEncoderTransport::new(
            format!("{base_url}/score"),
            Duration::from_secs(2),
            Some("secret-reranker-token".into()),
        )
        .expect("loopback explicitamente permitido deve construir transporte");
        let req = CrossEncoderRequest {
            query: "melbourne".into(),
            documents: vec![CrossEncoderDocument {
                id: "doc-1".into(),
                text: "Melbourne is in Victoria.".into(),
            }],
        };
        let reranker_err = tokio::task::spawn_blocking(move || transport.score(&req))
            .await
            .expect("spawn_blocking do cross-encoder não deve entrar em pânico")
            .expect_err("redirecionamento 302 do cross-encoder deve ser rejeitado");

        let ots_client = HttpOtsCalendarClient::new(vec![base_url.clone()])
            .expect("loopback explicitamente permitido deve construir cliente OTS");
        let digest = [0x42u8; 32];
        let ots_submit_err = ots_client
            .submit_digest(&digest)
            .await
            .expect_err("redirecionamento 302 do calendário OTS em /digest deve ser rejeitado");
        let ots_upgrade_err = ots_client
            .upgrade_commitment(&base_url, &digest)
            .await
            .expect_err("redirecionamento 302 do calendário OTS em /timestamp deve ser rejeitado");

        (reranker_err, ots_submit_err, ots_upgrade_err)
    };

    assert!(
        reranker_err.contains("302"),
        "esperado erro de status HTTP 302 sem seguir redirect (Policy::none), obtido: {reranker_err}"
    );
    assert!(
        ots_submit_err.contains("302"),
        "esperado erro de status HTTP 302 em submit_digest sem seguir redirect (Policy::none), obtido: {ots_submit_err}"
    );
    assert!(
        ots_upgrade_err.contains("302"),
        "esperado erro de status HTTP 302 em upgrade_commitment sem seguir redirect (Policy::none), obtido: {ots_upgrade_err}"
    );
}

#[tokio::test]
async fn ots_calendar_client_rejects_link_local_metadata_url() {
    use arkhe_ask::custody::HttpOtsCalendarClient;

    let _lock = SSRF_ENV_LOCK.lock().await;
    let _restore = EnvRestore::capture(&["ARKHE_ALLOW_LOOPBACK_UPSTREAMS"]);
    std::env::remove_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS");

    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fe80::1]/",
        "http://calendar.example.com",
    ] {
        assert!(
            HttpOtsCalendarClient::new(vec![blocked.to_string()]).is_err(),
            "HttpOtsCalendarClient::new deveria rejeitar URL bloqueada por SSRF: {blocked}"
        );
    }

    assert!(
        HttpOtsCalendarClient::new(vec!["https://a.pool.opentimestamps.org".to_string()]).is_ok(),
        "HttpOtsCalendarClient::new deveria aceitar URL HTTPS pública de calendário OTS"
    );
}
