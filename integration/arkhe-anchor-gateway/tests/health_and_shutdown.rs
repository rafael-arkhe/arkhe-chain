use arkhe_anchor_gateway::{
    build_health_registry, router_with_health, AnchorGateway, BitcoinRpcQuorum, GatewayAuth,
    HttpRfc3161TsaProvider, HttpWitnessSigner, RpcQuorumConfig, TimestampProvider,
    WitnessQuorumCollector, WitnessSignRequest, WitnessSigner, MAX_WITNESS_RESPONSE_BYTES,
};
use arkhe_verify_core::anchor_attestation::{AnchorTrustPolicy, AnchorWitnessSignature};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, head};
use axum::{Json, Router};
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;
use tracing::Instrument;

async fn spawn_mock_server(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[tokio::test]
async fn anchor_gateway_healthz_and_readyz_reflect_upstreams_and_draining() {
    let (tsa_url, tsa_handle) =
        spawn_mock_server(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;
    let (w1_url, w1_handle) =
        spawn_mock_server(Router::new().route("/sign", head(|| async { StatusCode::OK }))).await;
    let (w2_url, w2_handle) =
        spawn_mock_server(Router::new().route("/sign", head(|| async { StatusCode::OK }))).await;
    let (btc1_url, btc1_handle) =
        spawn_mock_server(Router::new().route("/", head(|| async { StatusCode::OK }))).await;
    let (btc2_url, btc2_handle) =
        spawn_mock_server(Router::new().route("/", head(|| async { StatusCode::OK }))).await;

    let gateway = Arc::new(AnchorGateway {
        bitcoin_rpc: Some(BitcoinRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: vec![btc1_url, btc2_url],
                min_agreement: 2,
                timeout_ms: 1_000,
            },
        }),
        ethereum_rpc: None,
        solana_rpc: None,
        timestamp_provider: Arc::new(HttpRfc3161TsaProvider {
            tsa_id: "test-tsa".into(),
            endpoint: format!("{tsa_url}/tsa"),
            pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
            timeout_ms: 1_000,
        }),
        witness_collector: WitnessQuorumCollector {
            signers: vec![
                Arc::new(
                    HttpWitnessSigner::new(format!("{w1_url}/sign"), "w-token", 1_000)
                        .expect("HttpWitnessSigner 1 válido"),
                ) as Arc<dyn WitnessSigner>,
                Arc::new(
                    HttpWitnessSigner::new(format!("{w2_url}/sign"), "w-token", 1_000)
                        .expect("HttpWitnessSigner 2 válido"),
                ) as Arc<dyn WitnessSigner>,
            ],
        },
        trust_policy: AnchorTrustPolicy {
            witness_public_keys: vec![[1u8; 32], [2u8; 32]],
            witness_threshold: 2,
            pinned_tsa_root_certs_der_hex: vec!["30030101ff".into()],
            allow_rekor: false,
        },
    });

    let draining = Arc::new(AtomicBool::new(false));
    let registry = build_health_registry(Arc::clone(&gateway), Arc::clone(&draining));
    let app = router_with_health(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["gw-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
        registry,
    );

    // 1. All dependencies healthy -> /healthz 200 and /readyz 200.
    let resp = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["ready"], true);
    assert_eq!(payload["components"]["tsa"], "ready");
    assert_eq!(payload["components"]["witness_quorum"], "ready");
    assert_eq!(payload["components"]["bitcoin_rpc_quorum"], "ready");
    assert_eq!(payload["components"]["draining"], "ready");

    // 2. Break Bitcoin RPC quorum (1 of 2 down) -> /readyz returns 503.
    btc2_handle.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let started = Instant::now();
    let resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["ready"], false);
    assert_eq!(payload["components"]["bitcoin_rpc_quorum"], "unavailable");
    assert_eq!(payload["components"]["witness_quorum"], "ready");
    assert_eq!(payload["components"]["tsa"], "ready");

    // 3. Break witness quorum & TSA + flip draining -> all marked unavailable, /healthz still 200.
    w2_handle.abort();
    tsa_handle.abort();
    draining.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let resp = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["components"]["tsa"], "unavailable");
    assert_eq!(payload["components"]["witness_quorum"], "unavailable");
    assert_eq!(payload["components"]["draining"], "unavailable");

    w1_handle.abort();
    btc1_handle.abort();

    // 4. Casos negativos de segurança HTTP do HttpWitnessSigner:
    //    URL inválida/metadados, bloqueio de HTTP 302 sem vazar Authorization e corpo > 2 MiB.
    let sample_req = arkhe_anchor_gateway::WitnessSignRequest {
        domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
        object_digest_hex: hex::encode([0xabu8; 32]),
    };

    for forbidden_endpoint in [
        "not-a-url",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/sign",
        "https://[fe80::1]/sign",
        "https://metadata.google.internal/sign",
        "https://user:pass@witness.example/sign",
        "http://witness.example/sign",
    ] {
        assert!(
            HttpWitnessSigner::new(forbidden_endpoint, "secret-witness-token", 1_000).is_err(),
            "HttpWitnessSigner::new deve rejeitar endpoint proibido: {forbidden_endpoint}"
        );
    }

    // Bloqueio de HTTP 302 sem vazar cabeçalho Authorization da testemunha.
    let leaked_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let leaked_auth: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let (leak_url, leak_handle) = spawn_mock_server(
        Router::new().route(
            "/leak",
            axum::routing::post({
                let leaked_hits = Arc::clone(&leaked_hits);
                let leaked_auth = Arc::clone(&leaked_auth);
                move |headers: axum::http::HeaderMap| async move {
                    leaked_hits.fetch_add(1, Ordering::SeqCst);
                    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
                        *leaked_auth.lock().unwrap() = auth.to_str().ok().map(str::to_string);
                    }
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        format!(
                            "{{\"public_key_hex\":\"{}\",\"signature_hex\":\"{}\"}}",
                            hex::encode([1u8; 32]),
                            hex::encode([2u8; 64])
                        ),
                    )
                }
            })
            .get({
                let leaked_hits = Arc::clone(&leaked_hits);
                let leaked_auth = Arc::clone(&leaked_auth);
                move |headers: axum::http::HeaderMap| async move {
                    leaked_hits.fetch_add(1, Ordering::SeqCst);
                    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
                        *leaked_auth.lock().unwrap() = auth.to_str().ok().map(str::to_string);
                    }
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        format!(
                            "{{\"public_key_hex\":\"{}\",\"signature_hex\":\"{}\"}}",
                            hex::encode([1u8; 32]),
                            hex::encode([2u8; 64])
                        ),
                    )
                }
            })
            .head({
                let leaked_hits = Arc::clone(&leaked_hits);
                let leaked_auth = Arc::clone(&leaked_auth);
                move |headers: axum::http::HeaderMap| async move {
                    leaked_hits.fetch_add(1, Ordering::SeqCst);
                    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
                        *leaked_auth.lock().unwrap() = auth.to_str().ok().map(str::to_string);
                    }
                    StatusCode::OK
                }
            }),
        ),
    )
    .await;

    let redirect_target = format!("{leak_url}/leak");
    let (redirect_url, redirect_handle) = spawn_mock_server(
        Router::new().route(
            "/sign",
            axum::routing::post({
                let target = redirect_target.clone();
                move || async move { (StatusCode::FOUND, [(axum::http::header::LOCATION, target)]) }
            })
            .head({
                let target = redirect_target.clone();
                move || async move { (StatusCode::FOUND, [(axum::http::header::LOCATION, target)]) }
            }),
        ),
    )
    .await;

    let redirect_signer = HttpWitnessSigner::new(
        format!("{redirect_url}/sign"),
        "secret-witness-token",
        1_000,
    )
    .expect("HttpWitnessSigner redirect válido");
    assert!(
        redirect_signer.cosign(&sample_req).await.is_err(),
        "HttpWitnessSigner::cosign deve rejeitar HTTP 302"
    );
    assert!(
        !redirect_signer.health_check().await,
        "HttpWitnessSigner::health_check deve rejeitar HTTP 302"
    );
    assert_eq!(
        leaked_hits.load(Ordering::SeqCst),
        0,
        "HttpWitnessSigner não pode seguir redirecionamento HTTP 302"
    );
    assert!(
        leaked_auth.lock().unwrap().is_none(),
        "cabeçalho Authorization da testemunha não pode vazar via redirecionamento"
    );

    // Rejeição de resposta > 2 MiB em cosign.
    let oversized_witness_json = format!(
        "{{\"public_key_hex\":\"{}\",\"signature_hex\":\"{}\",\"pad\":\"{}\"}}",
        hex::encode([1u8; 32]),
        hex::encode([2u8; 64]),
        "z".repeat(arkhe_anchor_gateway::witness::MAX_WITNESS_RESPONSE_BYTES + 1024)
    );
    let (huge_url, huge_handle) = spawn_mock_server(Router::new().route(
        "/sign",
        axum::routing::post(move || async move {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                oversized_witness_json.clone(),
            )
        }),
    ))
    .await;

    let huge_signer =
        HttpWitnessSigner::new(format!("{huge_url}/sign"), "secret-witness-token", 1_000)
            .expect("HttpWitnessSigner huge válido");
    assert!(
        huge_signer.cosign(&sample_req).await.is_err(),
        "HttpWitnessSigner::cosign deve rejeitar resposta acima de 2 MiB"
    );

    // 5. Casos negativos de segurança HTTP para RpcQuorumConfig (RPC) e HttpRfc3161TsaProvider (TSA):
    //    rejeição anti-SSRF, bloqueio de HTTP 302 (Policy::none()) e teto de 2 MiB de witness.rs.
    for forbidden_endpoint in [
        "not-a-url",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/rpc",
        "https://[fe80::1]/rpc",
        "https://metadata.google.internal/rpc",
        "https://user:pass@rpc.example/",
        "http://rpc.example/",
    ] {
        let rpc_cfg = RpcQuorumConfig {
            endpoints: vec![forbidden_endpoint.to_string()],
            min_agreement: 1,
            timeout_ms: 1_000,
        };
        assert!(
            rpc_cfg.validate().is_err(),
            "RpcQuorumConfig::validate deve rejeitar endpoint proibido: {forbidden_endpoint}"
        );
        assert!(
            !rpc_cfg.health_check().await,
            "RpcQuorumConfig::health_check deve falhar fechado para endpoint proibido: {forbidden_endpoint}"
        );

        let tsa = HttpRfc3161TsaProvider {
            tsa_id: "forbidden-tsa".into(),
            endpoint: forbidden_endpoint.to_string(),
            pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
            timeout_ms: 1_000,
        };
        let tsa_err = tsa
            .timestamp(&[0xabu8; 32])
            .await
            .expect_err("HttpRfc3161TsaProvider::timestamp deve rejeitar endpoint proibido");
        assert!(
            tsa_err.to_string().contains("anti-SSRF")
                || tsa_err.to_string().contains("userinfo")
                || tsa_err.to_string().contains("loopback")
                || tsa_err.to_string().contains("inválido"),
            "erro anti-SSRF/validação esperado na TSA para {forbidden_endpoint}, obtido: {tsa_err}"
        );
        assert!(
            !tsa.health_check().await,
            "HttpRfc3161TsaProvider::health_check deve falhar fechado para endpoint proibido: {forbidden_endpoint}"
        );
    }

    // Bloqueio de HTTP 302 em RPC e TSA sem atingir o destino do redirecionamento.
    let rpc_redirect_cfg = RpcQuorumConfig {
        endpoints: vec![format!("{redirect_url}/sign")],
        min_agreement: 1,
        timeout_ms: 1_000,
    };
    assert!(
        !rpc_redirect_cfg.health_check().await,
        "RpcQuorumConfig::health_check deve falhar fechado em HTTP 302"
    );
    assert!(
        !rpc_redirect_cfg
            .check_quorum_readiness("getblockcount")
            .await,
        "RpcQuorumConfig::check_quorum_readiness deve falhar fechado em HTTP 302"
    );

    let tsa_redirect = HttpRfc3161TsaProvider {
        tsa_id: "redirect-tsa".into(),
        endpoint: format!("{redirect_url}/sign"),
        pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
        timeout_ms: 1_000,
    };
    assert!(
        !tsa_redirect.health_check().await,
        "HttpRfc3161TsaProvider::health_check deve falhar fechado em HTTP 302"
    );
    let redirect_tsa_err = tsa_redirect
        .timestamp(&[0xabu8; 32])
        .await
        .expect_err("HttpRfc3161TsaProvider::timestamp deve falhar fechado em HTTP 302");
    assert!(
        redirect_tsa_err.to_string().contains("302"),
        "erro HTTP 302 esperado na TSA, obtido: {redirect_tsa_err}"
    );
    assert_eq!(
        leaked_hits.load(Ordering::SeqCst),
        0,
        "RPC e TSA não podem seguir redirecionamento HTTP 302"
    );

    // Rejeição de resposta > 2 MiB em RPC e TSA.
    let oversized_rpc_json = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":42,"pad":"{}"}}"#,
        "r".repeat(MAX_WITNESS_RESPONSE_BYTES + 1024)
    );
    let oversized_tsa_bytes = vec![0x30u8; MAX_WITNESS_RESPONSE_BYTES + 1024];
    let (oversized_egress_url, oversized_egress_handle) = spawn_mock_server(
        Router::new()
            .route(
                "/rpc",
                axum::routing::post({
                    let body = oversized_rpc_json.clone();
                    move || async move {
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            body.clone(),
                        )
                    }
                }),
            )
            .route(
                "/tsa",
                axum::routing::post({
                    let body = oversized_tsa_bytes.clone();
                    move || async move {
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/timestamp-reply",
                            )],
                            body.clone(),
                        )
                    }
                }),
            ),
    )
    .await;

    let oversized_rpc = RpcQuorumConfig {
        endpoints: vec![format!("{oversized_egress_url}/rpc")],
        min_agreement: 1,
        timeout_ms: 2_000,
    };
    assert!(
        !oversized_rpc.check_quorum_readiness("getblockcount").await,
        "RpcQuorumConfig deve rejeitar resposta JSON-RPC acima de 2 MiB"
    );

    let oversized_tsa = HttpRfc3161TsaProvider {
        tsa_id: "oversized-tsa".into(),
        endpoint: format!("{oversized_egress_url}/tsa"),
        pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
        timeout_ms: 2_000,
    };
    let oversized_tsa_err = oversized_tsa
        .timestamp(&[0xabu8; 32])
        .await
        .expect_err("HttpRfc3161TsaProvider::timestamp deve rejeitar resposta acima de 2 MiB");
    assert!(
        oversized_tsa_err.to_string().contains("2 MiB")
            || oversized_tsa_err.to_string().contains("limite"),
        "erro de limite de 2 MiB esperado na TSA, obtido: {oversized_tsa_err}"
    );

    redirect_handle.abort();
    leak_handle.abort();
    huge_handle.abort();
    oversized_egress_handle.abort();
}

#[tokio::test]
async fn anchor_gateway_graceful_shutdown_drains_inflight_request() {
    let (tx, rx) = oneshot::channel::<()>();
    let draining = Arc::new(AtomicBool::new(false));
    let draining_signal = Arc::clone(&draining);

    let app = Router::new().route(
        "/slow-anchor",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            StatusCode::OK
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
                draining_signal.store(true, Ordering::SeqCst);
            })
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    let req_task = tokio::spawn(async move {
        client
            .get(format!("http://{addr}/slow-anchor"))
            .send()
            .await
            .unwrap()
            .status()
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = tx.send(());

    assert_eq!(req_task.await.unwrap(), StatusCode::OK);
    server_task.await.unwrap();
    assert!(draining.load(Ordering::SeqCst));
}

#[tokio::test]
async fn anchor_gateway_router_exposes_prometheus_metrics_and_accepts_w3c_traceparent() {
    let (tsa_url, tsa_handle) =
        spawn_mock_server(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;
    let gateway = Arc::new(AnchorGateway {
        bitcoin_rpc: None,
        ethereum_rpc: None,
        solana_rpc: None,
        timestamp_provider: Arc::new(HttpRfc3161TsaProvider {
            tsa_id: "test-tsa".into(),
            endpoint: format!("{tsa_url}/tsa"),
            pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
            timeout_ms: 1_000,
        }),
        witness_collector: WitnessQuorumCollector { signers: vec![] },
        trust_policy: AnchorTrustPolicy {
            witness_public_keys: vec![],
            witness_threshold: 0,
            pinned_tsa_root_certs_der_hex: vec!["30030101ff".into()],
            allow_rekor: false,
        },
    });

    let registry = build_health_registry(Arc::clone(&gateway), Arc::new(AtomicBool::new(false)));
    let app = router_with_health(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["gw-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
        registry,
    );

    let health_resp = app
        .clone()
        .oneshot(
            Request::get("/healthz")
                .header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    let metrics_resp = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("http_requests_total"));
    assert!(body.contains("http_request_duration_seconds_bucket"));
    assert!(body.contains("service=\"arkhe-anchor-gateway\""));
    assert!(body.contains("path=\"/healthz\""));

    tsa_handle.abort();
}

async fn ensure_telemetry_init() {
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-anchor-gateway-witness-test", "info").await;
        })
        .await;
}

#[tokio::test]
async fn http_witness_signer_propagates_w3c_traceparent_on_cosign_and_health_check() {
    ensure_telemetry_init().await;

    type ObservedWitnessTraceHeaders =
        Arc<Mutex<Vec<(&'static str, Option<String>, Option<String>)>>>;
    let observed: ObservedWitnessTraceHeaders = Arc::new(Mutex::new(Vec::new()));
    let observed_head = Arc::clone(&observed);
    let observed_post = Arc::clone(&observed);

    let router = Router::new().route(
        "/sign",
        head(move |headers: HeaderMap| {
            let observed = Arc::clone(&observed_head);
            async move {
                let tp = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let ts = headers
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                observed.lock().unwrap().push(("HEAD", tp, ts));
                StatusCode::OK
            }
        })
        .post(move |headers: HeaderMap| {
            let observed = Arc::clone(&observed_post);
            async move {
                let tp = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let ts = headers
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                observed.lock().unwrap().push(("POST", tp, ts));
                Json(AnchorWitnessSignature {
                    public_key_hex: "11".repeat(32),
                    signature_hex: "22".repeat(64),
                })
            }
        }),
    );

    let (witness_url, witness_handle) = spawn_mock_server(router).await;
    let signer = HttpWitnessSigner::new(format!("{witness_url}/sign"), "w-token", 1_000)
        .expect("HttpWitnessSigner loopback válido");

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    incoming_trace.insert("tracestate".to_string(), "arkhe=witness".to_string());

    let health_span = tracing::info_span!("test.http_witness_signer.health_check");
    arkhe_telemetry::restore_parent(&health_span, &incoming_trace);
    assert!(
        signer.health_check().instrument(health_span).await,
        "HttpWitnessSigner::health_check deve retornar true"
    );

    let cosign_span = tracing::info_span!("test.http_witness_signer.cosign");
    arkhe_telemetry::restore_parent(&cosign_span, &incoming_trace);
    let sig = signer
        .cosign(&WitnessSignRequest {
            domain_hex: "aa".repeat(8),
            object_digest_hex: "bb".repeat(32),
        })
        .instrument(cosign_span)
        .await
        .expect("HttpWitnessSigner::cosign deve suceder");
    assert_eq!(sig.public_key_hex, "11".repeat(32));

    {
        let recorded = observed.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "servidor mock de testemunha deve receber HEAD e POST"
        );
        for (method, tp, ts) in recorded.iter() {
            let received_tp = tp.as_deref().unwrap_or_else(|| {
                panic!("HttpWitnessSigner ({method}) deve propagar cabeçalho W3C traceparent")
            });
            let parts: Vec<&str> = received_tp.split('-').collect();
            assert_eq!(
                parts.len(),
                4,
                "traceparent W3C em {method} deve ter 4 segmentos, obtido: {received_tp}"
            );
            assert_eq!(parts[0], "00");
            assert_eq!(
                parts[1], parent_trace_id,
                "traceparent em {method} deve preservar o trace_id pai, obtido: {received_tp}"
            );
            assert_eq!(parts[2].len(), 16);
            assert_eq!(parts[3].len(), 2);
            assert_eq!(
                ts.as_deref(),
                Some("arkhe=witness"),
                "HttpWitnessSigner ({method}) deve propagar cabeçalho W3C tracestate"
            );
        }
    }

    witness_handle.abort();
}

#[test]
fn http_witness_signer_rejects_ssrf_and_insecure_endpoints() {
    let forbidden = [
        "",
        "   ",
        "not-a-url",
        "ftp://witness.arkhe.test/sign",
        "http://witness.arkhe.test/sign",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/sign",
        "https://[::ffff:169.254.169.254]/sign",
        "https://[fe80::1]/sign",
        "https://0.0.0.0/sign",
        "https://[::]/sign",
        "https://metadata.google.internal/sign",
        "https://user:pass@witness.arkhe.test/sign",
    ];

    for raw in forbidden {
        assert!(
            HttpWitnessSigner::new(raw, "w-token", 1_000).is_err(),
            "HttpWitnessSigner::new deve rejeitar endpoint inseguro/SSRF: {raw}"
        );
    }

    for allowed in [
        "https://witness-1.arkhe.test/sign",
        "http://127.0.0.1:8443/sign",
        "http://localhost:8443/sign",
    ] {
        let signer = HttpWitnessSigner::new(allowed, "w-token", 1_000)
            .unwrap_or_else(|e| panic!("endpoint válido '{allowed}' deve ser aceito: {e}"));
        assert_eq!(signer.endpoint(), allowed);
    }
}

#[tokio::test]
async fn http_witness_signer_blocks_http_redirects_with_policy_none() {
    use axum::http::header::LOCATION;
    use axum::routing::post;
    use std::sync::atomic::AtomicUsize;

    let secret_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_route = Arc::clone(&secret_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_target = format!("http://{addr}/internal-secret");

    let loc_post = redirect_target.clone();
    let loc_head = redirect_target;
    let router = Router::new()
        .route(
            "/sign",
            post(move || {
                let loc = loc_post.clone();
                async move { (StatusCode::FOUND, [(LOCATION, loc)]) }
            })
            .head(move || {
                let loc = loc_head.clone();
                async move { (StatusCode::FOUND, [(LOCATION, loc)]) }
            }),
        )
        .route(
            "/internal-secret",
            get(move || {
                let hits = Arc::clone(&hits_for_route);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let signer = HttpWitnessSigner::new(format!("http://{addr}/sign"), "w-token", 1_000)
        .expect("HttpWitnessSigner loopback válido");

    let req = WitnessSignRequest {
        domain_hex: "0102".into(),
        object_digest_hex: "aa".repeat(32),
    };
    let err = signer
        .cosign(&req)
        .await
        .expect_err("cosign não pode seguir redirect 302");
    assert!(
        err.to_string().contains("302"),
        "erro esperado com HTTP 302 em cosign, obtido: {err}"
    );
    assert!(
        !signer.health_check().await,
        "health_check deve falhar fechado quando testemunha responde com redirect 302"
    );
    assert_eq!(
        secret_hits.load(Ordering::SeqCst),
        0,
        "Policy::none() deve impedir qualquer acesso ao destino do redirect"
    );

    handle.abort();
}

#[tokio::test]
async fn http_witness_signer_rejects_cosign_response_exceeding_2mib_cap() {
    use axum::routing::post;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Resposta com Content-Length > 2 MiB
    let oversized_json = format!(
        "{{\"public_key_hex\":\"{}\",\"signature_hex\":\"{}\"}}",
        "a".repeat(MAX_WITNESS_RESPONSE_BYTES + 1024),
        "b".repeat(128)
    );
    let body_cl = oversized_json.clone();
    let (cl_url, cl_handle) = spawn_mock_server(Router::new().route(
        "/sign",
        post(move || {
            let body = body_cl.clone();
            async move { (StatusCode::OK, body) }
        }),
    ))
    .await;

    let signer_cl = HttpWitnessSigner::new(format!("{cl_url}/sign"), "w-token", 2_000)
        .expect("HttpWitnessSigner Content-Length válido");
    let req = WitnessSignRequest {
        domain_hex: "0102".into(),
        object_digest_hex: "aa".repeat(32),
    };
    let err_cl = signer_cl
        .cosign(&req)
        .await
        .expect_err("cosign deve rejeitar resposta com Content-Length > 2 MiB");
    assert!(
        err_cl.to_string().contains("2 MiB") || err_cl.to_string().contains("limite"),
        "erro esperado de limite de 2 MiB (Content-Length), obtido: {err_cl}"
    );
    cl_handle.abort();

    // 2. Resposta chunked (sem Content-Length) > 2 MiB
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let chunked_handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            let chunk = vec![b'A'; 64 * 1024];
            let chunk_header = format!("{:x}\r\n", chunk.len());
            // Envia 33 chunks de 64 KiB = 2 MiB + 64 KiB
            for _ in 0..33 {
                if stream.write_all(chunk_header.as_bytes()).await.is_err() {
                    break;
                }
                if stream.write_all(&chunk).await.is_err() {
                    break;
                }
                if stream.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
    });

    let signer_chunked = HttpWitnessSigner::new(
        format!("http://127.0.0.1:{}/sign", addr.port()),
        "w-token",
        2_000,
    )
    .expect("HttpWitnessSigner chunked válido");
    let err_chunked = signer_chunked
        .cosign(&req)
        .await
        .expect_err("cosign deve rejeitar resposta chunked > 2 MiB");
    assert!(
        err_chunked.to_string().contains("2 MiB") || err_chunked.to_string().contains("limite"),
        "erro esperado de limite de 2 MiB (chunked), obtido: {err_chunked}"
    );
    chunked_handle.abort();
}

#[tokio::test]
async fn readyz_propagates_w3c_traceparent_to_rpc_and_witness_probes() {
    use serde_json::json;

    ensure_telemetry_init().await;

    type ObservedProbeHeaders =
        Arc<Mutex<Vec<(&'static str, &'static str, Option<String>, Option<String>)>>>;
    let observed: ObservedProbeHeaders = Arc::new(Mutex::new(Vec::new()));

    let record_headers = |observed: ObservedProbeHeaders,
                          target: &'static str,
                          method: &'static str,
                          headers: HeaderMap| {
        let tp = headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let ts = headers
            .get("tracestate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        observed.lock().unwrap().push((target, method, tp, ts));
    };

    let (tsa_url, tsa_handle) =
        spawn_mock_server(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;

    let obs_w1 = Arc::clone(&observed);
    let (w1_url, w1_handle) = spawn_mock_server(Router::new().route(
        "/sign",
        head(move |headers: HeaderMap| {
            let obs = Arc::clone(&obs_w1);
            async move {
                record_headers(obs, "witness_1", "HEAD", headers);
                StatusCode::OK
            }
        }),
    ))
    .await;

    let obs_w2 = Arc::clone(&observed);
    let (w2_url, w2_handle) = spawn_mock_server(Router::new().route(
        "/sign",
        head(move |headers: HeaderMap| {
            let obs = Arc::clone(&obs_w2);
            async move {
                record_headers(obs, "witness_2", "HEAD", headers);
                StatusCode::OK
            }
        }),
    ))
    .await;

    let obs_rpc1_head = Arc::clone(&observed);
    let obs_rpc1_post = Arc::clone(&observed);
    let (btc1_url, btc1_handle) = spawn_mock_server(
        Router::new().route(
            "/",
            head(move |headers: HeaderMap| {
                let obs = Arc::clone(&obs_rpc1_head);
                async move {
                    record_headers(obs, "btc_rpc_1", "HEAD", headers);
                    StatusCode::OK
                }
            })
            .post(move |headers: HeaderMap| {
                let obs = Arc::clone(&obs_rpc1_post);
                async move {
                    record_headers(obs, "btc_rpc_1", "POST", headers);
                    Json(json!({ "jsonrpc": "2.0", "id": 1, "result": 100 }))
                }
            }),
        ),
    )
    .await;

    let obs_rpc2_head = Arc::clone(&observed);
    let obs_rpc2_post = Arc::clone(&observed);
    let (btc2_url, btc2_handle) = spawn_mock_server(
        Router::new().route(
            "/",
            head(move |headers: HeaderMap| {
                let obs = Arc::clone(&obs_rpc2_head);
                async move {
                    record_headers(obs, "btc_rpc_2", "HEAD", headers);
                    StatusCode::OK
                }
            })
            .post(move |headers: HeaderMap| {
                let obs = Arc::clone(&obs_rpc2_post);
                async move {
                    record_headers(obs, "btc_rpc_2", "POST", headers);
                    Json(json!({ "jsonrpc": "2.0", "id": 1, "result": 100 }))
                }
            }),
        ),
    )
    .await;

    let rpc_cfg = RpcQuorumConfig {
        endpoints: vec![btc1_url, btc2_url],
        min_agreement: 2,
        timeout_ms: 1_000,
    };

    let gateway = Arc::new(AnchorGateway {
        bitcoin_rpc: Some(BitcoinRpcQuorum {
            config: rpc_cfg.clone(),
        }),
        ethereum_rpc: None,
        solana_rpc: None,
        timestamp_provider: Arc::new(HttpRfc3161TsaProvider {
            tsa_id: "test-tsa".into(),
            endpoint: format!("{tsa_url}/tsa"),
            pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
            timeout_ms: 1_000,
        }),
        witness_collector: WitnessQuorumCollector {
            signers: vec![
                Arc::new(
                    HttpWitnessSigner::new(format!("{w1_url}/sign"), "w-token", 1_000)
                        .expect("HttpWitnessSigner 1 válido"),
                ) as Arc<dyn WitnessSigner>,
                Arc::new(
                    HttpWitnessSigner::new(format!("{w2_url}/sign"), "w-token", 1_000)
                        .expect("HttpWitnessSigner 2 válido"),
                ) as Arc<dyn WitnessSigner>,
            ],
        },
        trust_policy: AnchorTrustPolicy {
            witness_public_keys: vec![[1u8; 32], [2u8; 32]],
            witness_threshold: 2,
            pinned_tsa_root_certs_der_hex: vec!["30030101ff".into()],
            allow_rekor: false,
        },
    });

    let registry = build_health_registry(Arc::clone(&gateway), Arc::new(AtomicBool::new(false)));
    let app = router_with_health(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["gw-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
        registry,
    );

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let incoming_traceparent = format!("00-{parent_trace_id}-00f067aa0ba902b7-01");
    let incoming_tracestate = "arkhe=readyz";

    let resp = app
        .oneshot(
            Request::get("/readyz")
                .header("traceparent", &incoming_traceparent)
                .header("tracestate", incoming_tracestate)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["ready"], true);

    // Também verifica RpcQuorumConfig::check_quorum_readiness (POST JSON-RPC em JoinSet::spawn).
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert("traceparent".to_string(), incoming_traceparent);
    incoming_trace.insert("tracestate".to_string(), incoming_tracestate.to_string());
    let quorum_span = tracing::info_span!("test.rpc_quorum.check_quorum_readiness");
    arkhe_telemetry::restore_parent(&quorum_span, &incoming_trace);
    assert!(
        rpc_cfg
            .check_quorum_readiness("getblockcount")
            .instrument(quorum_span)
            .await,
        "RpcQuorumConfig::check_quorum_readiness deve retornar true"
    );

    {
        let recorded = observed.lock().unwrap();
        assert_eq!(
            recorded.len(),
            6,
            "esperadas 6 sondas (2 testemunhas HEAD + 2 RPC HEAD + 2 RPC POST), obtidas: {recorded:?}"
        );
        for (target, method, tp, ts) in recorded.iter() {
            let received_tp = tp.as_deref().unwrap_or_else(|| {
                panic!("sonda {target} ({method}) deve propagar cabeçalho W3C traceparent")
            });
            let parts: Vec<&str> = received_tp.split('-').collect();
            assert_eq!(
                parts.len(),
                4,
                "traceparent W3C em {target} ({method}) deve ter 4 segmentos, obtido: {received_tp}"
            );
            assert_eq!(parts[0], "00");
            assert_eq!(
                parts[1], parent_trace_id,
                "traceparent em {target} ({method}) deve preservar o trace_id pai, obtido: {received_tp}"
            );
            assert_eq!(parts[2].len(), 16);
            assert_eq!(parts[3].len(), 2);
            assert_eq!(
                ts.as_deref(),
                Some(incoming_tracestate),
                "sonda {target} ({method}) deve propagar cabeçalho W3C tracestate"
            );
        }
    }

    tsa_handle.abort();
    w1_handle.abort();
    w2_handle.abort();
    btc1_handle.abort();
    btc2_handle.abort();
}
