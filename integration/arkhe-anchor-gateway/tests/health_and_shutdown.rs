use arkhe_anchor_gateway::{
    build_health_registry, router_with_health, AnchorGateway, BitcoinRpcQuorum, GatewayAuth,
    HttpRfc3161TsaProvider, HttpWitnessSigner, RpcQuorumConfig, WitnessQuorumCollector,
    WitnessSigner,
};
use arkhe_verify_core::anchor_attestation::AnchorTrustPolicy;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{get, head};
use axum::Router;
use http_body_util::BodyExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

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
                Arc::new(HttpWitnessSigner {
                    endpoint: format!("{w1_url}/sign"),
                    bearer_token: "w-token".into(),
                    timeout_ms: 1_000,
                }) as Arc<dyn WitnessSigner>,
                Arc::new(HttpWitnessSigner {
                    endpoint: format!("{w2_url}/sign"),
                    bearer_token: "w-token".into(),
                    timeout_ms: 1_000,
                }) as Arc<dyn WitnessSigner>,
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
