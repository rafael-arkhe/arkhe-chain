use arkhe_anchor_gateway::{
    build_api_router, build_health_registry, AnchorGateway, BitcoinRpcQuorum, GatewayAuth,
    HttpRfc3161TsaProvider, HttpWitnessSigner, RpcQuorumConfig, WitnessQuorumCollector,
    WitnessSigner,
};
use arkhe_supervisor::{serve_http_with_lifecycle, ShutdownToken};
use arkhe_verify_core::anchor_attestation::AnchorTrustPolicy;
use axum::{
    http::StatusCode,
    routing::{head, post},
    Json, Router,
};
use serde_json::json;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

async fn spawn_mock_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn spawn_mock_btc_rpc() -> (String, tokio::task::JoinHandle<()>) {
    let (base_url, handle) = spawn_mock_server(
        Router::new().route(
            "/",
            post(|| async { Json(json!({ "jsonrpc": "2.0", "id": 1, "result": 850000 })) })
                .head(|| async { StatusCode::OK }),
        ),
    )
    .await;
    (format!("{base_url}/"), handle)
}

#[tokio::test]
async fn anchor_gateway_readyz_reflects_rpc_and_witness_quorum_and_drains_cleanly() {
    let (rpc1_url, rpc1_handle) = spawn_mock_btc_rpc().await;
    let (rpc2_url, rpc2_handle) = spawn_mock_btc_rpc().await;
    let (w1_url, w1_handle) =
        spawn_mock_server(Router::new().route("/sign", head(|| async { StatusCode::OK }))).await;
    let (w2_url, w2_handle) =
        spawn_mock_server(Router::new().route("/sign", head(|| async { StatusCode::OK }))).await;
    let (tsa_url, tsa_handle) =
        spawn_mock_server(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;

    let signer1: Arc<dyn WitnessSigner> = Arc::new(
        HttpWitnessSigner::new(format!("{w1_url}/sign"), "w-token", 1_000)
            .expect("HttpWitnessSigner 1 válido"),
    );
    let signer2: Arc<dyn WitnessSigner> = Arc::new(
        HttpWitnessSigner::new(format!("{w2_url}/sign"), "w-token", 1_000)
            .expect("HttpWitnessSigner 2 válido"),
    );

    let tsa = HttpRfc3161TsaProvider {
        tsa_id: "test-tsa".into(),
        endpoint: format!("{tsa_url}/tsa"),
        pinned_root_certs_der: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
        timeout_ms: 1_000,
    };

    let gateway = Arc::new(AnchorGateway {
        bitcoin_rpc: Some(BitcoinRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: vec![rpc1_url, rpc2_url],
                min_agreement: 2,
                timeout_ms: 1_000,
            },
        }),
        ethereum_rpc: None,
        solana_rpc: None,
        timestamp_provider: Arc::new(tsa),
        witness_collector: WitnessQuorumCollector {
            signers: vec![signer1, signer2],
        },
        trust_policy: AnchorTrustPolicy {
            witness_public_keys: vec![[0x42u8; 32], [0x43u8; 32]],
            witness_threshold: 2,
            pinned_tsa_root_certs_der_hex: vec!["30030101ff".into()],
            allow_rekor: false,
        },
    });

    let health = Arc::unwrap_or_clone(build_health_registry(
        Arc::clone(&gateway),
        Arc::new(AtomicBool::new(false)),
    ));
    let app = build_api_router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["test-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (trigger, shutdown) = ShutdownToken::pair();

    let server = tokio::spawn(async move {
        serve_http_with_lifecycle(
            listener,
            app,
            health,
            shutdown,
            Duration::from_secs(2),
            || async {},
        )
        .await
    });

    let client = reqwest::Client::new();

    // 1. Both RPC endpoints + witness quorum + TSA up -> /readyz returns 200
    let resp = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ready"], true);
    assert_eq!(body["components"]["bitcoin_rpc_quorum"], "ready");
    assert_eq!(body["components"]["witness_quorum"], "ready");
    assert_eq!(body["components"]["tsa"], "ready");
    assert_eq!(body["components"]["draining"], "ready");
    assert_eq!(body["components"]["lifecycle"], "ready");

    // 2. Drop one RPC endpoint below min_agreement=2 -> /readyz returns 503
    rpc2_handle.abort();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let resp_degraded = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_degraded.status(), 503);
    let body_degraded: serde_json::Value = resp_degraded.json().await.unwrap();
    assert_eq!(body_degraded["ready"], false);
    assert_eq!(
        body_degraded["components"]["bitcoin_rpc_quorum"],
        "unavailable"
    );
    assert_eq!(body_degraded["components"]["witness_quorum"], "ready");
    assert_eq!(body_degraded["components"]["tsa"], "ready");

    // 3. Drop one witness below witness_threshold=2 and TSA -> async probes reflect outage
    w2_handle.abort();
    tsa_handle.abort();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let resp_witness_down = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_witness_down.status(), 503);
    let body_witness_down: serde_json::Value = resp_witness_down.json().await.unwrap();
    assert_eq!(body_witness_down["ready"], false);
    assert_eq!(
        body_witness_down["components"]["witness_quorum"],
        "unavailable"
    );
    assert_eq!(body_witness_down["components"]["tsa"], "unavailable");

    // 4. /healthz remains 200 OK while degraded
    let live = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 200);

    // 5. Trigger graceful shutdown and confirm clean drain
    trigger.trigger();
    let report = server.await.unwrap().unwrap();
    assert!(report.drained_cleanly);

    rpc1_handle.abort();
    w1_handle.abort();
}
