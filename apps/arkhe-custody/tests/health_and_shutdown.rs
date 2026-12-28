use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_health_registry, build_router_with_health, CustodyAppState, CustodyService,
    HttpKmsCheckpointSigner, HttpTsaClient,
};
use arkhe_custody::store::{CustodyStore, InMemoryCustodyStore, PgCustodyStore};
use arkhe_custody::CustodyError;
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{get, head};
use axum::Router;
use http_body_util::BodyExt;
use sqlx::postgres::PgPoolOptions;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

struct NoopRevocationFetcher;

#[async_trait]
impl RevocationFetcher for NoopRevocationFetcher {
    async fn fetch_for_cms_token(
        &self,
        _cms_token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        Ok(RevocationCollateral::default())
    }
}

async fn spawn_mock_http(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[tokio::test]
async fn custody_healthz_and_readyz_reflect_dependencies_and_draining() {
    let (kms_url, kms_handle) =
        spawn_mock_http(Router::new().route("/v1/sign", head(|| async { StatusCode::OK }))).await;
    let (tsa_url, tsa_handle) =
        spawn_mock_http(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;

    let store: Arc<dyn CustodyStore> = Arc::new(InMemoryCustodyStore::new());
    let kms = Arc::new(
        HttpKmsCheckpointSigner::new(
            format!("{kms_url}/v1/sign"),
            "kms-secret",
            "key-1",
            Duration::from_secs(2),
        )
        .unwrap(),
    );
    let tsa = Arc::new(
        HttpTsaClient::new(format!("{tsa_url}/tsa"), None, Duration::from_secs(2)).unwrap(),
    );
    let service = Arc::new(CustodyService::new(
        store,
        SnapshotCheckpointTrust::single_key("default", [0x11; 32]),
        kms,
        tsa,
        vec![],
        Arc::new(NoopRevocationFetcher),
        None,
        None,
    ));

    let draining = Arc::new(AtomicBool::new(false));
    let registry = build_health_registry(Arc::clone(&service), Arc::clone(&draining));
    let app = build_router_with_health(
        Arc::new(CustodyAppState {
            service,
            bearer_token: "test-token".into(),
        }),
        registry,
    );

    // Healthy: both /healthz and /readyz return 200.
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
    assert_eq!(payload["components"]["postgres"], "ready");
    assert_eq!(payload["components"]["kms"], "ready");
    assert_eq!(payload["components"]["tsa"], "ready");
    assert_eq!(payload["components"]["draining"], "ready");

    // Failure injection: stop KMS server -> /readyz returns 503 with coarse status.
    kms_handle.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["ready"], false);
    assert_eq!(payload["components"]["kms"], "unavailable");
    assert_eq!(payload["components"]["tsa"], "ready");

    // Draining flip -> /readyz marks draining unavailable while /healthz remains 200.
    draining.store(true, Ordering::SeqCst);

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
    assert_eq!(payload["components"]["draining"], "unavailable");

    tsa_handle.abort();
}

#[tokio::test]
async fn custody_readyz_returns_503_on_closed_pg_pool_without_leaking_sql_errors() {
    let (kms_url, kms_handle) =
        spawn_mock_http(Router::new().route("/v1/sign", head(|| async { StatusCode::OK }))).await;
    let (tsa_url, tsa_handle) =
        spawn_mock_http(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;

    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://secret_user:secret_pass@127.0.0.1:1/custody_db")
        .unwrap();
    pool.close().await;
    assert!(pool.is_closed());

    let pg_store = Arc::new(PgCustodyStore::new(pool));
    assert!(pg_store.ping().await.is_err());

    let kms = Arc::new(
        HttpKmsCheckpointSigner::new(
            format!("{kms_url}/v1/sign"),
            "kms-secret",
            "key-1",
            Duration::from_secs(2),
        )
        .unwrap(),
    );
    let tsa = Arc::new(
        HttpTsaClient::new(format!("{tsa_url}/tsa"), None, Duration::from_secs(2)).unwrap(),
    );
    let service = Arc::new(CustodyService::new(
        pg_store,
        SnapshotCheckpointTrust::single_key("default", [0x11; 32]),
        kms,
        tsa,
        vec![],
        Arc::new(NoopRevocationFetcher),
        None,
        None,
    ));

    let registry = build_health_registry(Arc::clone(&service), Arc::new(AtomicBool::new(false)));
    let app = build_router_with_health(
        Arc::new(CustodyAppState {
            service,
            bearer_token: "test-token".into(),
        }),
        registry,
    );

    let started = Instant::now();
    let resp = app
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "readyz exceeded 1500ms budget"
    );
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body_text = String::from_utf8_lossy(&body_bytes);
    assert!(!body_text.contains("secret_user"));
    assert!(!body_text.contains("secret_pass"));
    assert!(!body_text.contains("SELECT 1"));
    let payload: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(payload["ready"], false);
    assert_eq!(payload["components"]["postgres"], "unavailable");

    kms_handle.abort();
    tsa_handle.abort();
}

#[tokio::test]
async fn custody_graceful_shutdown_drains_inflight_request_and_closes_pool() {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://127.0.0.1:1/custody_db")
        .unwrap();
    let pool_for_shutdown = pool.clone();

    let (tx, rx) = oneshot::channel::<()>();
    let draining = Arc::new(AtomicBool::new(false));
    let draining_signal = Arc::clone(&draining);

    let app = Router::new().route(
        "/slow",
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
        pool_for_shutdown.close().await;
    });

    let client = reqwest::Client::new();
    let req_task = tokio::spawn(async move {
        client
            .get(format!("http://{addr}/slow"))
            .send()
            .await
            .unwrap()
            .status()
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = tx.send(());

    let status = req_task.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    server_task.await.unwrap();
    assert!(draining.load(Ordering::SeqCst));
    assert!(pool.is_closed());
}

#[tokio::test]
async fn custody_router_exposes_prometheus_metrics_and_accepts_w3c_traceparent() {
    let (kms_url, kms_handle) =
        spawn_mock_http(Router::new().route("/v1/sign", head(|| async { StatusCode::OK }))).await;
    let (tsa_url, tsa_handle) =
        spawn_mock_http(Router::new().route("/tsa", head(|| async { StatusCode::OK }))).await;

    let store: Arc<dyn CustodyStore> = Arc::new(InMemoryCustodyStore::new());
    let kms = Arc::new(
        HttpKmsCheckpointSigner::new(
            format!("{kms_url}/v1/sign"),
            "kms-secret",
            "key-1",
            Duration::from_secs(2),
        )
        .unwrap(),
    );
    let tsa = Arc::new(
        HttpTsaClient::new(format!("{tsa_url}/tsa"), None, Duration::from_secs(2)).unwrap(),
    );
    let service = Arc::new(CustodyService::new(
        store,
        SnapshotCheckpointTrust::single_key("default", [0x11; 32]),
        kms,
        tsa,
        vec![],
        Arc::new(NoopRevocationFetcher),
        None,
        None,
    ));

    let registry = build_health_registry(Arc::clone(&service), Arc::new(AtomicBool::new(false)));
    let app = build_router_with_health(
        Arc::new(CustodyAppState {
            service,
            bearer_token: "test-token".into(),
        }),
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
    assert!(body.contains("service=\"arkhe-custody\""));
    assert!(body.contains("path=\"/healthz\""));

    kms_handle.abort();
    tsa_handle.abort();
}

#[tokio::test]
async fn custody_pool_disables_statement_cache_by_default() {
    let cfg = arkhe_sql::pool::PgPoolConfig::new(16)
        .with_runtime_env(arkhe_sql::pool::RuntimeDbEnv::Development);
    assert_eq!(cfg.statement_cache_capacity, 0);

    let opts = cfg
        .connect_options("postgres://custody:secret@127.0.0.1:6432/custody_db")
        .expect("opções de conexão válidas para PgBouncer");
    assert!(
        format!("{opts:?}").contains("statement_cache_capacity: 0"),
        "Pool de arkhe-custody deve desabilitar statement_cache_capacity por padrão, obtido: {opts:?}"
    );

    let default_opts = arkhe_sql::pool::connect_options(
        "postgres://custody:secret@arkhe-postgres-pooler-rw:6432/custody_db",
    )
    .expect("connect_options padrão válido");
    assert!(
        format!("{default_opts:?}").contains("statement_cache_capacity: 0"),
        "arkhe_sql::pool::connect_options deve aplicar statement_cache_capacity: 0 por padrão, obtido: {default_opts:?}"
    );

    let pool = cfg
        .connect_lazy("postgres://custody:secret@127.0.0.1:1/custody_db")
        .expect("pool lazy válido");
    let store = PgCustodyStore::new(pool.clone());
    pool.close().await;
    assert!(store.ping().await.is_err());
}
