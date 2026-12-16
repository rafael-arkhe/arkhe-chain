use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_api_router, CustodyAppState, CustodyService, KmsCheckpointSigner, TsaClient,
};
use arkhe_custody::store::InMemoryCustodyStore;
use arkhe_custody::CustodyError;
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry};
use arkhe_supervisor::{serve_http_with_lifecycle, ShutdownToken};
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use async_trait::async_trait;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::TcpListener;

struct DummySigner;
#[async_trait]
impl KmsCheckpointSigner for DummySigner {
    async fn sign_commitment(&self, _digest: &[u8; 32]) -> Result<(String, String), CustodyError> {
        Ok(("dummy".into(), String::new()))
    }
}

struct DummyTsa;
#[async_trait]
impl TsaClient for DummyTsa {
    async fn timestamp_digest(&self, _digest: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        Ok(vec![])
    }
}

struct DummyRevocation;
#[async_trait]
impl RevocationFetcher for DummyRevocation {
    async fn fetch_for_cms_token(
        &self,
        _cms_token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        Ok(RevocationCollateral::default())
    }
}

#[tokio::test]
async fn custody_http_lifecycle_exposes_readyz_and_executes_teardown_on_shutdown() {
    let store = Arc::new(InMemoryCustodyStore::default());
    let service = Arc::new(CustodyService::new(
        store,
        SnapshotCheckpointTrust::single_key("default", [0x11u8; 32]),
        Arc::new(DummySigner),
        Arc::new(DummyTsa),
        vec![],
        Arc::new(DummyRevocation),
        None,
        None,
    ));
    let app = build_api_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "test-token".into(),
    }));

    let pg_ok = Arc::new(AtomicBool::new(true));
    let pg_flag = Arc::clone(&pg_ok);
    let health = HealthRegistry::new("arkhe-custody").with_check(AsyncHealthCheck::new(
        "postgres",
        move || {
            let ok = pg_flag.load(Ordering::SeqCst);
            async move { ComponentStatus::from_ready(ok) }
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (trigger, shutdown) = ShutdownToken::pair();
    let pool_closed = Arc::new(AtomicBool::new(false));
    let pool_closed_flag = Arc::clone(&pool_closed);

    let server = tokio::spawn(async move {
        serve_http_with_lifecycle(
            listener,
            app,
            health,
            shutdown,
            Duration::from_secs(2),
            move || async move {
                pool_closed_flag.store(true, Ordering::SeqCst);
            },
        )
        .await
    });

    let client = reqwest::Client::new();
    let ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), 200);
    let body: serde_json::Value = ready.json().await.unwrap();
    assert_eq!(body["service"], "arkhe-custody");
    assert_eq!(body["ready"], true);
    assert_eq!(body["components"]["postgres"], "ready");
    assert_eq!(body["components"]["lifecycle"], "ready");

    pg_ok.store(false, Ordering::SeqCst);
    let degraded = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(degraded.status(), 503);

    let live = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 200);

    trigger.trigger();
    let report = server.await.unwrap().unwrap();
    assert!(report.drained_cleanly);
    assert!(pool_closed.load(Ordering::SeqCst));
}
