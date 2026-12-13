//! Teste ponta a ponta de correlação W3C `traceparent` entre proxy de borda e `arkhe-billing-api`.

use arkhe_billing_api::{
    parse_traceparent, router, BillingAppState, BillingMetrics, HttpStripeClient,
};
use arkhe_platform::{commercial_plans, BillingLedger, StripeBillingConfig};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::Router;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

struct BufWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuf {
    type Writer = BufWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufWriter(Arc::clone(&self.0))
    }
}

fn test_state() -> BillingAppState {
    BillingAppState {
        pool: None,
        oidc: None,
        kms_keyring: None,
        caller_auth: None,
        revocations: None,
        rate_limiter: None,
        stripe_config: StripeBillingConfig {
            stripe_account_id: "acct_test".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test_secret_1234567890".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
            payment_links: Default::default(),
            customer_portal_url: None,
        },
        stripe_client: Arc::new(HttpStripeClient::new("sk_test_mock".into(), None, None).unwrap()),
        ledger: Arc::new(BillingLedger::new()),
        plans: commercial_plans("USD", "p1".into(), "p2".into(), "p3".into()),
        allowed_redirect_origins: vec!["https://verify.arkhe.cloud".into()],
        metrics: Arc::new(BillingMetrics::default()),
        summary_cache: Arc::new(arkhe_billing_api::StripeSummaryCache::default()),
        quota_alerts: Arc::new(arkhe_billing_api::QuotaAlertStore::new()),
        stripe_meter_id: None,
    }
}

#[tokio::test]
async fn e2e_edge_proxy_and_billing_api_json_logs_share_trace_id() {
    let buf = SharedBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_writer(buf.clone())
        .with_env_filter(EnvFilter::new("info"))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Sobe o serviço `arkhe-billing-api`.
    let svc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let svc_addr = svc_listener.local_addr().unwrap();
    let svc_handle = tokio::spawn(async move {
        let _ = axum::serve(svc_listener, router(test_state())).await;
    });

    // 2. Sobe um proxy de borda que registra o `trace_id` do span HTTP e propaga `traceparent`.
    let proxy_spans: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let spans_clone = Arc::clone(&proxy_spans);
    let client = reqwest::Client::new();
    let proxy_app = Router::new().route(
        "/health",
        get(move |headers: HeaderMap| {
            let spans = Arc::clone(&spans_clone);
            let client = client.clone();
            async move {
                let tp = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .unwrap();
                if let Some((tid, _)) = parse_traceparent(&headers) {
                    spans.lock().unwrap().push(tid);
                }
                let resp = client
                    .get(format!("http://{svc_addr}/health?api_key=leak_guard_test"))
                    .header("traceparent", tp)
                    .header("authorization", "Bearer secret-jwt-token")
                    .send()
                    .await
                    .unwrap();
                resp.text().await.unwrap()
            }
        }),
    );
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_app).await;
    });

    // 3. Envia requisição com W3C `traceparent` pelo proxy de borda.
    let expected_trace_id = "0af7651916cd43dd8448eb211c80319c";
    let expected_parent_id = "b7ad6b7169203331";
    let traceparent = format!("00-{expected_trace_id}-{expected_parent_id}-01");

    let resp = reqwest::Client::new()
        .get(format!("http://{proxy_addr}/health"))
        .header("traceparent", &traceparent)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    proxy_handle.abort();
    svc_handle.abort();

    // 4. Confirma que o span do proxy e o log JSON do serviço compartilham o mesmo `trace_id`.
    assert_eq!(
        proxy_spans.lock().unwrap().as_slice(),
        &[expected_trace_id.to_string()]
    );

    let raw_logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let entries: Vec<serde_json::Value> = raw_logs
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid NDJSON log line"))
        .collect();

    let matched = entries
        .iter()
        .find(|v| v.get("trace_id").and_then(|t| t.as_str()) == Some(expected_trace_id))
        .expect("billing-api JSON logs must carry matching trace_id");
    assert_eq!(
        matched.get("parent_span_id").and_then(|p| p.as_str()),
        Some(expected_parent_id)
    );
    assert!(!raw_logs.contains("leak_guard_test"));
    assert!(!raw_logs.contains("secret-jwt-token"));
}
