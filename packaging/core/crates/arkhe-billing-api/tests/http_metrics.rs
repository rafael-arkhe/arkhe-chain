use arkhe_billing_api::{
    router, BillingAppState, BillingMetrics, CreateCheckoutRequest, CreatePortalRequest,
    StripeApiError, StripeClient, StripeSessionResponse,
};
use arkhe_platform::{BillingLedger, StripeBillingConfig};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct StubStripeClient;

impl StripeClient for StubStripeClient {
    fn create_checkout_session<'a>(
        &'a self,
        _req: &'a CreateCheckoutRequest,
    ) -> Pin<Box<dyn Future<Output = Result<StripeSessionResponse, StripeApiError>> + Send + 'a>>
    {
        Box::pin(async {
            Ok(StripeSessionResponse {
                id: "cs_test_1".to_string(),
                url: "https://checkout.stripe.com/test".to_string(),
            })
        })
    }

    fn create_portal_session<'a>(
        &'a self,
        _req: &'a CreatePortalRequest,
    ) -> Pin<Box<dyn Future<Output = Result<StripeSessionResponse, StripeApiError>> + Send + 'a>>
    {
        Box::pin(async {
            Ok(StripeSessionResponse {
                id: "bps_test_1".to_string(),
                url: "https://billing.stripe.com/test".to_string(),
            })
        })
    }

    fn send_meter_event<'a>(
        &'a self,
        _payload: &'a arkhe_platform::StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        Box::pin(async { Ok("evt_test_1".to_string()) })
    }
}

async fn send_http(addr: std::net::SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status = raw
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[tokio::test]
async fn billing_api_metrics_emit_http_counters_histograms_and_unmatched_fallback() {
    let state = BillingAppState {
        pool: None,
        oidc: None,
        kms_keyring: None,
        caller_auth: None,
        revocations: None,
        rate_limiter: None,
        stripe_config: StripeBillingConfig {
            stripe_account_id: "acct_test".to_string(),
            meter_event_name: "arkhe.verify".to_string(),
            webhook_secret: "whsec_test".to_string(),
            currency: "usd".to_string(),
            unit_price_minor: 100,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        },
        stripe_client: Arc::new(StubStripeClient),
        ledger: Arc::new(BillingLedger::new()),
        plans: vec![],
        allowed_redirect_origins: vec![],
        metrics: Arc::new(BillingMetrics::default()),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let (s_health, _) = send_http(addr, "GET", "/health").await;
    assert_eq!(s_health, 200);

    let (s_plans, _) = send_http(addr, "GET", "/v1/billing/plans").await;
    assert_eq!(s_plans, 401);

    let (s_404, _) = send_http(addr, "GET", "/unknown/secret-tenant-path-12345").await;
    assert_eq!(s_404, 404);

    let (s_metrics, body) = send_http(addr, "GET", "/metrics").await;
    assert_eq!(s_metrics, 200);
    assert!(
        body.contains(
            "http_requests_total{service=\"arkhe-billing-api\",method=\"GET\",path=\"/health\",status=\"200\"}"
        ),
        "{body}"
    );
    assert!(
        body.contains(
            "http_requests_total{service=\"arkhe-billing-api\",method=\"GET\",path=\"/v1/billing/plans\",status=\"401\"}"
        ),
        "{body}"
    );
    assert!(
        body.contains(
            "http_requests_total{service=\"arkhe-billing-api\",method=\"GET\",path=\"unmatched\",status=\"404\"}"
        ),
        "{body}"
    );
    assert!(
        body.contains(
            "http_request_duration_seconds_bucket{service=\"arkhe-billing-api\",method=\"GET\",path=\"/health\",status=\"200\",le=\"+Inf\"}"
        ),
        "{body}"
    );
    assert!(
        body.contains(
            "http_request_duration_seconds_count{service=\"arkhe-billing-api\",method=\"GET\",path=\"/health\",status=\"200\"}"
        ),
        "{body}"
    );
    assert!(
        !body.contains("secret-tenant-path-12345"),
        "raw unmatched path leaked into metrics: {body}"
    );
}
