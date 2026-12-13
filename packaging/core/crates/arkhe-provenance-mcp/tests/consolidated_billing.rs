//! End-to-end integration tests for consolidated cloud billing in `arkhe-provenance-mcp`:
//! 1. Self-serve billing endpoints mounted alongside `/v1/billing/webhooks/stripe`
//!    (`GET /v1/billing/plans`, `GET /v1/billing/account`,
//!    `POST /v1/billing/checkout-sessions`, `POST /v1/billing/portal-sessions`).
//! 2. Signed Stripe `data.object` webhook payloads (`checkout.session.completed`,
//!    `invoice.paid`, `customer.subscription.deleted`, duplicate idempotency).
//! 3. HTTP 402 enforcement on `/v1/verify` in commercial cloud mode (inactive or
//!    unsubscribed tenants blocked; active/trialing allowed; offline/on-prem bypassed).
//! 4. `MeterSyncWorker::flush_once()` with exponential retry backoff on transient
//!    Stripe 429/5xx failures and Prometheus metrics accounting.

use arkhe_platform::{
    sign_oidc_jwt, sign_stripe_webhook_payload, BillingLedger, JwkEd25519, OidcClaims, OidcConfig,
    StripeBillingConfig, StripeCheckoutConfig, StripeUsagePayload, OIDC_CONFIG_SCHEMA,
};
use arkhe_provenance_mcp::billing_api::{
    CreateCheckoutParams, StripeApiClient, StripeApiError, StripeCheckoutSession, StripeCustomer,
    StripePortalSession,
};
use arkhe_provenance_mcp::meter_worker::{MeterSyncWorker, RetryPolicy};
use arkhe_provenance_mcp::{router_with, AppState, CloudState};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct MockStripeClient {
    meter_failures_remaining: AtomicU32,
    meter_calls: Mutex<Vec<StripeUsagePayload>>,
    checkout_calls: Mutex<Vec<CreateCheckoutParams>>,
    portal_calls: Mutex<Vec<(String, String)>>,
}

impl MockStripeClient {
    fn new(transient_meter_failures: u32) -> Self {
        Self {
            meter_failures_remaining: AtomicU32::new(transient_meter_failures),
            meter_calls: Mutex::new(Vec::new()),
            checkout_calls: Mutex::new(Vec::new()),
            portal_calls: Mutex::new(Vec::new()),
        }
    }
}

impl StripeApiClient for MockStripeClient {
    fn create_customer<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCustomer>> + Send + 'a>> {
        let id = format!("cus_mock_{tenant_id}");
        Box::pin(async move { Ok(StripeCustomer { id }) })
    }

    fn create_checkout_session<'a>(
        &'a self,
        params: CreateCheckoutParams,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCheckoutSession>> + Send + 'a>> {
        self.checkout_calls.lock().unwrap().push(params.clone());
        let id = format!("cs_mock_{}", params.tenant_id);
        let url = format!("https://checkout.stripe.com/c/pay/{id}");
        Box::pin(async move { Ok(StripeCheckoutSession { id, url }) })
    }

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>> {
        self.portal_calls
            .lock()
            .unwrap()
            .push((customer_id.to_string(), return_url.to_string()));
        let id = format!("bps_mock_{customer_id}");
        let url = format!("https://billing.stripe.com/p/session/{id}");
        Box::pin(async move { Ok(StripePortalSession { id, url }) })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        self.meter_calls.lock().unwrap().push(payload.clone());
        let prev = self
            .meter_failures_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                if v > 0 {
                    Some(v - 1)
                } else {
                    None
                }
            });
        if prev.is_ok() {
            return Box::pin(async move {
                Err(StripeApiError::transient(
                    Some(429),
                    "rate limit exceeded (simulated)",
                ))
            });
        }
        let rec_id = format!("mtr_ev_{}", payload.identifier);
        Box::pin(async move { Ok(rec_id) })
    }
}

async fn spawn_server(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let app = router_with(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn make_commercial_configs(webhook_secret: &str) -> (StripeBillingConfig, StripeCheckoutConfig) {
    let billing = StripeBillingConfig {
        stripe_account_id: "acct_test_consolidated".to_string(),
        meter_event_name: "arkhe.verify.requests".to_string(),
        webhook_secret: webhook_secret.to_string(),
        currency: "USD".to_string(),
        unit_price_minor: 5,
        webhook_tolerance_seconds: 300,
        payment_links: BTreeMap::new(),
        customer_portal_url: None,
    };

    let checkout = StripeCheckoutConfig {
        secret_key: "sk_test_consolidated_mock_key".to_string(),
        api_base_url: "https://api.stripe.com".to_string(),
        starter_price_id: "price_1RealStarter0001".to_string(),
        pro_price_id: "price_1RealPro0002".to_string(),
        enterprise_price_id: "price_1RealEnterprise0003".to_string(),
        allowed_redirect_origins: vec!["https://console.arkhe.example".to_string()],
    };
    checkout.validate().expect("real test price IDs must pass");
    (billing, checkout)
}

#[tokio::test]
async fn consolidated_billing_self_serve_webhooks_402_and_meter_worker() {
    let webhook_secret = "whsec_consolidated_test_secret";
    let (stripe_billing, stripe_checkout) = make_commercial_configs(webhook_secret);
    let ledger = Arc::new(BillingLedger::default());
    let mock_stripe = Arc::new(MockStripeClient::new(1));

    // Ed25519 OIDC issuer for caller authentication.
    let seed = [7u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let oidc_cfg = OidcConfig {
        schema: OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://auth.arkhe.example".to_string(),
        audience: "arkhe-verify".to_string(),
        jwks: vec![JwkEd25519 {
            kid: "k1".to_string(),
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            active: true,
        }],
        clock_skew_seconds: 30,
    };
    let now = now_unix();
    let jwt = sign_oidc_jwt(
        "k1",
        &OidcClaims {
            iss: "https://auth.arkhe.example".to_string(),
            sub: "user-acme-1".to_string(),
            aud: "arkhe-verify".to_string(),
            exp: now + 3600,
            nbf: Some(now - 10),
            iat: now,
            jti: "jti-acme-1".to_string(),
            tenant: "acme".to_string(),
            seat: "seat-acme-1".to_string(),
            roles: vec!["admin".to_string()],
        },
        seed,
    )
    .unwrap();
    let auth_header = format!("Bearer {jwt}");

    let state = AppState {
        cloud: CloudState {
            oidc: Some(oidc_cfg),
            stripe_billing: Some(stripe_billing.clone()),
            stripe_checkout: Some(stripe_checkout),
            stripe_client: Some(mock_stripe.clone()),
            billing_ledger: Some(ledger.clone()),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let metrics = state.cloud.metrics.clone();
    let addr = spawn_server(state).await;

    // 1. GET /v1/billing/plans (public catalog)
    let (status, body) = http_request(&addr, "GET", "/v1/billing/plans", &[], "").await;
    assert_eq!(status, 200, "plans body={body}");
    let plans_json: Value = serde_json::from_str(&body).unwrap();
    let plans = plans_json["plans"].as_array().unwrap();
    assert!(plans.len() >= 3, "expected starter/pro/enterprise plans: {plans_json}");

    // 2. POST /v1/verify before subscription -> 402 Payment Required
    let verify_body = serde_json::to_string(&json!({
        "receipt": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/admission.json")).unwrap(),
        "trust": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/trust.json")).unwrap(),
        "expect_purpose": "gate0-lab"
    }))
    .unwrap();
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/verify",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth_header),
            ("Idempotency-Key", "idem-before-sub"),
        ],
        &verify_body,
    )
    .await;
    assert_eq!(status, 402, "expected 402 before subscription, got {body}");

    // 3. POST /v1/billing/checkout-sessions -> 200 with Stripe Checkout URL
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/checkout-sessions",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth_header),
        ],
        r#"{"plan_tier":"pro","success_url":"https://console.arkhe.example/billing/success","cancel_url":"https://console.arkhe.example/billing/cancel"}"#,
    )
    .await;
    assert_eq!(status, 200, "checkout body={body}");
    let checkout_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(checkout_json["session_id"], "cs_mock_acme");
    assert!(checkout_json["url"]
        .as_str()
        .unwrap()
        .contains("checkout.stripe.com"));

    // 4. Signed Stripe webhook (nested data.object): checkout.session.completed activates tenant
    let checkout_evt = serde_json::to_string(&json!({
        "id": "evt_checkout_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_mock_acme",
                "subscription": "sub_acme_001",
                "metadata": {
                    "tenant_id": "acme",
                    "plan_tier": "pro"
                }
            }
        }
    }))
    .unwrap();
    let sig = sign_stripe_webhook_payload(webhook_secret, now, checkout_evt.as_bytes());
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &sig),
        ],
        &checkout_evt,
    )
    .await;
    assert_eq!(status, 200, "webhook checkout body={body}");
    let wh_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(wh_json["tenant_id"], "acme");
    assert_eq!(wh_json["status"], "active");

    // 4b. Duplicate webhook event ID is idempotently ignored
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &sig),
        ],
        &checkout_evt,
    )
    .await;
    assert_eq!(status, 200, "duplicate webhook body={body}");
    let dup_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(dup_json["replayed"], true);

    // 5. GET /v1/billing/account -> active pro account
    let (status, body) = http_request(
        &addr,
        "GET",
        "/v1/billing/account",
        &[("Authorization", &auth_header)],
        "",
    )
    .await;
    assert_eq!(status, 200, "account body={body}");
    let acct_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(acct_json["tenant_id"], "acme");
    assert_eq!(acct_json["status"], "active");
    assert_eq!(acct_json["plan_tier"], "pro");

    // 6. POST /v1/billing/portal-sessions -> 200 with Stripe Portal URL
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/portal-sessions",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth_header),
        ],
        r#"{"return_url":"https://console.arkhe.example/billing"}"#,
    )
    .await;
    assert_eq!(status, 200, "portal body={body}");
    let portal_json: Value = serde_json::from_str(&body).unwrap();
    assert!(portal_json["url"]
        .as_str()
        .unwrap()
        .contains("billing.stripe.com"));

    // 7. POST /v1/verify now succeeds (200 OK) and records a meter event
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/verify",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth_header),
            ("Idempotency-Key", "idem-active-001"),
        ],
        &verify_body,
    )
    .await;
    assert_eq!(status, 200, "verify active body={body}");
    assert_eq!(ledger.unsent_meter_events(10).len(), 1);

    // 8. MeterSyncWorker flushes the unsent meter event with exponential retry backoff
    let worker = MeterSyncWorker::new(
        None,
        ledger.clone(),
        stripe_billing,
        mock_stripe.clone(),
        metrics.clone(),
    )
    .with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
    });
    let report = worker.flush_once().await;
    assert_eq!(report.flushed, 1, "report={report:?}");
    assert_eq!(report.failed, 0, "report={report:?}");
    assert_eq!(report.retries, 1, "expected 1 retry after simulated 429");
    assert!(ledger.unsent_meter_events(10).is_empty());

    // Subsequent flush is a no-op
    let report2 = worker.flush_once().await;
    assert_eq!(report2.flushed, 0);
    assert_eq!(report2.failed, 0);

    // 9. Signed Stripe webhook (nested data.object): invoice.paid settles invoice without metadata.tenant_id
    let invoice_evt = serde_json::to_string(&json!({
        "id": "evt_inv_paid_001",
        "type": "invoice.paid",
        "data": {
            "object": {
                "id": "in_acme_001",
                "customer": "cus_mock_acme",
                "payment_intent": "pi_acme_001",
                "currency": "usd",
                "amount_paid": 5,
                "status_transitions": {
                    "paid_at": now
                }
            }
        }
    }))
    .unwrap();
    let inv_sig = sign_stripe_webhook_payload(webhook_secret, now, invoice_evt.as_bytes());
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &inv_sig),
        ],
        &invoice_evt,
    )
    .await;
    assert_eq!(status, 200, "invoice webhook body={body}");
    let inv_resp: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(inv_resp["stripe_invoice_id"], "in_acme_001");
    assert_eq!(inv_resp["tenant_id"], "acme");
    assert_eq!(inv_resp["total_minor"], 5);

    // 10. Signed Stripe webhook (nested data.object): customer.subscription.deleted cancels account
    let cancel_evt = serde_json::to_string(&json!({
        "id": "evt_sub_del_001",
        "type": "customer.subscription.deleted",
        "data": {
            "object": {
                "id": "sub_acme_001",
                "customer": "cus_mock_acme",
                "status": "canceled",
                "metadata": {
                    "tenant_id": "acme",
                    "plan_tier": "pro"
                }
            }
        }
    }))
    .unwrap();
    let cancel_sig = sign_stripe_webhook_payload(webhook_secret, now, cancel_evt.as_bytes());
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &cancel_sig),
        ],
        &cancel_evt,
    )
    .await;
    assert_eq!(status, 200, "cancel webhook body={body}");

    // 11. POST /v1/verify after cancellation -> 402 Payment Required & metrics incremented
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/verify",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth_header),
            ("Idempotency-Key", "idem-after-cancel"),
        ],
        &verify_body,
    )
    .await;
    assert_eq!(status, 402, "expected 402 after cancellation, got {body}");

    let (status, prom) = http_request(&addr, "GET", "/metrics", &[], "").await;
    assert_eq!(status, 200);
    assert!(
        prom.contains("arkhe_billing_inactive_rejections_total 2"),
        "expected 2 inactive billing rejections in /metrics, got:\n{prom}"
    );
    assert!(
        prom.contains("arkhe_billing_meter_sync_total{status=\"flushed\"} 1"),
        "expected 1 flushed meter event in /metrics, got:\n{prom}"
    );
    assert!(
        prom.contains("arkhe_billing_meter_sync_total{status=\"retries\"} 1"),
        "expected 1 meter sync retry in /metrics, got:\n{prom}"
    );
}

#[tokio::test]
async fn offline_on_premise_deployment_serves_verify_without_stripe_config() {
    let state = AppState::default();
    let addr = spawn_server(state).await;

    let verify_body = serde_json::to_string(&json!({
        "receipt": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/admission.json")).unwrap(),
        "trust": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/trust.json")).unwrap(),
        "expect_purpose": "gate0-lab"
    }))
    .unwrap();

    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/verify",
        &[("Content-Type", "application/json")],
        &verify_body,
    )
    .await;
    assert_eq!(status, 200, "offline /v1/verify must succeed without Stripe: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["overall"], "INCONCLUSIVE");
}
