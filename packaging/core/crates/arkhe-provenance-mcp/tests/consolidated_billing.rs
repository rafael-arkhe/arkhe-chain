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
    sign_oidc_jwt, sign_stripe_webhook_payload, BillingLedger, JwkEd25519, LedgerMeterEvent,
    OidcClaims, OidcConfig, StripeBillingConfig, StripeCheckoutConfig, StripeUsagePayload,
    StripeWebhookEvent, StripeWebhookInvoiceData, TenantBillingAccount,
    MAX_STRIPE_SIGNATURE_HEADER_BYTES, MAX_STRIPE_WEBHOOK_SIGNATURES, OIDC_CONFIG_SCHEMA,
};
use arkhe_provenance_mcp::billing_api::{
    CreateCheckoutParams, MeterEventSummaryBucket, MeterEventSummaryRequest,
    MeterEventSummaryResponse, StripeApiClient, StripeApiError, StripeCheckoutSession,
    StripeCustomer, StripePortalSession,
};
use arkhe_provenance_mcp::meter_worker::{MeterSyncWorker, RetryPolicy};
use arkhe_provenance_mcp::{router_with, AppState, CloudState};
use chrono::{TimeZone, Utc};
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
        let prev =
            self.meter_failures_remaining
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
    assert!(
        plans.len() >= 3,
        "expected starter/pro/enterprise plans: {plans_json}"
    );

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
    assert_eq!(ledger.unsent_meter_events(10).unwrap().len(), 1);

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
    assert!(ledger.unsent_meter_events(10).unwrap().is_empty());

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
    let wormgraph = state.wormgraph.clone();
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
    assert_eq!(
        status, 200,
        "offline /v1/verify must succeed without Stripe: {body}"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["overall"], "INCONCLUSIVE");
    assert_eq!(v["persistence"], "WORMGRAPH_RECORDED");
    assert_eq!(wormgraph.mmr_len().await, 1);

    let (repeat_status, repeat_body) = http_request(
        &addr,
        "POST",
        "/v1/verify",
        &[("Content-Type", "application/json")],
        &verify_body,
    )
    .await;
    assert_eq!(
        repeat_status, 200,
        "repeat offline /v1/verify must succeed idempotently: {repeat_body}"
    );
    let v2: Value = serde_json::from_str(&repeat_body).unwrap();
    assert_eq!(v2["overall"], "INCONCLUSIVE");
    assert_eq!(v2["persistence"], "WORMGRAPH_RECORDED");
    assert_eq!(wormgraph.mmr_len().await, 1);
}

#[tokio::test]
async fn usage_and_invoices_endpoints_enforce_cycle_window_pagination_and_tenant_isolation() {
    let oidc_seed = [0x61u8; 32];
    let oidc_sk = SigningKey::from_bytes(&oidc_seed);
    let oidc_pk = hex::encode(oidc_sk.verifying_key().to_bytes());
    let oidc_cfg = OidcConfig {
        schema: OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://idp.arkhe.cloud".to_string(),
        audience: "arkhe-verify-api".to_string(),
        clock_skew_seconds: 60,
        jwks: vec![JwkEd25519 {
            kid: "k-usage-1".to_string(),
            public_key_hex: oidc_pk,
            active: true,
        }],
    };
    let billing_cfg = StripeBillingConfig {
        stripe_account_id: "acct_arkhe_test".to_string(),
        webhook_secret: "whsec_usage_test_secret_12345".to_string(),
        meter_event_name: "arkhe.verify.calls".to_string(),
        currency: "USD".to_string(),
        unit_price_minor: 25,
        webhook_tolerance_seconds: 300,
        payment_links: BTreeMap::new(),
        customer_portal_url: None,
    };
    let ledger = Arc::new(BillingLedger::new());
    ledger
        .upsert_account(TenantBillingAccount {
            tenant_id: "acme".into(),
            stripe_customer_id: "cus_acme_usage".into(),
            stripe_subscription_id: Some("sub_acme_usage".into()),
            plan_tier: "pro".into(),
            status: "active".into(),
            updated_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
        })
        .unwrap();

    let dec_02 = Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap();
    let dec_05 = Utc.with_ymd_and_hms(2026, 12, 5, 14, 30, 0).unwrap();
    let nov_18 = Utc.with_ymd_and_hms(2026, 11, 18, 9, 0, 0).unwrap();
    for (idx, ts) in [dec_02, dec_02, dec_05, nov_18].into_iter().enumerate() {
        ledger
            .record_event(LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("idem-u-{idx}"),
                receipt_id: format!("{:064x}", idx + 1),
                overall: "PASS".into(),
                units: 1,
                recorded_at: ts,
                stripe_usage_record_id: None,
            })
            .unwrap();
    }
    ledger
        .record_event(LedgerMeterEvent {
            tenant_id: "beta".into(),
            seat: "beta-prod".into(),
            idempotency_key: "idem-beta-1".into(),
            receipt_id: "cc".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: dec_02,
            stripe_usage_record_id: None,
        })
        .unwrap();

    let inv_nov_ts = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let inv_dec_ts = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    for (ev_id, inv_id, paid_at) in [
        ("evt_inv_1", "in_acme_nov", inv_nov_ts),
        ("evt_inv_2", "in_acme_dec", inv_dec_ts),
    ] {
        ledger
            .apply_webhook(
                &StripeWebhookEvent {
                    id: ev_id.into(),
                    event_type: "invoice.paid".into(),
                    data: StripeWebhookInvoiceData {
                        stripe_invoice_id: inv_id.into(),
                        stripe_customer_id: "cus_acme_usage".into(),
                        stripe_payment_intent_id: Some(format!("pi_{inv_id}")),
                        tenant_id: "acme".into(),
                        currency: "USD".into(),
                        amount_paid_minor: 100,
                        paid_at: Some(paid_at),
                        ..Default::default()
                    },
                },
                &billing_cfg,
            )
            .unwrap();
    }

    let state = AppState {
        cloud: CloudState {
            oidc: Some(oidc_cfg),
            stripe_billing: Some(billing_cfg),
            billing_ledger: Some(ledger),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let addr = spawn_server(state).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let make_jwt = |tenant: &str| {
        format!(
            "Bearer {}",
            sign_oidc_jwt(
                "k-usage-1",
                &OidcClaims {
                    iss: "https://idp.arkhe.cloud".into(),
                    aud: "arkhe-verify-api".into(),
                    sub: format!("user-{tenant}"),
                    jti: format!("jti-{tenant}-usage"),
                    iat: now - 10,
                    nbf: Some(now - 10),
                    exp: now + 600,
                    tenant: tenant.into(),
                    seat: format!("{tenant}-prod"),
                    roles: vec!["billing_admin".into()],
                },
                oidc_seed,
            )
            .unwrap()
        )
    };
    let jwt_acme = make_jwt("acme");
    let jwt_beta = make_jwt("beta");

    // 1. Cycle-windowed daily usage for December 2026 returns 3 units (2 on Dec 2, 1 on Dec 5).
    let (st, raw) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st, 200, "{raw}");
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["schema"], "arkhe-billing-usage/v1");
    assert_eq!(body["tenant_id"], "acme");
    assert_eq!(body["plan_tier"], "pro");
    assert_eq!(body["total_units"], 3);
    assert_eq!(body["included_units"], 100_000);
    assert_eq!(body["monthly_base_minor"], 29_900);
    assert_eq!(body["estimated_cost_minor"], 29_900);
    assert_eq!(body["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(body["buckets"][0]["bucket"], "2026-12-02");
    assert_eq!(body["buckets"][0]["units"], 2);
    assert_eq!(body["buckets"][1]["bucket"], "2026-12-05");
    assert_eq!(body["buckets"][1]["units"], 1);

    // 2. Monthly granularity across Nov-Dec returns 2 monthly buckets.
    let (st_m, raw_m) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-11-01&to=2026-12-31&granularity=month",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_m, 200, "{raw_m}");
    let body_m: Value = serde_json::from_str(&raw_m).unwrap();
    assert_eq!(body_m["total_units"], 4);
    assert_eq!(body_m["buckets"][0]["bucket"], "2026-11");
    assert_eq!(body_m["buckets"][0]["units"], 1);
    assert_eq!(body_m["buckets"][1]["bucket"], "2026-12");
    assert_eq!(body_m["buckets"][1]["units"], 3);

    // 3. Invalid granularity or inverted range returns 400.
    let (st_bad_g, _) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?granularity=hour",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_bad_g, 400);

    let (st_bad_range, _) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-20&to=2026-12-10",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_bad_range, 400);

    // 4. Cross-tenant X-Arkhe-Tenant header is rejected with 403 on both endpoints.
    let (st_spoof_u, _) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage",
        &[("Authorization", &jwt_beta), ("X-Arkhe-Tenant", "acme")],
        "",
    )
    .await;
    assert_eq!(st_spoof_u, 403);

    let (st_spoof_i, _) = http_request(
        &addr,
        "GET",
        "/v1/billing/invoices",
        &[("Authorization", &jwt_beta), ("X-Arkhe-Tenant", "acme")],
        "",
    )
    .await;
    assert_eq!(st_spoof_i, 403);

    // 5. Paginated invoices for acme return newest first, and beta sees empty list.
    let (st_inv1, raw_inv1) = http_request(
        &addr,
        "GET",
        "/v1/billing/invoices?limit=1",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_inv1, 200, "{raw_inv1}");
    let inv1: Value = serde_json::from_str(&raw_inv1).unwrap();
    assert_eq!(inv1["schema"], "arkhe-billing-invoices/v1");
    assert_eq!(inv1["invoices"].as_array().unwrap().len(), 1);
    assert_eq!(inv1["invoices"][0]["stripe_invoice_id"], "in_acme_dec");
    assert_eq!(inv1["has_more"], true);
    let cursor = inv1["next_cursor"].as_str().unwrap();

    let (st_inv2, raw_inv2) = http_request(
        &addr,
        "GET",
        &format!("/v1/billing/invoices?limit=1&cursor={cursor}"),
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_inv2, 200, "{raw_inv2}");
    let inv2: Value = serde_json::from_str(&raw_inv2).unwrap();
    assert_eq!(inv2["invoices"].as_array().unwrap().len(), 1);
    assert_eq!(inv2["invoices"][0]["stripe_invoice_id"], "in_acme_nov");
    assert_eq!(inv2["has_more"], false);
    assert!(inv2["next_cursor"].is_null());

    let (st_inv_beta, raw_inv_beta) = http_request(
        &addr,
        "GET",
        "/v1/billing/invoices",
        &[("Authorization", &jwt_beta)],
        "",
    )
    .await;
    assert_eq!(st_inv_beta, 200, "{raw_inv_beta}");
    let inv_beta: Value = serde_json::from_str(&raw_inv_beta).unwrap();
    assert_eq!(inv_beta["invoices"].as_array().unwrap().len(), 0);
}

struct DelayedMultiTenantStripeClient {
    call_delay: Duration,
    fail_once_customer: String,
    failed_once_identifiers: Mutex<std::collections::HashSet<String>>,
    in_flight: std::sync::atomic::AtomicUsize,
    peak_in_flight: std::sync::atomic::AtomicUsize,
    total_calls: AtomicU32,
}

impl DelayedMultiTenantStripeClient {
    fn new(call_delay: Duration, fail_once_customer: impl Into<String>) -> Self {
        Self {
            call_delay,
            fail_once_customer: fail_once_customer.into(),
            failed_once_identifiers: Mutex::new(std::collections::HashSet::new()),
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            peak_in_flight: std::sync::atomic::AtomicUsize::new(0),
            total_calls: AtomicU32::new(0),
        }
    }
}

impl StripeApiClient for DelayedMultiTenantStripeClient {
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
        let id = format!("cs_mock_{}", params.tenant_id);
        let url = format!("https://checkout.stripe.com/c/pay/{id}");
        Box::pin(async move { Ok(StripeCheckoutSession { id, url }) })
    }

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        _return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>> {
        let id = format!("bps_mock_{customer_id}");
        let url = format!("https://billing.stripe.com/p/session/{id}");
        Box::pin(async move { Ok(StripePortalSession { id, url }) })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        let delay = self.call_delay;
        let customer_id = payload.payload.stripe_customer_id.clone();
        let identifier = payload.identifier.clone();
        Box::pin(async move {
            self.total_calls.fetch_add(1, Ordering::SeqCst);
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(current, Ordering::SeqCst);

            tokio::time::sleep(delay).await;

            self.in_flight.fetch_sub(1, Ordering::SeqCst);

            if customer_id == self.fail_once_customer {
                let mut seen = self.failed_once_identifiers.lock().unwrap();
                if seen.insert(identifier.clone()) {
                    return Err(StripeApiError::transient(
                        Some(429),
                        "rate limit exceeded (simulated tenant-0 transient 429)",
                    ));
                }
            }
            Ok(format!("mtr_ev_{identifier}"))
        })
    }
}

#[tokio::test]
async fn meter_sync_worker_flushes_multi_tenant_events_with_bounded_concurrency_and_retries() {
    let (stripe_billing, _) = make_commercial_configs("whsec_concurrency_test_secret");
    let ledger = Arc::new(BillingLedger::new());
    let metrics = Arc::new(arkhe_provenance_mcp::MetricsRegistry::default());

    let tenant_count = 4usize;
    let events_per_tenant = 8usize;
    let total_events = (tenant_count * events_per_tenant) as u64;
    let recorded_at = Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap();

    for t in 0..tenant_count {
        let tenant_id = format!("tenant-{t}");
        let customer_id = format!("cus_mock_{tenant_id}");
        ledger
            .upsert_account(TenantBillingAccount {
                tenant_id: tenant_id.clone(),
                stripe_customer_id: customer_id,
                stripe_subscription_id: Some(format!("sub_{tenant_id}")),
                plan_tier: "pro".into(),
                status: "active".into(),
                updated_at: recorded_at,
            })
            .unwrap();

        for e in 0..events_per_tenant {
            ledger
                .record_event(LedgerMeterEvent {
                    tenant_id: tenant_id.clone(),
                    seat: format!("seat-{t}"),
                    idempotency_key: format!("idem-{tenant_id}-{e}"),
                    receipt_id: format!("{:064x}", t * 100 + e + 1),
                    overall: "PASS".into(),
                    units: 1,
                    recorded_at,
                    stripe_usage_record_id: None,
                })
                .unwrap();
        }
    }

    let max_concurrency = 16usize;
    let mock_stripe = Arc::new(DelayedMultiTenantStripeClient::new(
        Duration::from_millis(20),
        "cus_mock_tenant-0",
    ));
    let worker = MeterSyncWorker::new(
        None,
        ledger.clone(),
        stripe_billing.clone(),
        mock_stripe.clone(),
        metrics.clone(),
    )
    .with_max_concurrency(max_concurrency)
    .with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(40),
    });

    let started = std::time::Instant::now();
    let report = worker.flush_once().await;
    let elapsed = started.elapsed();

    assert_eq!(report.flushed, total_events, "report={report:?}");
    assert_eq!(report.failed, 0, "report={report:?}");
    assert_eq!(
        report.retries, events_per_tenant as u64,
        "expected exactly 1 retry per tenant-0 event, report={report:?}"
    );
    assert_eq!(report.skipped_no_account, 0, "report={report:?}");

    assert_eq!(
        metrics.meter_sync_flushed.load(Ordering::Relaxed),
        total_events
    );
    assert_eq!(metrics.meter_sync_failed.load(Ordering::Relaxed), 0);
    assert_eq!(
        metrics.meter_sync_retries.load(Ordering::Relaxed),
        events_per_tenant as u64
    );
    assert!(ledger.unsent_meter_events(100).unwrap().is_empty());

    let peak = mock_stripe.peak_in_flight.load(Ordering::SeqCst);
    assert!(
        peak > 1 && peak <= max_concurrency,
        "expected bounded concurrency in (1, {max_concurrency}], got peak={peak}"
    );
    assert_eq!(
        mock_stripe.total_calls.load(Ordering::SeqCst),
        (total_events + events_per_tenant as u64) as u32
    );

    // Sequential sum would be 40 * 20ms = 800ms (plus 8 * 10ms = 80ms retry sleeps = 880ms).
    assert!(
        elapsed < Duration::from_millis(500),
        "expected concurrent flush well below 800ms sequential sum, took {elapsed:?}"
    );

    // Clamping max_concurrency(0) to 1 must not deadlock.
    ledger
        .record_event(LedgerMeterEvent {
            tenant_id: "tenant-1".into(),
            seat: "seat-1".into(),
            idempotency_key: "idem-clamp-zero".into(),
            receipt_id: format!("{:064x}", 9999),
            overall: "PASS".into(),
            units: 1,
            recorded_at,
            stripe_usage_record_id: None,
        })
        .unwrap();
    let clamp_worker =
        MeterSyncWorker::new(None, ledger.clone(), stripe_billing, mock_stripe, metrics)
            .with_max_concurrency(0);
    assert_eq!(clamp_worker.max_concurrency, 1);
    let clamp_report = clamp_worker.flush_once().await;
    assert_eq!(clamp_report.flushed, 1);
    assert_eq!(clamp_report.failed, 0);
    assert!(ledger.unsent_meter_events(10).unwrap().is_empty());
}

fn pg_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[tokio::test]
#[ignore = "requires DATABASE_URL with cloud billing RLS migrations applied"]
async fn meter_sync_worker_postgres_batches_updates_per_tenant_under_rls() {
    let _pg_guard = pg_test_lock().lock().await;
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run PostgreSQL meter sync test");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("connect to postgres");

    let (stripe_billing, _) = make_commercial_configs("whsec_pg_batch_test_secret");
    let ledger = Arc::new(BillingLedger::new());
    let metrics = Arc::new(arkhe_provenance_mcp::MetricsRegistry::default());
    let recorded_at = Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap();

    let tenant_count = 4usize;
    let events_per_tenant = 8usize;
    let total_events = (tenant_count * events_per_tenant) as u64;

    for t in 0..tenant_count {
        let tenant_id = format!("pg-tenant-{t}");
        let account = TenantBillingAccount {
            tenant_id: tenant_id.clone(),
            stripe_customer_id: format!("cus_mock_{tenant_id}"),
            stripe_subscription_id: Some(format!("sub_{tenant_id}")),
            plan_tier: "pro".into(),
            status: "active".into(),
            updated_at: recorded_at,
        };
        arkhe_provenance_mcp::billing_api::pg_upsert_billing_account(&pool, &account)
            .await
            .expect("upsert tenant account");
        ledger.upsert_account(account).unwrap();

        for e in 0..events_per_tenant {
            let ev = LedgerMeterEvent {
                tenant_id: tenant_id.clone(),
                seat: format!("seat-{t}"),
                idempotency_key: format!("pg-idem-{tenant_id}-{e}"),
                receipt_id: format!("{:064x}", 10_000 + t * 100 + e + 1),
                overall: "PASS".into(),
                units: 1,
                recorded_at,
                stripe_usage_record_id: None,
            };
            arkhe_provenance_mcp::billing_api::pg_record_meter_event(&pool, &ev)
                .await
                .expect("record meter event");
            ledger.record_event(ev).unwrap();
        }
    }

    let xact_before: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&pool)
    .await
    .expect("read xact_commit before");

    let mock_stripe = Arc::new(DelayedMultiTenantStripeClient::new(
        Duration::from_millis(20),
        "cus_mock_pg-tenant-0",
    ));
    let worker = MeterSyncWorker::new(
        Some(pool.clone()),
        ledger.clone(),
        stripe_billing,
        mock_stripe.clone(),
        metrics.clone(),
    )
    .with_max_concurrency(16)
    .with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(40),
    });

    let started = std::time::Instant::now();
    let report = worker.flush_once().await;
    let elapsed = started.elapsed();

    let xact_after: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&pool)
    .await
    .expect("read xact_commit after");

    assert_eq!(report.flushed, total_events, "report={report:?}");
    assert_eq!(report.failed, 0, "report={report:?}");
    assert_eq!(
        report.retries, events_per_tenant as u64,
        "report={report:?}"
    );
    assert_eq!(
        metrics.meter_sync_flushed.load(Ordering::Relaxed),
        total_events
    );
    assert_eq!(metrics.meter_sync_failed.load(Ordering::Relaxed), 0);
    assert_eq!(
        metrics.meter_sync_retries.load(Ordering::Relaxed),
        events_per_tenant as u64
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "expected concurrent Postgres flush well below 800ms sequential sum, took {elapsed:?}"
    );

    // 1 discovery query + 4 tenant fetch txns + 4 tenant batch-update txns = ~9 txns
    // (vs 1 + 4 + 32 = 37 txns sequentially).
    let xact_delta = xact_after - xact_before;
    eprintln!(
        "postgres batched sync: elapsed={elapsed:?}, peak_in_flight={}, xact_delta={xact_delta}",
        mock_stripe.peak_in_flight.load(Ordering::SeqCst)
    );
    assert!(
        xact_delta <= 15,
        "expected batched transactions (<= 15 for 4 tenants x 8 events), got xact_delta={xact_delta}"
    );

    // Verify overlapping pod replay skips already-synced rows without firing the write-once trigger.
    let replay_updates = vec![
        (
            "pg-idem-pg-tenant-0-0".to_string(),
            "mtr_ev_replay".to_string(),
        ),
        (
            "pg-idem-pg-tenant-0-1".to_string(),
            "mtr_ev_replay".to_string(),
        ),
    ];
    let updated = arkhe_provenance_mcp::billing_api::pg_mark_meter_events_synced_batch(
        &pool,
        "pg-tenant-0",
        &replay_updates,
    )
    .await
    .expect("overlapping batch sync must not trigger write-once error");
    assert_eq!(updated, 0, "already-synced rows must be skipped");

    // Subsequent flush discovers 0 unsent tenants.
    let report2 = worker.flush_once().await;
    assert_eq!(report2.flushed, 0);
    assert_eq!(report2.failed, 0);
}

struct DelayedSummaryStripeClient {
    delay: Duration,
    calls: AtomicU32,
    buckets_by_customer: BTreeMap<String, Vec<MeterEventSummaryBucket>>,
}

impl DelayedSummaryStripeClient {
    fn new(
        delay: Duration,
        buckets_by_customer: BTreeMap<String, Vec<MeterEventSummaryBucket>>,
    ) -> Self {
        Self {
            delay,
            calls: AtomicU32::new(0),
            buckets_by_customer,
        }
    }
}

impl StripeApiClient for DelayedSummaryStripeClient {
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
        let id = format!("cs_mock_{}", params.tenant_id);
        let url = format!("https://checkout.stripe.com/c/pay/{id}");
        Box::pin(async move { Ok(StripeCheckoutSession { id, url }) })
    }

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        _return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>> {
        let id = format!("bps_mock_{customer_id}");
        let url = format!("https://billing.stripe.com/p/session/{id}");
        Box::pin(async move { Ok(StripePortalSession { id, url }) })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        let rec_id = format!("mtr_ev_{}", payload.identifier);
        Box::pin(async move { Ok(rec_id) })
    }

    fn get_meter_event_summaries<'a>(
        &'a self,
        req: &'a MeterEventSummaryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<MeterEventSummaryResponse, StripeApiError>> + Send + 'a>>
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay;
        let buckets: Vec<MeterEventSummaryBucket> = self
            .buckets_by_customer
            .get(&req.stripe_customer_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|b| b.start_time >= req.start_time && b.start_time < req.end_time)
            .collect();
        let total_units = buckets.iter().map(|b| b.aggregated_value).sum();
        let fetched_at = Utc::now().timestamp();
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(MeterEventSummaryResponse {
                total_units,
                buckets,
                fetched_at,
            })
        })
    }
}

#[tokio::test]
async fn billing_usage_overlaps_stripe_fetch_and_preserves_day_month_and_tenant_isolation() {
    let oidc_seed = [0x61u8; 32];
    let oidc_pk = SigningKey::from_bytes(&oidc_seed)
        .verifying_key()
        .to_bytes();
    let oidc_cfg = OidcConfig {
        schema: OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://idp.arkhe.cloud".to_string(),
        audience: "arkhe-verify-api".to_string(),
        clock_skew_seconds: 60,
        jwks: vec![JwkEd25519 {
            kid: "k-usage-overlap-1".to_string(),
            public_key_hex: hex::encode(oidc_pk),
            active: true,
        }],
    };
    let (billing_cfg, _) = make_commercial_configs("whsec_usage_overlap_test");
    let ledger = Arc::new(BillingLedger::new());
    for (tenant, customer) in [("acme", "cus_acme_overlap"), ("beta", "cus_beta_overlap")] {
        ledger
            .upsert_account(TenantBillingAccount {
                tenant_id: tenant.into(),
                stripe_customer_id: customer.into(),
                stripe_subscription_id: Some(format!("sub_{tenant}_overlap")),
                plan_tier: "pro".into(),
                status: "active".into(),
                updated_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            })
            .unwrap();
    }

    let nov_18 = Utc.with_ymd_and_hms(2026, 11, 18, 9, 0, 0).unwrap();
    let dec_02 = Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap();
    let dec_05 = Utc.with_ymd_and_hms(2026, 12, 5, 14, 30, 0).unwrap();
    for (idx, ts) in [nov_18, dec_02, dec_02, dec_05].into_iter().enumerate() {
        ledger
            .record_event(LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("idem-overlap-acme-{idx}"),
                receipt_id: format!("{:064x}", 20_000 + idx),
                overall: "PASS".into(),
                units: 1,
                recorded_at: ts,
                stripe_usage_record_id: None,
            })
            .unwrap();
    }
    ledger
        .record_event(LedgerMeterEvent {
            tenant_id: "beta".into(),
            seat: "beta-prod".into(),
            idempotency_key: "idem-overlap-beta-0".into(),
            receipt_id: format!("{:064x}", 29_999),
            overall: "PASS".into(),
            units: 1,
            recorded_at: dec_02,
            stripe_usage_record_id: None,
        })
        .unwrap();

    let day_bucket = |y: i32, m: u32, d: u32, val: u64| {
        let start = Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap().timestamp();
        MeterEventSummaryBucket {
            start_time: start,
            end_time: start + 86_400,
            aggregated_value: val,
        }
    };
    let mut stripe_buckets = BTreeMap::new();
    stripe_buckets.insert(
        "cus_acme_overlap".to_string(),
        vec![
            day_bucket(2026, 11, 18, 1),
            day_bucket(2026, 12, 2, 2),
            day_bucket(2026, 12, 5, 1),
        ],
    );
    stripe_buckets.insert(
        "cus_beta_overlap".to_string(),
        vec![day_bucket(2026, 12, 2, 1)],
    );
    let stripe_client = Arc::new(DelayedSummaryStripeClient::new(
        Duration::from_millis(40),
        stripe_buckets,
    ));

    let state = AppState {
        cloud: CloudState {
            oidc: Some(oidc_cfg),
            stripe_billing: Some(billing_cfg),
            billing_ledger: Some(ledger),
            stripe_meter_id: Some("mtr_test_overlap".to_string()),
            stripe_client: Some(stripe_client.clone()),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let addr = spawn_server(state).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let make_jwt = |tenant: &str| {
        format!(
            "Bearer {}",
            sign_oidc_jwt(
                "k-usage-overlap-1",
                &OidcClaims {
                    iss: "https://idp.arkhe.cloud".into(),
                    aud: "arkhe-verify-api".into(),
                    sub: format!("user-{tenant}"),
                    jti: format!("jti-{tenant}-overlap"),
                    iat: now - 10,
                    nbf: Some(now - 10),
                    exp: now + 600,
                    tenant: tenant.into(),
                    seat: format!("{tenant}-prod"),
                    roles: vec!["billing_admin".into()],
                },
                oidc_seed,
            )
            .unwrap()
        )
    };
    let jwt_acme = make_jwt("acme");
    let jwt_beta = make_jwt("beta");

    // 1. Daily granularity reconciles local and Stripe usage accurately.
    let (st_day, raw_day) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_day, 200, "{raw_day}");
    let day_body: Value = serde_json::from_str(&raw_day).unwrap();
    assert_eq!(day_body["schema"], "arkhe-billing-usage/v1");
    assert_eq!(day_body["tenant_id"], "acme");
    assert_eq!(day_body["local_units"], 3);
    assert_eq!(day_body["total_units"], 3);
    assert_eq!(day_body["stripe_units"], 3);
    assert_eq!(day_body["divergence_units"], 0);
    assert_eq!(day_body["reconciliation_status"], "reconciled");
    assert_eq!(day_body["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(day_body["buckets"][0]["bucket"], "2026-12-02");
    assert_eq!(day_body["buckets"][0]["units"], 2);
    assert_eq!(day_body["buckets"][1]["bucket"], "2026-12-05");
    assert_eq!(day_body["buckets"][1]["units"], 1);
    assert_eq!(day_body["series"].as_array().unwrap().len(), 2);
    assert_eq!(day_body["series"][0]["date"], "2026-12-02");
    assert_eq!(day_body["series"][0]["local_units"], 2);
    assert_eq!(day_body["series"][0]["stripe_units"], 2);
    assert_eq!(day_body["series"][1]["date"], "2026-12-05");
    assert_eq!(day_body["series"][1]["local_units"], 3);
    assert_eq!(day_body["series"][1]["stripe_units"], 3);

    // 2. Monthly granularity rolls up Nov + Dec while keeping Stripe reconciliation intact.
    let (st_month, raw_month) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-11-01&to=2026-12-31&granularity=month",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_month, 200, "{raw_month}");
    let month_body: Value = serde_json::from_str(&raw_month).unwrap();
    assert_eq!(month_body["local_units"], 4);
    assert_eq!(month_body["total_units"], 4);
    assert_eq!(month_body["stripe_units"], 4);
    assert_eq!(month_body["reconciliation_status"], "reconciled");
    assert_eq!(month_body["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(month_body["buckets"][0]["bucket"], "2026-11");
    assert_eq!(month_body["buckets"][0]["units"], 1);
    assert_eq!(month_body["buckets"][1]["bucket"], "2026-12");
    assert_eq!(month_body["buckets"][1]["units"], 3);

    // 3. Cross-tenant header spoofing is rejected with 403 and beta sees only its own usage.
    let (st_spoof, _) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
        &[("Authorization", &jwt_beta), ("X-Arkhe-Tenant", "acme")],
        "",
    )
    .await;
    assert_eq!(st_spoof, 403);

    let (st_beta, raw_beta) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
        &[("Authorization", &jwt_beta)],
        "",
    )
    .await;
    assert_eq!(st_beta, 200, "{raw_beta}");
    let beta_body: Value = serde_json::from_str(&raw_beta).unwrap();
    assert_eq!(beta_body["tenant_id"], "beta");
    assert_eq!(beta_body["local_units"], 1);
    assert_eq!(beta_body["total_units"], 1);
    assert_eq!(beta_body["stripe_units"], 1);
    assert_eq!(stripe_client.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
#[ignore = "requires DATABASE_URL with cloud billing RLS migrations applied"]
async fn billing_usage_postgres_single_scan_utc_truncation_and_concurrent_stripe_fetch() {
    let _pg_guard = pg_test_lock().lock().await;
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run PostgreSQL billing usage test");
    // Use a non-UTC session timezone to verify explicit UTC truncation in pg_daily_meter_events_in_window.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET TIME ZONE 'America/Sao_Paulo'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("connect to postgres");

    let oidc_seed = [0x71u8; 32];
    let oidc_pk = SigningKey::from_bytes(&oidc_seed)
        .verifying_key()
        .to_bytes();
    let oidc_cfg = OidcConfig {
        schema: OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://idp.arkhe.cloud".to_string(),
        audience: "arkhe-verify-api".to_string(),
        clock_skew_seconds: 60,
        jwks: vec![JwkEd25519 {
            kid: "k-pg-usage-1".to_string(),
            public_key_hex: hex::encode(oidc_pk),
            active: true,
        }],
    };
    let (billing_cfg, _) = make_commercial_configs("whsec_pg_usage_test_secret");

    let tenant_acme = "pg-usage-acme";
    let tenant_beta = "pg-usage-beta";
    for (tenant, customer) in [
        (tenant_acme, "cus_pg_usage_acme"),
        (tenant_beta, "cus_pg_usage_beta"),
    ] {
        arkhe_provenance_mcp::billing_api::pg_upsert_billing_account(
            &pool,
            &TenantBillingAccount {
                tenant_id: tenant.into(),
                stripe_customer_id: customer.into(),
                stripe_subscription_id: Some(format!("sub_{tenant}")),
                plan_tier: "pro".into(),
                status: "active".into(),
                updated_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            },
        )
        .await
        .expect("upsert tenant account");
    }

    // Include 2026-12-03T01:30:00Z, which is 2026-12-02 22:30:00 in America/Sao_Paulo (UTC-3),
    // to prove UTC day truncation is enforced independently of PostgreSQL session timezone.
    let nov_18 = Utc.with_ymd_and_hms(2026, 11, 18, 9, 0, 0).unwrap();
    let dec_02 = Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap();
    let dec_03_utc = Utc.with_ymd_and_hms(2026, 12, 3, 1, 30, 0).unwrap();
    for (idx, ts) in [nov_18, dec_02, dec_02, dec_03_utc].into_iter().enumerate() {
        arkhe_provenance_mcp::billing_api::pg_record_meter_event(
            &pool,
            &LedgerMeterEvent {
                tenant_id: tenant_acme.into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("pg-usage-idem-acme-{idx}"),
                receipt_id: format!("{:064x}", 30_000 + idx),
                overall: "PASS".into(),
                units: 1,
                recorded_at: ts,
                stripe_usage_record_id: None,
            },
        )
        .await
        .expect("record acme meter event");
    }
    arkhe_provenance_mcp::billing_api::pg_record_meter_event(
        &pool,
        &LedgerMeterEvent {
            tenant_id: tenant_beta.into(),
            seat: "beta-prod".into(),
            idempotency_key: "pg-usage-idem-beta-0".into(),
            receipt_id: format!("{:064x}", 39_999),
            overall: "PASS".into(),
            units: 1,
            recorded_at: dec_02,
            stripe_usage_record_id: None,
        },
    )
    .await
    .expect("record beta meter event");

    // Mark inserted rows synced so sibling meter-sync-worker tests sharing DATABASE_URL do not pick them up.
    let acme_synced: Vec<(String, String)> = (0..4)
        .map(|idx| {
            (
                format!("pg-usage-idem-acme-{idx}"),
                format!("mtr_ev_pg_usage_acme_{idx}"),
            )
        })
        .collect();
    arkhe_provenance_mcp::billing_api::pg_mark_meter_events_synced_batch(
        &pool,
        tenant_acme,
        &acme_synced,
    )
    .await
    .expect("mark acme events synced");
    arkhe_provenance_mcp::billing_api::pg_mark_meter_events_synced_batch(
        &pool,
        tenant_beta,
        &[(
            "pg-usage-idem-beta-0".to_string(),
            "mtr_ev_pg_usage_beta_0".to_string(),
        )],
    )
    .await
    .expect("mark beta event synced");

    // Verify pg_daily_meter_events_in_window + usage_buckets_from_daily matches pg_query_meter_usage_buckets
    // for both day and month granularities even under a non-UTC session timezone.
    let from_nov = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
    let to_dec = Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap();
    let daily_rows = arkhe_provenance_mcp::billing_api::pg_daily_meter_events_in_window(
        &pool,
        tenant_acme,
        from_nov,
        to_dec,
    )
    .await
    .expect("pg_daily_meter_events_in_window");
    let mut daily_map = BTreeMap::new();
    for row in daily_rows {
        *daily_map
            .entry(row.day_start.format("%Y-%m-%d").to_string())
            .or_insert(0) += row.local_units;
    }
    let expected_day = arkhe_provenance_mcp::billing_api::pg_query_meter_usage_buckets(
        &pool,
        tenant_acme,
        from_nov,
        to_dec,
        false,
    )
    .await
    .expect("pg_query_meter_usage_buckets day");
    let expected_month = arkhe_provenance_mcp::billing_api::pg_query_meter_usage_buckets(
        &pool,
        tenant_acme,
        from_nov,
        to_dec,
        true,
    )
    .await
    .expect("pg_query_meter_usage_buckets month");
    assert_eq!(
        arkhe_provenance_mcp::billing_api::usage_buckets_from_daily(&daily_map, false),
        expected_day
    );
    assert_eq!(
        arkhe_provenance_mcp::billing_api::usage_buckets_from_daily(&daily_map, true),
        expected_month
    );

    let day_bucket = |y: i32, m: u32, d: u32, val: u64| {
        let start = Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap().timestamp();
        MeterEventSummaryBucket {
            start_time: start,
            end_time: start + 86_400,
            aggregated_value: val,
        }
    };
    let mut stripe_buckets = BTreeMap::new();
    stripe_buckets.insert(
        "cus_pg_usage_acme".to_string(),
        vec![
            day_bucket(2026, 11, 18, 1),
            day_bucket(2026, 12, 2, 2),
            day_bucket(2026, 12, 3, 1),
        ],
    );
    stripe_buckets.insert(
        "cus_pg_usage_beta".to_string(),
        vec![day_bucket(2026, 12, 2, 1)],
    );
    let stripe_client = Arc::new(DelayedSummaryStripeClient::new(
        Duration::from_millis(80),
        stripe_buckets,
    ));

    let state = AppState {
        pool: Some(pool.clone()),
        cloud: CloudState {
            oidc: Some(oidc_cfg),
            stripe_billing: Some(billing_cfg),
            stripe_meter_id: Some("mtr_pg_test".to_string()),
            stripe_client: Some(stripe_client.clone()),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let addr = spawn_server(state).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let make_jwt = |tenant: &str| {
        format!(
            "Bearer {}",
            sign_oidc_jwt(
                "k-pg-usage-1",
                &OidcClaims {
                    iss: "https://idp.arkhe.cloud".into(),
                    aud: "arkhe-verify-api".into(),
                    sub: format!("user-{tenant}"),
                    jti: format!("jti-{tenant}-pg-usage"),
                    iat: now - 10,
                    nbf: Some(now - 10),
                    exp: now + 600,
                    tenant: tenant.into(),
                    seat: format!("{tenant}-prod"),
                    roles: vec!["billing_admin".into()],
                },
                oidc_seed,
            )
            .unwrap()
        )
    };
    let jwt_acme = make_jwt(tenant_acme);
    let jwt_beta = make_jwt(tenant_beta);

    let xact_before: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&pool)
    .await
    .expect("read xact_commit before");

    let (st_day, raw_day) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day&refresh=true",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_day, 200, "{raw_day}");

    let xact_after: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&pool)
    .await
    .expect("read xact_commit after");
    // Expected commits per request: 1 (load_tenant_account) + 1 (pg_daily_meter_events_in_window)
    // + 1 (pg_upsert_usage_rollup) + 1 (xact_before stat query) = 4 (down from 5 with duplicate scan).
    let xact_delta = xact_after - xact_before;
    assert!(
        xact_delta <= 4,
        "expected single billing_meter_events scan (xact_delta <= 4), got {xact_delta}"
    );
    let day_body: Value = serde_json::from_str(&raw_day).unwrap();
    assert_eq!(day_body["local_units"], 3);
    assert_eq!(day_body["total_units"], 3);
    assert_eq!(day_body["stripe_units"], 3);
    assert_eq!(day_body["reconciliation_status"], "reconciled");
    assert_eq!(day_body["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(day_body["buckets"][0]["bucket"], "2026-12-02");
    assert_eq!(day_body["buckets"][0]["units"], 2);
    assert_eq!(day_body["buckets"][1]["bucket"], "2026-12-03");
    assert_eq!(day_body["buckets"][1]["units"], 1);

    let (st_month, raw_month) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-11-01&to=2026-12-31&granularity=month&refresh=true",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_month, 200, "{raw_month}");
    let month_body: Value = serde_json::from_str(&raw_month).unwrap();
    assert_eq!(month_body["local_units"], 4);
    assert_eq!(month_body["total_units"], 4);
    assert_eq!(month_body["stripe_units"], 4);
    assert_eq!(month_body["buckets"][0]["bucket"], "2026-11");
    assert_eq!(month_body["buckets"][0]["units"], 1);
    assert_eq!(month_body["buckets"][1]["bucket"], "2026-12");
    assert_eq!(month_body["buckets"][1]["units"], 3);

    // Cross-tenant isolation under PostgreSQL FORCE RLS.
    let (st_spoof, _) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
        &[
            ("Authorization", &jwt_beta),
            ("X-Arkhe-Tenant", tenant_acme),
        ],
        "",
    )
    .await;
    assert_eq!(st_spoof, 403);

    let (st_beta, raw_beta) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
        &[("Authorization", &jwt_beta)],
        "",
    )
    .await;
    assert_eq!(st_beta, 200, "{raw_beta}");
    let beta_body: Value = serde_json::from_str(&raw_beta).unwrap();
    assert_eq!(beta_body["local_units"], 1);
    assert_eq!(beta_body["total_units"], 1);
    assert_eq!(beta_body["stripe_units"], 1);
}

#[tokio::test]
#[ignore = "requires DATABASE_URL with cloud billing RLS migrations applied"]
async fn api_key_verify_single_rtt_concurrent_coalesced_flush_and_revocation() {
    use arkhe_provenance_mcp::api_keys::{CreateApiKeyRequest, VerifyKeyError};
    use arkhe_provenance_mcp::ApiKeyStore;
    use sqlx::Row;

    let _pg_guard = pg_test_lock().lock().await;
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set for ignored PostgreSQL tests");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(32)
        .connect(&url)
        .await
        .expect("connect to postgres");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_a = format!("tenant-apikey-a-{suffix}");
    let tenant_b = format!("tenant-apikey-b-{suffix}");

    let writer_store = ApiKeyStore::new();
    let key_a = writer_store
        .create(
            Some(&pool),
            &tenant_a,
            "seat-a",
            &CreateApiKeyRequest {
                name: "concurrent-key-a".into(),
                seat: Some("seat-a".into()),
                scopes: Some(vec!["verify:read".into(), "billing:read".into()]),
                environment: Some("live".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create key_a");
    let key_b = writer_store
        .create(
            Some(&pool),
            &tenant_b,
            "seat-b",
            &CreateApiKeyRequest {
                name: "rotate-key-b".into(),
                seat: Some("seat-b".into()),
                scopes: Some(vec!["verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create key_b");

    // Helper to read last_used_at under RLS for a given tenant + key_id.
    async fn fetch_last_used(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        key_id: &str,
    ) -> Option<chrono::DateTime<Utc>> {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let row = sqlx::query("SELECT last_used_at FROM api_keys WHERE id = $1")
            .bind(key_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        row.get("last_used_at")
    }

    async fn fetch_api_keys_n_tup_upd(pool: &sqlx::PgPool) -> i64 {
        let _ = sqlx::query("SELECT pg_stat_clear_snapshot()")
            .execute(pool)
            .await;
        sqlx::query_scalar(
            "SELECT COALESCE(n_tup_upd, 0)::bigint FROM pg_stat_user_tables WHERE relname = 'api_keys'",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    // 1. Fresh pod instance (empty in-memory state) verifies WITHOUT x-arkhe-tenant
    //    and performs ZERO synchronous UPDATE statements.
    let fresh_store = Arc::new(ApiKeyStore::new());
    let upd_before = fetch_api_keys_n_tup_upd(&pool).await;
    let t_single = Utc::now();
    let verified = fresh_store
        .verify_secret(Some(&pool), None, &key_a.secret, t_single)
        .await
        .expect("fresh pod verify without tenant hint must succeed");
    assert_eq!(verified.id, key_a.key.id);
    assert_eq!(verified.tenant_id, tenant_a);
    assert_eq!(verified.seat, "seat-a");
    assert_eq!(verified.scopes, vec!["verify:read", "billing:read"]);

    // Wrong tenant hint must be rejected even though secret_hash matches.
    let wrong_hint = fresh_store
        .verify_secret(Some(&pool), Some(&tenant_b), &key_a.secret, Utc::now())
        .await;
    assert_eq!(wrong_hint, Err(VerifyKeyError::Invalid));

    // Confirm zero synchronous UPDATEs occurred.
    assert_eq!(
        fetch_last_used(&pool, &tenant_a, &key_a.key.id).await,
        None,
        "verify_secret must not synchronously UPDATE api_keys.last_used_at"
    );
    let upd_after_single = fetch_api_keys_n_tup_upd(&pool).await;
    assert_eq!(
        upd_after_single, upd_before,
        "verify_secret must execute 0 UPDATE statements on api_keys"
    );

    // 2. 32 concurrent verify_secret calls for the same key acquire zero RowExclusiveLock
    //    contention and coalesce into a single batched last_used_at update on flush.
    let base_ts = t_single + chrono::Duration::seconds(5);
    let mut handles = Vec::with_capacity(32);
    for i in 0..32i64 {
        let store = Arc::clone(&fresh_store);
        let pool_clone = pool.clone();
        let secret = key_a.secret.clone();
        let hint = if i % 2 == 0 {
            None
        } else {
            Some(tenant_a.clone())
        };
        let call_ts = base_ts + chrono::Duration::milliseconds(i * 10);
        handles.push(tokio::spawn(async move {
            store
                .verify_secret(Some(&pool_clone), hint.as_deref(), &secret, call_ts)
                .await
        }));
    }
    for h in handles {
        let res = h.await.expect("join concurrent verify task");
        assert!(res.is_ok(), "concurrent verify_secret failed: {res:?}");
    }

    assert_eq!(
        fresh_store.pending_last_used_count(),
        1,
        "32 concurrent verifications for one key must coalesce into 1 pending entry"
    );
    assert_eq!(
        fetch_last_used(&pool, &tenant_a, &key_a.key.id).await,
        None,
        "last_used_at must remain NULL until background flush runs"
    );
    let upd_after_32 = fetch_api_keys_n_tup_upd(&pool).await;
    assert_eq!(
        upd_after_32, upd_before,
        "32 concurrent verifications must perform 0 UPDATEs on api_keys"
    );

    // Flush once and verify exactly 1 coalesced row update with the latest timestamp.
    let flushed = fresh_store
        .flush_last_used_once(&pool)
        .await
        .expect("flush_last_used_once");
    assert_eq!(flushed, 1);
    assert_eq!(fresh_store.pending_last_used_count(), 0);
    let expected_latest = base_ts + chrono::Duration::milliseconds(31 * 10);
    let stored_ts = fetch_last_used(&pool, &tenant_a, &key_a.key.id)
        .await
        .expect("last_used_at populated after flush");
    assert!(
        (stored_ts - expected_latest).num_microseconds().unwrap().abs() <= 1_000,
        "stored last_used_at ({stored_ts}) should match latest coalesced timestamp ({expected_latest})"
    );

    // Monotonicity: flushing an older timestamp must NOT regress last_used_at in PostgreSQL.
    fresh_store.record_last_used(
        &tenant_a,
        &key_a.key.id,
        expected_latest - chrono::Duration::seconds(120),
    );
    fresh_store
        .flush_last_used_once(&pool)
        .await
        .expect("monotonic flush");
    let after_older = fetch_last_used(&pool, &tenant_a, &key_a.key.id)
        .await
        .unwrap();
    assert_eq!(
        after_older, stored_ts,
        "GREATEST must preserve monotonic last_used_at"
    );

    // 3. Background loop drains dirty entries on shutdown_rx.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let drain_store = Arc::new(ApiKeyStore::new());
    let handle = Arc::clone(&drain_store).spawn_last_used_flusher(
        Some(pool.clone()),
        Duration::from_secs(60),
        shutdown_rx,
    );
    let t_drain = Utc::now();
    drain_store
        .verify_secret(Some(&pool), None, &key_b.secret, t_drain)
        .await
        .expect("verify key_b on fresh store");
    assert_eq!(drain_store.pending_last_used_count(), 1);
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("flusher must exit promptly on shutdown")
        .expect("flusher task must not panic");
    assert_eq!(drain_store.pending_last_used_count(), 0);
    assert!(
        fetch_last_used(&pool, &tenant_b, &key_b.key.id)
            .await
            .is_some(),
        "shutdown drain must persist pending last_used_at to PostgreSQL"
    );

    // 4. Immediate revocation & rotation visibility across fresh pods (zero cache staleness).
    writer_store
        .revoke(Some(&pool), &tenant_a, &key_a.key.id)
        .await
        .expect("revoke key_a");
    let pod2 = ApiKeyStore::new();
    assert_eq!(
        pod2.verify_secret(Some(&pool), None, &key_a.secret, Utc::now())
            .await,
        Err(VerifyKeyError::Revoked),
        "revoked key must fail immediately on every pod"
    );

    let rotated = writer_store
        .rotate(Some(&pool), &tenant_b, &key_b.key.id, Some(60))
        .await
        .expect("rotate key_b");
    let during_grace = rotated.grace_expires_at - chrono::Duration::seconds(10);
    let after_grace = rotated.grace_expires_at + chrono::Duration::seconds(10);
    assert!(
        pod2.verify_secret(Some(&pool), None, &key_b.secret, during_grace)
            .await
            .is_ok(),
        "rotating key must remain valid within grace window"
    );
    assert_eq!(
        pod2.verify_secret(Some(&pool), None, &key_b.secret, after_grace)
            .await,
        Err(VerifyKeyError::Expired),
        "rotating key must expire once grace window elapses"
    );
    assert!(
        pod2.verify_secret(Some(&pool), None, &rotated.secret, Utc::now())
            .await
            .is_ok(),
        "newly rotated key must verify immediately on fresh pod without tenant hint"
    );
}

#[tokio::test]
async fn poisoned_billing_ledger_returns_http_503_and_worker_fails_closed_without_panic() {
    let webhook_secret = "whsec_poison_integration_test";
    let (stripe_billing, stripe_checkout) = make_commercial_configs(webhook_secret);
    let ledger = Arc::new(BillingLedger::new());
    let mock_stripe = Arc::new(MockStripeClient::new(0));

    let seed = [11u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let oidc_cfg = OidcConfig {
        schema: OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://auth.arkhe.example".to_string(),
        audience: "arkhe-verify".to_string(),
        jwks: vec![JwkEd25519 {
            kid: "k-poison".to_string(),
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            active: true,
        }],
        clock_skew_seconds: 30,
    };
    let now = now_unix();
    let jwt = sign_oidc_jwt(
        "k-poison",
        &OidcClaims {
            iss: "https://auth.arkhe.example".to_string(),
            sub: "user-poison-1".to_string(),
            aud: "arkhe-verify".to_string(),
            exp: now + 3600,
            nbf: Some(now - 10),
            iat: now,
            jti: "jti-poison-1".to_string(),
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

    // Envenena o mutex interno do BillingLedger.
    ledger.poison_for_test();

    // 1. GET /v1/billing/account -> 503 com código estruturado BILLING_LEDGER_UNAVAILABLE.
    let (status, body) = http_request(
        &addr,
        "GET",
        "/v1/billing/account",
        &[("Authorization", &auth_header)],
        "",
    )
    .await;
    assert_eq!(status, 503, "GET /v1/billing/account body={body}");
    let json_body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json_body["code"], "BILLING_LEDGER_UNAVAILABLE");

    // 2. GET /v1/billing/usage -> 503 com código estruturado BILLING_LEDGER_UNAVAILABLE.
    let (status, body) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage",
        &[("Authorization", &auth_header)],
        "",
    )
    .await;
    assert_eq!(status, 503, "GET /v1/billing/usage body={body}");
    let json_body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json_body["code"], "BILLING_LEDGER_UNAVAILABLE");

    // 3. GET /v1/billing/invoices -> 503 com código estruturado BILLING_LEDGER_UNAVAILABLE.
    let (status, body) = http_request(
        &addr,
        "GET",
        "/v1/billing/invoices",
        &[("Authorization", &auth_header)],
        "",
    )
    .await;
    assert_eq!(status, 503, "GET /v1/billing/invoices body={body}");
    let json_body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json_body["code"], "BILLING_LEDGER_UNAVAILABLE");

    // 4. POST /v1/verify (checa entitlement no BillingLedger) -> 503 sem panic.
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
            ("Idempotency-Key", "idem-poison-verify-1"),
        ],
        &verify_body,
    )
    .await;
    assert_eq!(status, 503, "POST /v1/verify body={body}");
    let json_body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json_body["code"], "BILLING_LEDGER_UNAVAILABLE");

    // 5. POST /v1/billing/webhooks/stripe -> 503 sem panic.
    let webhook_payload = serde_json::to_string(&json!({
        "id": "evt_poison_webhook_1",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_poison_1",
                "subscription": "sub_poison_1",
                "client_reference_id": "acme",
                "status": "complete",
                "metadata": { "tenant_id": "acme", "plan_tier": "pro" }
            }
        }
    }))
    .unwrap();
    let sig = sign_stripe_webhook_payload(webhook_secret, now, webhook_payload.as_bytes());
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &sig),
        ],
        &webhook_payload,
    )
    .await;
    assert_eq!(status, 503, "POST /v1/billing/webhooks/stripe body={body}");
    let json_body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json_body["code"], "BILLING_LEDGER_UNAVAILABLE");

    // 6. MeterSyncWorker falha de forma controlada sem panic.
    let worker = MeterSyncWorker::new(
        None,
        ledger.clone(),
        stripe_billing,
        mock_stripe,
        metrics.clone(),
    );
    let report = worker.flush_once().await;
    assert_eq!(report.flushed, 0);
    assert_eq!(report.failed, 1);
    assert_eq!(metrics.meter_sync_failed.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn stripe_webhook_http_rejects_overflow_timestamps_duplicate_t_and_oversized_header() {
    let webhook_secret = "whsec_hardening_http_test";
    let (stripe_billing, stripe_checkout) = make_commercial_configs(webhook_secret);
    let ledger = Arc::new(BillingLedger::new());
    let mock_stripe = Arc::new(MockStripeClient::new(0));

    let state = AppState {
        cloud: CloudState {
            stripe_billing: Some(stripe_billing),
            stripe_checkout: Some(stripe_checkout),
            stripe_client: Some(mock_stripe),
            billing_ledger: Some(ledger.clone()),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let metrics = state.cloud.metrics.clone();
    let addr = spawn_server(state).await;

    let payload = serde_json::to_string(&json!({
        "id": "evt_hardening_http_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_hardening_acme",
                "subscription": "sub_hardening_001",
                "metadata": {
                    "tenant_id": "acme-hardening",
                    "plan_tier": "pro"
                }
            }
        }
    }))
    .unwrap();

    let now = now_unix();
    let valid_sig = sign_stripe_webhook_payload(webhook_secret, now, payload.as_bytes());
    let min_sig = sign_stripe_webhook_payload(webhook_secret, i64::MIN, payload.as_bytes());
    let wrap_ts = now.wrapping_sub(i64::MIN);
    let wrap_sig = sign_stripe_webhook_payload(webhook_secret, wrap_ts, payload.as_bytes());
    let dup_t_sig = format!("t={},{}", now - 1_000, valid_sig);
    let oversized_sig = format!(
        "{valid_sig},v0={}",
        "a".repeat(MAX_STRIPE_SIGNATURE_HEADER_BYTES)
    );

    for (label, sig) in [
        ("timestamp i64::MIN", min_sig),
        ("timestamp now.wrapping_sub(i64::MIN)", wrap_sig),
        ("campo t= duplicado", dup_t_sig),
        ("cabeçalho acima do teto de bytes", oversized_sig),
    ] {
        let (status, body) = http_request(
            &addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[
                ("Content-Type", "application/json"),
                ("Stripe-Signature", &sig),
            ],
            &payload,
        )
        .await;
        assert_eq!(
            status, 401,
            "caso '{label}' deve retornar HTTP 401 (sem panic ou bypass), obteve status={status}, body={body}"
        );
        assert!(
            ledger.get_account("acme-hardening").unwrap().is_none(),
            "caso '{label}' não pode ativar a conta no ledger"
        );
    }

    assert_eq!(
        metrics.webhook_rejected.load(Ordering::Relaxed),
        4,
        "todos os 4 casos malformados devem incrementar webhook_rejected"
    );

    // Controle positivo: cabeçalho válido ativa o tenant normalmente.
    let (status, body) = http_request(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &valid_sig),
        ],
        &payload,
    )
    .await;
    assert_eq!(status, 200, "webhook válido deve retornar 200, body={body}");
    let acct = ledger
        .get_account("acme-hardening")
        .unwrap()
        .expect("webhook válido deve ativar tenant");
    assert_eq!(acct.status, "active");
}

#[tokio::test]
async fn stripe_webhook_rejects_malformed_overflow_duplicate_and_excess_signatures() {
    let webhook_secret = "whsec_hardening_test_secret";
    let (stripe_billing, stripe_checkout) = make_commercial_configs(webhook_secret);
    let ledger = Arc::new(BillingLedger::default());
    let mock_stripe = Arc::new(MockStripeClient::new(0));

    let state = AppState {
        cloud: CloudState {
            stripe_billing: Some(stripe_billing),
            stripe_checkout: Some(stripe_checkout),
            stripe_client: Some(mock_stripe),
            billing_ledger: Some(ledger),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let metrics = state.cloud.metrics.clone();
    let addr = spawn_server(state).await;

    let payload = serde_json::to_string(&json!({
        "id": "evt_hardening_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_hardening_1",
                "subscription": "sub_hardening_1",
                "metadata": { "tenant_id": "acme", "plan_tier": "pro" }
            }
        }
    }))
    .unwrap();

    let now = now_unix();
    let valid_sig_header = sign_stripe_webhook_payload(webhook_secret, now, payload.as_bytes());
    let valid_v1 = valid_sig_header
        .split(',')
        .find_map(|part| part.strip_prefix("v1="))
        .unwrap()
        .to_string();
    let dummy_v1 = "aa".repeat(32);

    let wrapped_ts = now.wrapping_sub(i64::MIN);
    let mut excess_v1_parts = vec![format!("t={now}")];
    for _ in 0..MAX_STRIPE_WEBHOOK_SIGNATURES {
        excess_v1_parts.push(format!("v1={dummy_v1}"));
    }
    excess_v1_parts.push(format!("v1={valid_v1}"));
    let excess_v1_header = excess_v1_parts.join(",");

    let rejected_cases = [
        (
            "i64::MIN timestamp",
            format!("t={},v1={dummy_v1}", i64::MIN),
        ),
        (
            "now.wrapping_sub(i64::MIN) timestamp",
            format!("t={wrapped_ts},v1={dummy_v1}"),
        ),
        (
            "duplicate t= field with valid v1",
            format!("t={now},t={now},v1={valid_v1}"),
        ),
        (
            "malformed non-hex v1 alongside valid v1",
            format!("t={now},v1=zzzz,v1={valid_v1}"),
        ),
        (
            "uppercase hex v1 alongside valid v1",
            format!("t={now},v1={},v1={valid_v1}", valid_v1.to_ascii_uppercase()),
        ),
        ("excess v1 signatures (>16)", excess_v1_header),
    ];

    for (idx, (label, header)) in rejected_cases.iter().enumerate() {
        let (status, body) = http_request(
            &addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[
                ("Content-Type", "application/json"),
                ("Stripe-Signature", header),
            ],
            &payload,
        )
        .await;
        assert_eq!(
            status, 401,
            "caso '{label}' deveria retornar HTTP 401 sem panic; body={body}"
        );
        assert_eq!(
            metrics.webhook_rejected.load(Ordering::Relaxed),
            (idx + 1) as u64,
            "caso '{label}' deveria incrementar webhook_rejected"
        );
    }
}
