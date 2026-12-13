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
    commercial_plans, sign_oidc_jwt, sign_stripe_webhook_payload, BillingLedger, JwkEd25519,
    LedgerMeterEvent, OidcClaims, OidcConfig, StripeBillingConfig, StripeCheckoutConfig,
    StripeUsagePayload, StripeWebhookEvent, StripeWebhookInvoiceData, TenantBillingAccount,
    OIDC_CONFIG_SCHEMA,
};
use arkhe_provenance_mcp::billing_api::{
    CreateCheckoutParams, MeterEventSummaryBucket, MeterEventSummaryRequest,
    MeterEventSummaryResponse, StripeApiClient, StripeApiError, StripeCheckoutSession,
    StripeCustomer, StripeInvoiceRecord, StripePortalSession, StripeSummaryCache,
};
use arkhe_provenance_mcp::meter_worker::{
    AlertNotifier, MeterSyncWorker, QuotaAlertEvaluator, QuotaAlertNotification, QuotaAlertRule,
    QuotaAlertStore, RetryPolicy,
};
use arkhe_provenance_mcp::{router_with, AppState, CloudState, MetricsRegistry};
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

struct SummaryAndInvoiceMockClient {
    fail_summaries: std::sync::atomic::AtomicBool,
    summary_total: u64,
    invoices: Vec<StripeInvoiceRecord>,
}

impl StripeApiClient for SummaryAndInvoiceMockClient {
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
        let id = format!("mtr_ev_{}", payload.identifier);
        Box::pin(async move { Ok(id) })
    }

    fn get_meter_event_summaries<'a>(
        &'a self,
        req: &'a MeterEventSummaryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<MeterEventSummaryResponse, StripeApiError>> + Send + 'a>>
    {
        if self.fail_summaries.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(StripeApiError::transient(
                    Some(429),
                    "stripe rate limit exceeded",
                ))
            });
        }
        let total_units = self.summary_total;
        let start_time = req.start_time;
        let end_time = req.end_time;
        Box::pin(async move {
            Ok(MeterEventSummaryResponse {
                total_units,
                buckets: vec![MeterEventSummaryBucket {
                    start_time,
                    end_time,
                    aggregated_value: total_units,
                }],
                fetched_at: Utc::now().timestamp(),
            })
        })
    }

    fn list_customer_invoices<'a>(
        &'a self,
        _stripe_customer_id: &'a str,
        _limit: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StripeInvoiceRecord>, StripeApiError>> + Send + 'a>>
    {
        let out = self.invoices.clone();
        Box::pin(async move { Ok(out) })
    }
}

#[tokio::test]
async fn usage_reconciliation_stale_fallback_invoice_urls_and_quota_alerts_end_to_end() {
    let oidc_seed = [0x71u8; 32];
    let oidc_sk = SigningKey::from_bytes(&oidc_seed);
    let oidc_pk = hex::encode(oidc_sk.verifying_key().to_bytes());
    let oidc_cfg = OidcConfig {
        schema: OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://idp.arkhe.cloud".to_string(),
        audience: "arkhe-verify-api".to_string(),
        clock_skew_seconds: 60,
        jwks: vec![JwkEd25519 {
            kid: "k-alerts-1".to_string(),
            public_key_hex: oidc_pk,
            active: true,
        }],
    };
    let billing_cfg = StripeBillingConfig {
        stripe_account_id: "acct_arkhe_test".to_string(),
        webhook_secret: "whsec_alerts_test_secret_12345".to_string(),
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
            stripe_customer_id: "cus_acme_alerts".into(),
            stripe_subscription_id: Some("sub_acme_alerts".into()),
            plan_tier: "starter".into(),
            status: "active".into(),
            updated_at: Utc::now(),
        })
        .unwrap();
    let dec_03 = Utc.with_ymd_and_hms(2026, 12, 3, 12, 0, 0).unwrap();
    for i in 0..8_400u64 {
        ledger
            .record_event(LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("idem-rec-{i}"),
                receipt_id: format!("{i:064x}"),
                overall: "PASS".into(),
                units: 1,
                recorded_at: dec_03,
                stripe_usage_record_id: None,
            })
            .unwrap();
    }
    ledger
        .apply_webhook(
            &StripeWebhookEvent {
                id: "evt_inv_pdf_1".into(),
                event_type: "invoice.paid".into(),
                data: StripeWebhookInvoiceData {
                    stripe_invoice_id: "in_acme_pdf_1".into(),
                    stripe_customer_id: "cus_acme_alerts".into(),
                    stripe_payment_intent_id: Some("pi_pdf_1".into()),
                    tenant_id: "acme".into(),
                    currency: "USD".into(),
                    amount_paid_minor: 210_000,
                    paid_at: Some(dec_03),
                    hosted_invoice_url: Some("https://invoice.stripe.com/i/acct/in_acme_pdf_1".into()),
                    invoice_pdf_url: Some("https://pay.stripe.com/invoice/in_acme_pdf_1/pdf".into()),
                    ..Default::default()
                },
            },
            &billing_cfg,
        )
        .unwrap();

    let mock_client = Arc::new(SummaryAndInvoiceMockClient {
        fail_summaries: std::sync::atomic::AtomicBool::new(false),
        summary_total: 8_350,
        invoices: vec![],
    });
    let state = AppState {
        cloud: CloudState {
            oidc: Some(oidc_cfg),
            stripe_billing: Some(billing_cfg),
            stripe_client: Some(mock_client.clone()),
            stripe_meter_id: Some("mtr_test_123".into()),
            summary_cache: Arc::new(StripeSummaryCache::new(Duration::from_secs(60), 64)),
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
    let jwt_acme = format!(
        "Bearer {}",
        sign_oidc_jwt(
            "k-alerts-1",
            &OidcClaims {
                iss: "https://idp.arkhe.cloud".into(),
                aud: "arkhe-verify-api".into(),
                sub: "user-acme".into(),
                jti: "jti-acme-alerts".into(),
                iat: now - 10,
                nbf: Some(now - 10),
                exp: now + 600,
                tenant: "acme".into(),
                seat: "acme-prod".into(),
                roles: vec!["billing_admin".into()],
            },
            oidc_seed,
        )
        .unwrap()
    );

    // 1. Healthy Stripe summary reconciliation returns reconciled state.
    let (st1, raw1) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?cycle=2026-12",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st1, 200, "{raw1}");
    let u1: Value = serde_json::from_str(&raw1).unwrap();
    assert_eq!(u1["local_units"], 8_400);
    assert_eq!(u1["stripe_units"], 8_350);
    assert_eq!(u1["divergence_units"], 50);
    assert_eq!(u1["stale"], false);
    assert_eq!(u1["reconciliation_status"], "reconciled");

    // 2. Simulated Stripe 429 on forced refresh degrades gracefully to HTTP 200 + stale: true.
    mock_client.fail_summaries.store(true, Ordering::SeqCst);
    let (st2, raw2) = http_request(
        &addr,
        "GET",
        "/v1/billing/usage?cycle=2026-12&refresh=true",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st2, 200, "{raw2}");
    let u2: Value = serde_json::from_str(&raw2).unwrap();
    assert_eq!(u2["local_units"], 8_400);
    assert_eq!(u2["stripe_units"], 8_350);
    assert_eq!(u2["stale"], true);
    assert_eq!(u2["reconciliation_status"], "stale");

    // 3. Invoices endpoint returns persisted hosted_invoice_url and invoice_pdf_url.
    let (st_inv, raw_inv) = http_request(
        &addr,
        "GET",
        "/v1/billing/invoices",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_inv, 200, "{raw_inv}");
    let inv: Value = serde_json::from_str(&raw_inv).unwrap();
    assert_eq!(
        inv["invoices"][0]["hosted_invoice_url"],
        "https://invoice.stripe.com/i/acct/in_acme_pdf_1"
    );
    assert_eq!(
        inv["invoices"][0]["invoice_pdf_url"],
        "https://pay.stripe.com/invoice/in_acme_pdf_1/pdf"
    );

    // 4. PUT /v1/billing/alerts rejects invalid threshold (0 and 101) and cross-tenant payload (403).
    let (st_zero, _) = http_request(
        &addr,
        "PUT",
        "/v1/billing/alerts",
        &[("Authorization", &jwt_acme), ("Content-Type", "application/json")],
        r#"{"thresholds":[{"threshold_percent":0,"enabled":true,"channel":"email","destination":"fin@acme.io"}]}"#,
    )
    .await;
    assert_eq!(st_zero, 400);

    let (st_over, _) = http_request(
        &addr,
        "PUT",
        "/v1/billing/alerts",
        &[("Authorization", &jwt_acme), ("Content-Type", "application/json")],
        r#"{"thresholds":[{"threshold_percent":101,"enabled":true,"channel":"email","destination":"fin@acme.io"}]}"#,
    )
    .await;
    assert_eq!(st_over, 400);

    let (st_xtenant, _) = http_request(
        &addr,
        "PUT",
        "/v1/billing/alerts",
        &[("Authorization", &jwt_acme), ("Content-Type", "application/json")],
        r#"{"tenant_id":"beta","thresholds":[{"threshold_percent":80,"enabled":true,"channel":"email","destination":"fin@acme.io"}]}"#,
    )
    .await;
    assert_eq!(st_xtenant, 403);

    // 5. Valid PUT persists and GET returns sorted rules.
    let (st_put, raw_put) = http_request(
        &addr,
        "PUT",
        "/v1/billing/alerts",
        &[("Authorization", &jwt_acme), ("Content-Type", "application/json")],
        r#"{"thresholds":[{"threshold_percent":100,"enabled":true,"channel":"webhook","destination":"https://hooks.acme.io/billing"},{"threshold_percent":80,"enabled":true,"channel":"email","destination":"fin@acme.io"}]}"#,
    )
    .await;
    assert_eq!(st_put, 200, "{raw_put}");
    let put_body: Value = serde_json::from_str(&raw_put).unwrap();
    assert_eq!(put_body["thresholds"][0]["threshold_percent"], 80);
    assert_eq!(put_body["thresholds"][1]["threshold_percent"], 100);

    let (st_get, raw_get) = http_request(
        &addr,
        "GET",
        "/v1/billing/alerts",
        &[("Authorization", &jwt_acme)],
        "",
    )
    .await;
    assert_eq!(st_get, 200, "{raw_get}");
    let get_body: Value = serde_json::from_str(&raw_get).unwrap();
    assert_eq!(get_body["thresholds"].as_array().unwrap().len(), 2);
}

#[derive(Default)]
struct RecordingNotifier {
    sent: Mutex<Vec<QuotaAlertNotification>>,
}

impl AlertNotifier for RecordingNotifier {
    fn notify(&self, notification: &QuotaAlertNotification) {
        self.sent.lock().unwrap().push(notification.clone());
    }
}

#[tokio::test]
async fn quota_alert_evaluator_fires_idempotently_once_per_threshold_per_cycle() {
    let ledger = Arc::new(BillingLedger::new());
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap();
    ledger
        .upsert_account(TenantBillingAccount {
            tenant_id: "acme".into(),
            stripe_customer_id: "cus_acme_eval".into(),
            stripe_subscription_id: Some("sub_acme_eval".into()),
            plan_tier: "starter".into(),
            status: "active".into(),
            updated_at: now,
        })
        .unwrap();
    for i in 0..8_500u64 {
        ledger
            .record_event(LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("idem-eval-{i}"),
                receipt_id: format!("{i:064x}"),
                overall: "PASS".into(),
                units: 1, // 8,500 total = 85% of starter's 10,000 included_units
                recorded_at: now,
                stripe_usage_record_id: None,
            })
            .unwrap();
    }

    let alerts = Arc::new(QuotaAlertStore::new());
    alerts.set_rules(
        "acme",
        vec![
            QuotaAlertRule {
                threshold_percent: 80,
                enabled: true,
                channel: "email".into(),
                destination: "fin@acme.io".into(),
                last_triggered_cycle: None,
                last_triggered_at: None,
            },
            QuotaAlertRule {
                threshold_percent: 100,
                enabled: true,
                channel: "webhook".into(),
                destination: "https://hooks.acme.io/quota".into(),
                last_triggered_cycle: None,
                last_triggered_at: None,
            },
        ],
    );
    let notifier = Arc::new(RecordingNotifier::default());
    let metrics = Arc::new(MetricsRegistry::default());
    let plans = commercial_plans("USD", String::new(), String::new(), String::new());
    let evaluator = QuotaAlertEvaluator::new(
        None,
        ledger,
        plans,
        alerts,
        notifier.clone(),
        metrics.clone(),
    );

    let r1 = evaluator.evaluate_at(now).await;
    assert_eq!(r1.tenants_checked, 1);
    assert_eq!(r1.alerts_triggered, 1);
    assert_eq!(r1.alerts_skipped_idempotent, 0);
    assert_eq!(notifier.sent.lock().unwrap().len(), 1);
    assert_eq!(notifier.sent.lock().unwrap()[0].threshold_percent, 80);

    // Second pass in the same cycle must be skipped idempotently.
    let r2 = evaluator.evaluate_at(now).await;
    assert_eq!(r2.alerts_triggered, 0);
    assert_eq!(r2.alerts_skipped_idempotent, 1);
    assert_eq!(notifier.sent.lock().unwrap().len(), 1);
    assert!(metrics
        .render_prometheus()
        .contains("arkhe_billing_quota_alerts_triggered_total 1"));
}
