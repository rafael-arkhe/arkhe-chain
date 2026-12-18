use arkhe_platform::{
    BillingLedger, OidcClaims, OidcConfig, StripeCheckoutConfig, StripeUsagePayload,
    TenantBillingAccount,
};
use arkhe_provenance_mcp::billing_api::{
    is_anchoring_allowed_status, CreateCheckoutParams, StripeApiClient, StripeApiError,
    StripeCheckoutSession, StripeCustomer, StripePortalSession,
};
use arkhe_provenance_mcp::{router_with, AppState, CloudState, MetricsRegistry};
use chrono::Utc;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct MockStripeClient;

impl StripeApiClient for MockStripeClient {
    fn create_customer<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCustomer>> + Send + 'a>> {
        Box::pin(async move {
            Ok(StripeCustomer {
                id: format!("cus_{tenant_id}"),
            })
        })
    }

    fn create_checkout_session<'a>(
        &'a self,
        params: CreateCheckoutParams,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCheckoutSession>> + Send + 'a>> {
        Box::pin(async move {
            Ok(StripeCheckoutSession {
                id: format!("cs_{}_{}", params.tenant_id, params.plan_tier),
                url: format!(
                    "https://checkout.stripe.com/c/pay/{}_{}",
                    params.tenant_id, params.plan_tier
                ),
            })
        })
    }

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        _return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>> {
        Box::pin(async move {
            Ok(StripePortalSession {
                id: format!("bps_{customer_id}"),
                url: format!("https://billing.stripe.com/p/session/{customer_id}"),
            })
        })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        Box::pin(async move { Ok(format!("mtr_{}", payload.identifier)) })
    }
}

fn build_oidc_and_jwt(tenant: &str) -> (OidcConfig, String) {
    let seed = [7u8; 32];
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pk_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let oidc = OidcConfig {
        schema: arkhe_platform::OIDC_CONFIG_SCHEMA.to_string(),
        issuer: "https://idp.arkhe.test".to_string(),
        audience: "arkhe-provenance-mcp".to_string(),
        clock_skew_seconds: 60,
        jwks: vec![arkhe_platform::JwkEd25519 {
            kid: "idp-1".to_string(),
            public_key_hex: pk_hex,
            active: true,
        }],
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = OidcClaims {
        iss: oidc.issuer.clone(),
        aud: oidc.audience.clone(),
        sub: format!("svc-{tenant}"),
        jti: format!("jti-{tenant}-1"),
        iat: now - 10,
        nbf: Some(now - 10),
        exp: now + 600,
        tenant: tenant.to_string(),
        seat: format!("{tenant}-prod"),
        roles: vec!["owner".to_string()],
    };
    let token = arkhe_platform::sign_oidc_jwt("idp-1", &claims, seed).unwrap();
    (oidc, format!("Bearer {token}"))
}

#[test]
fn anchoring_allowed_accepts_active_and_trialing_only() {
    assert!(is_anchoring_allowed_status("active"));
    assert!(is_anchoring_allowed_status("trialing"));
    for blocked in [
        "incomplete",
        "incomplete_expired",
        "past_due",
        "canceled",
        "unpaid",
        "paused",
        "unconfigured",
    ] {
        assert!(
            !is_anchoring_allowed_status(blocked),
            "expected status '{blocked}' to block anchoring"
        );
    }
}

#[tokio::test]
async fn mounted_billing_api_routes_enforce_auth_and_compute_entitlements() {
    let (oidc, auth_header) = build_oidc_and_jwt("org-acme-br");
    let ledger = Arc::new(BillingLedger::new());
    let checkout_cfg = StripeCheckoutConfig {
        api_base_url: "https://api.stripe.com".to_string(),
        secret_key: "sk_live_mock_only".to_string(),
        allowed_redirect_origins: vec!["http://127.0.0.1:3003".to_string()],
        starter_price_id: "price_starter_brl".to_string(),
        pro_price_id: "price_pro_brl".to_string(),
        enterprise_price_id: "price_enterprise_brl".to_string(),
    };
    let state = AppState {
        pool: None,
        platform: None,
        caller_auth: None,
        tenant_rosters: None,
        wormgraph: Arc::new(arkhe_wormgraph::WormGraph::new()),
        cloud: CloudState {
            oidc: Some(oidc),
            kms_keyring: None,
            revocations: None,
            rate_limiter: None,
            stripe_billing: None,
            stripe_checkout: Some(checkout_cfg),
            stripe_client: Some(Arc::new(MockStripeClient)),
            billing_ledger: Some(Arc::clone(&ledger)),
            metrics: Arc::new(MetricsRegistry::default()),
            ..CloudState::default()
        },
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router_with(state)).await.unwrap();
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. GET /v1/billing/plans returns live commercial tiers.
    let plans_resp = client
        .get(format!("{base}/v1/billing/plans"))
        .send()
        .await
        .unwrap();
    assert_eq!(plans_resp.status(), 200);
    let plans_json: Value = plans_resp.json().await.unwrap();
    assert_eq!(plans_json["schema"], "arkhe-billing-plans/v1");
    let plans = plans_json["plans"].as_array().unwrap();
    assert_eq!(plans.len(), 3);
    assert_eq!(plans[0]["tier"], "starter");
    assert_eq!(plans[0]["stripe_price_id"], "price_starter_brl");
    assert_eq!(plans[1]["tier"], "pro");
    assert_eq!(plans[1]["stripe_price_id"], "price_pro_brl");

    // 2. GET /v1/billing/account requires authentication.
    let unauth = client
        .get(format!("{base}/v1/billing/account"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // 3. Before any customer exists, GET /v1/billing/account returns 404.
    let missing = client
        .get(format!("{base}/v1/billing/account"))
        .header("Authorization", &auth_header)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);

    // 4. POST /v1/billing/checkout-sessions creates customer + hosted checkout URL scoped to JWT tenant.
    let checkout_resp = client
        .post(format!("{base}/v1/billing/checkout-sessions"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "plan_tier": "pro",
            "success_url": "http://127.0.0.1:3003/faturamento?billing=success",
            "cancel_url": "http://127.0.0.1:3003/faturamento?billing=canceled",
            "currency": "BRL"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(checkout_resp.status(), 200);
    let checkout_json: Value = checkout_resp.json().await.unwrap();
    assert_eq!(checkout_json["tenant_id"], "org-acme-br");
    assert_eq!(checkout_json["stripe_customer_id"], "cus_org-acme-br");
    assert_eq!(
        checkout_json["url"],
        "https://checkout.stripe.com/c/pay/org-acme-br_pro"
    );

    // 5. Incomplete account reports anchoring_allowed: false.
    let incomplete_resp = client
        .get(format!("{base}/v1/billing/account"))
        .header("Authorization", &auth_header)
        .send()
        .await
        .unwrap();
    assert_eq!(incomplete_resp.status(), 200);
    let incomplete_json: Value = incomplete_resp.json().await.unwrap();
    assert_eq!(incomplete_json["status"], "incomplete");
    assert_eq!(incomplete_json["anchoring_allowed"], false);

    // 6. Trialing and active accounts report anchoring_allowed: true.
    for entitled_status in ["trialing", "active"] {
        ledger
            .upsert_account(TenantBillingAccount {
                tenant_id: "org-acme-br".to_string(),
                stripe_customer_id: "cus_org-acme-br".to_string(),
                stripe_subscription_id: Some("sub_acme_1".to_string()),
                plan_tier: "pro".to_string(),
                status: entitled_status.to_string(),
                updated_at: Utc::now(),
            })
            .unwrap();
        let acc_resp = client
            .get(format!("{base}/v1/billing/account"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .unwrap();
        assert_eq!(acc_resp.status(), 200);
        let acc_json: Value = acc_resp.json().await.unwrap();
        assert_eq!(acc_json["status"], entitled_status);
        assert_eq!(acc_json["anchoring_allowed"], true);
    }

    // 7. POST /v1/billing/portal-sessions returns a Stripe Customer Portal URL.
    let portal_resp = client
        .post(format!("{base}/v1/billing/portal-sessions"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "return_url": "http://127.0.0.1:3003/faturamento"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(portal_resp.status(), 200);
    let portal_json: Value = portal_resp.json().await.unwrap();
    assert_eq!(portal_json["tenant_id"], "org-acme-br");
    assert_eq!(
        portal_json["url"],
        "https://billing.stripe.com/p/session/cus_org-acme-br"
    );
}

#[tokio::test]
async fn billing_put_alerts_rejects_unconfigured_email_and_private_webhook_urls() {
    let (oidc, auth_header) = build_oidc_and_jwt("org-alerts-ssrf");
    let state = AppState {
        pool: None,
        platform: None,
        caller_auth: None,
        tenant_rosters: None,
        wormgraph: Arc::new(arkhe_wormgraph::WormGraph::new()),
        cloud: CloudState {
            oidc: Some(oidc.clone()),
            alert_email_relay_url: None,
            metrics: Arc::new(MetricsRegistry::default()),
            ..CloudState::default()
        },
    };

    let app = router_with(state.clone()).merge(
        axum::Router::new()
            .route(
                "/v1/billing/alerts",
                axum::routing::get(arkhe_provenance_mcp::billing_api::billing_get_alerts_http)
                    .put(arkhe_provenance_mcp::billing_api::billing_put_alerts_http),
            )
            .with_state(state),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Unconfigured email channel must be rejected fail-closed with HTTP 400.
    let email_resp = client
        .put(format!("{base}/v1/billing/alerts"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "thresholds": [
                {
                    "threshold_percent": 80,
                    "enabled": true,
                    "channel": "email",
                    "destination": "ops@example.com"
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(email_resp.status(), 400);
    let email_body: Value = email_resp.json().await.unwrap();
    assert!(
        email_body["error"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("email"),
        "expected clear email relay error message, got: {email_body}"
    );

    // 2. Private, loopback, link-local/metadata, and localhost webhook URLs must be rejected with HTTP 400.
    for unsafe_url in [
        "http://127.0.0.1:8080/hook",
        "http://10.0.0.5/hook",
        "http://192.168.1.10/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/hook",
        "http://localhost:9000/hook",
    ] {
        let resp = client
            .put(format!("{base}/v1/billing/alerts"))
            .header("Authorization", &auth_header)
            .json(&json!({
                "thresholds": [
                    {
                        "threshold_percent": 80,
                        "enabled": true,
                        "channel": "webhook",
                        "destination": unsafe_url
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "expected HTTP 400 for unsafe webhook URL {unsafe_url}"
        );
    }

    // 3. Valid public HTTPS webhook URL succeeds with HTTP 200.
    let ok_resp = client
        .put(format!("{base}/v1/billing/alerts"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "thresholds": [
                {
                    "threshold_percent": 80,
                    "enabled": true,
                    "channel": "webhook",
                    "destination": "https://hooks.example.com/arkhe-quota"
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);

    // 4. When alert_email_relay_url IS configured, channel = "email" is accepted.
    let state_with_relay = AppState {
        pool: None,
        platform: None,
        caller_auth: None,
        tenant_rosters: None,
        wormgraph: Arc::new(arkhe_wormgraph::WormGraph::new()),
        cloud: CloudState {
            oidc: Some(oidc),
            alert_email_relay_url: Some("https://relay.example.com/send".to_string()),
            metrics: Arc::new(MetricsRegistry::default()),
            ..CloudState::default()
        },
    };
    let app_relay = router_with(state_with_relay.clone()).merge(
        axum::Router::new()
            .route(
                "/v1/billing/alerts",
                axum::routing::get(arkhe_provenance_mcp::billing_api::billing_get_alerts_http)
                    .put(arkhe_provenance_mcp::billing_api::billing_put_alerts_http),
            )
            .with_state(state_with_relay),
    );
    let listener_relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_relay = listener_relay.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener_relay, app_relay).await.unwrap();
    });
    let relay_resp = client
        .put(format!("http://{addr_relay}/v1/billing/alerts"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "thresholds": [
                {
                    "threshold_percent": 90,
                    "enabled": true,
                    "channel": "email",
                    "destination": "ops@example.com"
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(relay_resp.status(), 200);
}
