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
    let state_no_relay = AppState {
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

    let app_no_relay = router_with(state_no_relay.clone()).merge(
        axum::Router::new()
            .route(
                "/v1/billing/alerts",
                axum::routing::get(arkhe_provenance_mcp::billing_api::billing_get_alerts_http)
                    .put(arkhe_provenance_mcp::billing_api::billing_put_alerts_http),
            )
            .with_state(state_no_relay),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app_no_relay).await.unwrap();
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Fail-closed: email channel MUST be rejected with HTTP 400 when ARKHE_ALERT_EMAIL_RELAY_URL is not configured.
    let email_resp = client
        .put(format!("{base}/v1/billing/alerts"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "thresholds": [
                {
                    "threshold_percent": 80,
                    "enabled": true,
                    "channel": "email",
                    "destination": "financeiro@arkhe.example"
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        email_resp.status(),
        400,
        "expected HTTP 400 when email relay is unconfigured"
    );
    let email_err: Value = email_resp.json().await.unwrap();
    assert!(
        email_err["error"]
            .as_str()
            .unwrap_or("")
            .contains("ARKHE_ALERT_EMAIL_RELAY_URL"),
        "unexpected error body: {email_err}"
    );

    // 2. SSRF guard: loopback, private, link-local, and cloud metadata webhook URLs MUST be rejected with HTTP 400.
    for blocked_url in [
        "http://127.0.0.1:8080/webhook",
        "http://localhost:9000/webhook",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/hook",
        "http://172.16.0.1/hook",
        "http://192.168.1.10/hook",
        "http://[::1]:8080/hook",
        "http://metadata.google.internal/computeMetadata/v1/",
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
                        "destination": blocked_url
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "expected HTTP 400 for private/metadata webhook URL '{blocked_url}'"
        );
    }

    // 3. Valid public HTTPS webhook URL is accepted with HTTP 200.
    let ok_webhook = client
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
    assert_eq!(ok_webhook.status(), 200);

    // 4. When email relay IS configured, email alert rules are accepted with HTTP 200.
    let state_with_relay = AppState {
        pool: None,
        platform: None,
        caller_auth: None,
        tenant_rosters: None,
        wormgraph: Arc::new(arkhe_wormgraph::WormGraph::new()),
        cloud: CloudState {
            oidc: Some(oidc),
            alert_email_relay_url: Some("https://relay.example.com/send".into()),
            metrics: Arc::new(MetricsRegistry::default()),
            ..CloudState::default()
        },
    };
    let app_with_relay = router_with(state_with_relay.clone()).merge(
        axum::Router::new()
            .route(
                "/v1/billing/alerts",
                axum::routing::get(arkhe_provenance_mcp::billing_api::billing_get_alerts_http)
                    .put(arkhe_provenance_mcp::billing_api::billing_put_alerts_http),
            )
            .with_state(state_with_relay),
    );
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(relay_listener, app_with_relay).await.unwrap();
    });
    let ok_email = client
        .put(format!("http://{relay_addr}/v1/billing/alerts"))
        .header("Authorization", &auth_header)
        .json(&json!({
            "thresholds": [
                {
                    "threshold_percent": 80,
                    "enabled": true,
                    "channel": "email",
                    "destination": "financeiro@arkhe.example"
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_email.status(), 200);
}

#[test]
fn test_cobrar_1_real_simulated_sink_e2e() {
    use arkhe_platform::{
        ChargeCandidateAct, ChargeError, DeterministicChargeEngine, FinalitySinkState,
        G0GateDecision, Med2DisputePolicy, PricingGateDecision, PspRail, Ring6PolicyContext,
        Ring6Verdict, SimulatedPixAutomaticoMed2Sink, SimulatedStripeSink, SingleUseChargeToken,
        RING6_CANONICAL_ESCALATION_PATH, V1_H5_RECONCILIATION_ROUTE, WALKING_SKELETON_AMOUNT_MINOR,
        WALKING_SKELETON_CURRENCY,
    };
    use arkhe_provenance_mcp::billing_api::execute_cobrar_1_real_skeleton;

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let now = 1_766_500_000i64;
    let purpose_digest = "b".repeat(64);
    let ledger = BillingLedger::new();
    let engine = DeterministicChargeEngine::new(
        verifying_key,
        Ring6PolicyContext::cobrar_1_real_default(11, 5),
    );

    // 1. Trilho Stripe simulado: "Cobrar R$ 1,00" (100 centavos BRL) com falha transitória inicial.
    let stripe_sink = SimulatedStripeSink::with_transient_failures(1);
    let pricing_gate = PricingGateDecision::allowed(
        "org-acme-br",
        "starter",
        "cohort-2026-q4-br",
        "pb-2026-v1",
        WALKING_SKELETON_CURRENCY,
        WALKING_SKELETON_AMOUNT_MINOR,
        false,
        now - 5,
    );
    let stripe_act = ChargeCandidateAct::cobrar_1_real(
        "act-cobrar-1-real-stripe",
        "org-acme-br",
        PspRail::Stripe,
        &purpose_digest,
        11,
        5,
        now - 5,
        pricing_gate.clone(),
        None,
    );
    let stripe_nonce = "11111111111111111111111111111111";
    let stripe_token = SingleUseChargeToken::issue(
        stripe_nonce,
        &stripe_act,
        now - 10,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );

    // Primeira tentativa falha no sink PSP -> token SINGLE_USE permanece intacto e ledger não registra.
    let transient_err = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &stripe_act,
        &stripe_token,
        &stripe_sink,
        now,
    )
    .expect_err("falha transitória do PSP deve falhar fechado sem consumir SINGLE_USE");
    assert!(matches!(
        transient_err,
        ChargeError::PspSinkFailure {
            rail: PspRail::Stripe,
            retryable: true,
            ..
        }
    ));
    assert_eq!(engine.single_use_state(stripe_nonce), None);
    assert_eq!(
        ledger.meter_event_count_for_tenant("org-acme-br").unwrap(),
        0
    );

    // Retentativa executa toda a cadeia Candidate Act -> SINGLE_USE -> V1/H5 -> Ring 6 -> G0.
    let stripe_receipt = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &stripe_act,
        &stripe_token,
        &stripe_sink,
        now + 1,
    )
    .expect("cobrança simulada Stripe de R$ 1,00 deve selar recibo V1/H5");
    assert_eq!(stripe_receipt.amount_minor, WALKING_SKELETON_AMOUNT_MINOR);
    assert_eq!(stripe_receipt.currency, WALKING_SKELETON_CURRENCY);
    assert_eq!(stripe_receipt.fs_state, FinalitySinkState::Consumed);
    assert_eq!(stripe_receipt.ring6.verdict, Ring6Verdict::Admitted);
    assert_eq!(
        stripe_receipt.ring6.escalation_path,
        RING6_CANONICAL_ESCALATION_PATH
    );
    assert_eq!(
        stripe_receipt.ring6.reconciliation_route,
        V1_H5_RECONCILIATION_ROUTE
    );
    assert!(matches!(
        stripe_receipt.g0_decision,
        G0GateDecision::Allow { ref receipt_digest_sha256 }
            if receipt_digest_sha256 == &stripe_receipt.receipt_digest_sha256
    ));
    assert!(stripe_receipt.settlement.simulated);
    assert!(stripe_receipt
        .settlement
        .provider_tx_id
        .starts_with("pi_sim_"));
    stripe_receipt
        .verify_integrity()
        .expect("recibo V1/H5 Stripe deve passar verificação offline");
    assert_eq!(stripe_sink.executed_tx_ids().len(), 1);
    assert_eq!(
        ledger.meter_event_count_for_tenant("org-acme-br").unwrap(),
        1
    );

    // Replay do token SINGLE_USE já consumido falha fechado sem cobrar novamente.
    let stripe_replay = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &stripe_act,
        &stripe_token,
        &stripe_sink,
        now + 2,
    )
    .expect_err("replay de token SINGLE_USE deve ser bloqueado");
    assert_eq!(
        stripe_replay,
        ChargeError::SingleUseReplay {
            nonce_hex: stripe_nonce.to_string(),
        }
    );
    assert_eq!(stripe_sink.executed_tx_ids().len(), 1);
    assert_eq!(
        ledger.meter_event_count_for_tenant("org-acme-br").unwrap(),
        1
    );

    // 2. Trilho Pix Automático / MED 2.0 simulado: "Cobrar R$ 1,00" com mandato e E2E BCB.
    let pix_sink = SimulatedPixAutomaticoMed2Sink::new();
    let pix_act = ChargeCandidateAct::cobrar_1_real(
        "act-cobrar-1-real-pix-med2",
        "org-acme-br",
        PspRail::PixAutomaticoMed2,
        &purpose_digest,
        11,
        5,
        now + 3,
        pricing_gate,
        Some(Med2DisputePolicy {
            mandate_id: "mandato-acme-br-001".to_string(),
            med2_enabled: true,
            dispute_window_hours: 1920,
            max_auto_debit_minor: WALKING_SKELETON_AMOUNT_MINOR,
        }),
    );
    let pix_nonce = "22222222222222222222222222222222";
    let pix_token = SingleUseChargeToken::issue(
        pix_nonce,
        &pix_act,
        now,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );

    let pix_receipt =
        execute_cobrar_1_real_skeleton(&engine, &ledger, &pix_act, &pix_token, &pix_sink, now + 4)
            .expect("cobrança simulada Pix Automático/MED 2.0 de R$ 1,00 deve selar recibo V1/H5");
    assert_eq!(pix_receipt.amount_minor, WALKING_SKELETON_AMOUNT_MINOR);
    assert_eq!(pix_receipt.currency, WALKING_SKELETON_CURRENCY);
    assert_eq!(pix_receipt.fs_state, FinalitySinkState::Consumed);
    assert_eq!(pix_receipt.ring6.verdict, Ring6Verdict::Admitted);
    let e2e = pix_receipt
        .settlement
        .pix_end_to_end_id
        .as_deref()
        .expect("Pix Automático deve emitir end_to_end_id BCB");
    assert_eq!(e2e.len(), 32);
    assert!(e2e.starts_with('E'));
    assert!(pix_receipt
        .settlement
        .med2_dispute_id
        .as_deref()
        .is_some_and(|id| id.starts_with("med2_sim_")));
    pix_receipt
        .verify_integrity()
        .expect("recibo V1/H5 Pix Automático/MED 2.0 deve passar verificação offline");
    assert_eq!(pix_sink.executed_e2e_ids().len(), 1);
    assert_eq!(engine.v1_journal().len(), 2);
    assert_eq!(
        ledger.meter_event_count_for_tenant("org-acme-br").unwrap(),
        2
    );

    // 3. Rejeição fail-closed quando o valor excede o teto do mandato MED 2.0.
    let mut over_cap_act = pix_act.clone();
    over_cap_act.act_id = "act-cobrar-over-cap".to_string();
    over_cap_act.amount_minor = 101;
    over_cap_act.pricing_gate.authorized_amount_minor = 101;
    let over_cap_token = SingleUseChargeToken::issue(
        "33333333333333333333333333333333",
        &over_cap_act,
        now,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );
    let over_cap_err = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &over_cap_act,
        &over_cap_token,
        &pix_sink,
        now + 5,
    )
    .expect_err("valor acima do teto MED 2.0 deve falhar fechado");
    assert!(matches!(over_cap_err, ChargeError::Med2PolicyViolation(_)));
    assert_eq!(pix_sink.executed_e2e_ids().len(), 1);
}

#[tokio::test]
async fn test_boot_rejects_expired_pricing_flag_and_redundant_grandfathering() {
    use arkhe_platform::{
        CohortPricingPolicy, OwnedExpiringFlag, PricingBootConfig, PricingFlagDomain,
        SaasGovernanceError,
    };
    use arkhe_provenance_mcp::try_router_with_at;
    use chrono::{DateTime, Duration};
    use std::collections::{BTreeMap, BTreeSet};

    let boot_at = DateTime::<Utc>::from_timestamp(1_770_000_000, 0).expect("timestamp válido");

    let mut current_plan_entitlements = BTreeMap::new();
    current_plan_entitlements.insert(
        "starter".to_string(),
        BTreeSet::from(["verify_mldsa65".to_string(), "oidc_auth".to_string()]),
    );

    let valid_config = PricingBootConfig {
        current_plan_entitlements,
        cohort_policies: vec![CohortPricingPolicy {
            cohort_id: "cohort-2025-founders".to_string(),
            plan_tier: "starter".to_string(),
            price_book_version: "pb-2025-q4".to_string(),
            currency: "BRL".to_string(),
            monthly_base_minor: 3_900,
            unit_price_minor: 18,
            grandfathered_features: BTreeSet::from(["legacy_webhook_burst".to_string()]),
        }],
        grants: Vec::new(),
        feature_flags: vec![OwnedExpiringFlag {
            flag_key: "pricing_tiered_overage_v2".to_string(),
            domain: PricingFlagDomain::Pricing,
            owner: "time-billing@arkhe.cloud".to_string(),
            expires_at: Some(boot_at + Duration::days(30)),
            enabled: true,
        }],
    };

    // 1. Baseline válido passa na inicialização do AppState / Router e serve /health.
    let valid_state = AppState::default()
        .try_with_pricing_boot_config(valid_config.clone(), boot_at)
        .expect("configuração válida deve inicializar AppState");
    let app = try_router_with_at(valid_state, boot_at)
        .expect("router deve subir com PricingBootConfig válido");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let health_resp = reqwest::Client::new()
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 200);

    // 2. Flag de pricing expirada bloqueia o boot (fail-closed, M-S21).
    let mut expired_cfg = valid_config.clone();
    let expired_at = boot_at - Duration::seconds(5);
    expired_cfg.feature_flags[0].expires_at = Some(expired_at);
    let expired_state = AppState {
        cloud: CloudState {
            pricing_boot_config: Some(expired_cfg),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let expired_err = try_router_with_at(expired_state, boot_at)
        .expect_err("boot deve falhar fechado quando há feature flag de pricing expirada");
    assert_eq!(
        expired_err,
        SaasGovernanceError::FlagExpiredAtBoot {
            flag_key: "pricing_tiered_overage_v2".to_string(),
            expires_at: expired_at,
            boot_at,
        }
    );

    // 3. Flag sem owner bloqueia o boot (fail-closed, M-S21).
    let mut unowned_cfg = valid_config.clone();
    unowned_cfg.feature_flags[0].owner = "   ".to_string();
    let unowned_err = AppState::default()
        .try_with_pricing_boot_config(unowned_cfg, boot_at)
        .err()
        .expect("boot deve falhar fechado quando há feature flag sem owner");
    assert_eq!(
        unowned_err,
        SaasGovernanceError::FlagMissingOwner {
            flag_key: "pricing_tiered_overage_v2".to_string(),
        }
    );

    // 4. Grandfathering redundante bloqueia o boot (fail-closed, M-S21).
    let mut redundant_gf_cfg = valid_config;
    redundant_gf_cfg.cohort_policies[0]
        .grandfathered_features
        .insert("verify_mldsa65".to_string());
    let redundant_state = AppState {
        cloud: CloudState {
            pricing_boot_config: Some(redundant_gf_cfg),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let redundant_err = try_router_with_at(redundant_state, boot_at)
        .expect_err("boot deve falhar fechado quando há grandfathering redundante");
    assert_eq!(
        redundant_err,
        SaasGovernanceError::RedundantGrandfathering {
            cohort_id: "cohort-2025-founders".to_string(),
            plan_tier: "starter".to_string(),
            feature: "verify_mldsa65".to_string(),
        }
    );
}

#[test]
fn test_boot_rejects_expired_pricing_flag() {
    use arkhe_platform::{
        CohortPricingPolicy, OwnedExpiringFlag, PricingBootConfig, PricingFlagDomain,
        SaasGovernanceError,
    };
    use chrono::TimeZone;
    use std::collections::{BTreeMap, BTreeSet};

    let boot_at = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
    let mut current_plan_entitlements = BTreeMap::new();
    current_plan_entitlements.insert(
        "pro".to_string(),
        BTreeSet::from(["verify_receipt".to_string(), "wormgraph_anchor".to_string()]),
    );

    let valid_cohort = CohortPricingPolicy {
        cohort_id: "cohort-2026-q1".to_string(),
        plan_tier: "pro".to_string(),
        price_book_version: "pb-2026-01".to_string(),
        currency: "BRL".to_string(),
        monthly_base_minor: 49_900,
        unit_price_minor: 5,
        grandfathered_features: BTreeSet::from(["legacy_batch_export".to_string()]),
    };

    // 1. Flag expirada no boot deve ser rejeitada em modo fail-closed (M-S21).
    let expired_at = Utc.with_ymd_and_hms(2026, 5, 31, 23, 59, 59).unwrap();
    let expired_config = PricingBootConfig {
        current_plan_entitlements: current_plan_entitlements.clone(),
        cohort_policies: vec![valid_cohort.clone()],
        grants: Vec::new(),
        feature_flags: vec![OwnedExpiringFlag {
            flag_key: "pricing.promo_q1".to_string(),
            domain: PricingFlagDomain::Pricing,
            owner: "team-billing".to_string(),
            expires_at: Some(expired_at),
            enabled: true,
        }],
    };
    let err = AppState::default()
        .with_pricing_boot_config(expired_config, boot_at)
        .err()
        .expect("boot deve rejeitar feature flag de pricing expirada");
    assert_eq!(
        err,
        SaasGovernanceError::FlagExpiredAtBoot {
            flag_key: "pricing.promo_q1".to_string(),
            expires_at: expired_at,
            boot_at,
        }
    );

    // 2. Flag sem owner deve ser rejeitada no boot.
    let missing_owner_config = PricingBootConfig {
        current_plan_entitlements: current_plan_entitlements.clone(),
        cohort_policies: vec![valid_cohort.clone()],
        grants: Vec::new(),
        feature_flags: vec![OwnedExpiringFlag {
            flag_key: "pricing.orphan_flag".to_string(),
            domain: PricingFlagDomain::Pricing,
            owner: "   ".to_string(),
            expires_at: Some(Utc.with_ymd_and_hms(2026, 9, 1, 0, 0, 0).unwrap()),
            enabled: true,
        }],
    };
    assert_eq!(
        AppState::default()
            .with_pricing_boot_config(missing_owner_config, boot_at)
            .err(),
        Some(SaasGovernanceError::FlagMissingOwner {
            flag_key: "pricing.orphan_flag".to_string(),
        })
    );

    // 3. Configuração válida deve passar e ficar armazenada em AppState.cloud.pricing_boot_config.
    let valid_config = PricingBootConfig {
        current_plan_entitlements,
        cohort_policies: vec![valid_cohort],
        grants: Vec::new(),
        feature_flags: vec![OwnedExpiringFlag {
            flag_key: "pricing.active_flag".to_string(),
            domain: PricingFlagDomain::Pricing,
            owner: "team-billing".to_string(),
            expires_at: Some(Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 59).unwrap()),
            enabled: true,
        }],
    };
    let booted_state = AppState::default()
        .with_pricing_boot_config(valid_config.clone(), boot_at)
        .expect("configuração válida de pricing/flags deve ser aceita no boot");
    assert_eq!(booted_state.cloud.pricing_boot_config, Some(valid_config));
}

#[test]
fn test_cobrar_1_real_external_verifier_and_pricing_gate() {
    use arkhe_platform::{
        evaluate_pricing_gate, ChargeCandidateAct, ChargeError, CohortPricingPolicy,
        DeterministicChargeEngine, ExternalVerificationVerdict, Med2DisputePolicy,
        PricingBootConfig, PricingGateVerdict, PspRail, Ring6PolicyContext,
        SimulatedPixAutomaticoMed2Sink, SimulatedStripeSink, SingleUseChargeToken,
        CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA, CHARGE_RECEIPT_V1_H5_SCHEMA,
        WALKING_SKELETON_AMOUNT_MINOR, WALKING_SKELETON_CURRENCY,
    };
    use arkhe_provenance_mcp::billing_api::execute_cobrar_1_real_skeleton;
    use chrono::DateTime;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let now = 1_766_600_000i64;
    let now_dt = DateTime::<Utc>::from_timestamp(now, 0).expect("timestamp válido");
    let purpose_digest = "c".repeat(64);
    let ledger = BillingLedger::new();

    // 1. Configura política contínua de plano, coorte e grandfathering (saas_governance).
    let mut plan_entitlements = BTreeMap::new();
    plan_entitlements.insert(
        "starter".to_string(),
        BTreeSet::from(["core_charge".to_string()]),
    );
    let pricing_config = PricingBootConfig {
        current_plan_entitlements: plan_entitlements,
        cohort_policies: vec![CohortPricingPolicy {
            cohort_id: "cohort-founders-2026-br".to_string(),
            plan_tier: "starter".to_string(),
            price_book_version: "pb-founders-2026-v1".to_string(),
            currency: WALKING_SKELETON_CURRENCY.to_string(),
            monthly_base_minor: WALKING_SKELETON_AMOUNT_MINOR,
            unit_price_minor: WALKING_SKELETON_AMOUNT_MINOR,
            grandfathered_features: BTreeSet::from(["pix_med2_zero_spread".to_string()]),
        }],
        grants: Vec::new(),
        feature_flags: Vec::new(),
    };

    let engine = DeterministicChargeEngine::new(
        verifying_key,
        Ring6PolicyContext::cobrar_1_real_default(14, 6),
    )
    .with_pricing_config(pricing_config.clone());

    // 2. Gate de preço/grandfathering rejeita fail-closed quando o plano diverge (sem tocar PSP).
    let stripe_sink = SimulatedStripeSink::new();
    let denied_gate = evaluate_pricing_gate(
        &pricing_config,
        "org-founders-br",
        "cohort-founders-2026-br",
        "enterprise",
        WALKING_SKELETON_AMOUNT_MINOR,
        WALKING_SKELETON_CURRENCY,
        now_dt,
    )
    .expect("divergência de plano deve produzir PricingGateDecision::Denied");
    assert_eq!(denied_gate.verdict, PricingGateVerdict::Denied);

    let blocked_act = ChargeCandidateAct::cobrar_1_real(
        "act-denied-pricing-01",
        "org-founders-br",
        PspRail::Stripe,
        &purpose_digest,
        14,
        6,
        now - 5,
        denied_gate,
        None,
    );
    let blocked_token = SingleUseChargeToken::issue(
        "44444444444444444444444444444444",
        &blocked_act,
        now - 10,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );
    let blocked_err = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &blocked_act,
        &blocked_token,
        &stripe_sink,
        now,
    )
    .expect_err("cobrança recusada pelo gate de preço/grandfathering deve falhar fechado");
    assert!(matches!(blocked_err, ChargeError::PricingGateRejected(_)));
    assert!(stripe_sink.executed_tx_ids().is_empty());
    assert_eq!(
        ledger
            .meter_event_count_for_tenant("org-founders-br")
            .unwrap(),
        0
    );

    // 3. Gate de preço/grandfathering autoriza R$ 1,00 e emite recibo V1/H5 nos dois trilhos.
    let allowed_gate = evaluate_pricing_gate(
        &pricing_config,
        "org-founders-br",
        "cohort-founders-2026-br",
        "starter",
        WALKING_SKELETON_AMOUNT_MINOR,
        WALKING_SKELETON_CURRENCY,
        now_dt,
    )
    .expect("coorte com grandfathering deve autorizar R$ 1,00");
    assert_eq!(allowed_gate.verdict, PricingGateVerdict::Allowed);
    assert!(allowed_gate.grandfathered);

    let stripe_act = ChargeCandidateAct::cobrar_1_real(
        "act-external-verify-stripe",
        "org-founders-br",
        PspRail::Stripe,
        &purpose_digest,
        14,
        6,
        now - 2,
        allowed_gate.clone(),
        None,
    );
    let stripe_token = SingleUseChargeToken::issue(
        "55555555555555555555555555555555",
        &stripe_act,
        now - 10,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );
    let stripe_receipt = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &stripe_act,
        &stripe_token,
        &stripe_sink,
        now,
    )
    .expect("cobrança Stripe autorizada pelo gate deve emitir recibo V1/H5");
    assert_eq!(stripe_receipt.schema, CHARGE_RECEIPT_V1_H5_SCHEMA);
    assert!(stripe_receipt.pricing_gate.grandfathered);

    let pix_sink = SimulatedPixAutomaticoMed2Sink::new();
    let pix_act = ChargeCandidateAct::cobrar_1_real(
        "act-external-verify-pix",
        "org-founders-br",
        PspRail::PixAutomaticoMed2,
        &purpose_digest,
        14,
        6,
        now - 1,
        allowed_gate,
        Some(Med2DisputePolicy {
            mandate_id: "mandato-founders-br-001".to_string(),
            med2_enabled: true,
            dispute_window_hours: 1920,
            max_auto_debit_minor: WALKING_SKELETON_AMOUNT_MINOR,
        }),
    );
    let pix_token = SingleUseChargeToken::issue(
        "66666666666666666666666666666666",
        &pix_act,
        now - 10,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );
    let pix_receipt =
        execute_cobrar_1_real_skeleton(&engine, &ledger, &pix_act, &pix_token, &pix_sink, now + 1)
            .expect("cobrança Pix Automático/MED 2.0 autorizada deve emitir recibo V1/H5");

    // 4. Invoca o verificador externo independente via subprocesso Python stdlib.
    let verifier_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../scripts/verify_charge_receipt_v1_h5.py");
    assert!(
        verifier_script.is_file(),
        "verificador externo ausente em {}",
        verifier_script.display()
    );

    let run_verifier = |payload: &str| -> (i32, ExternalVerificationVerdict) {
        let mut child = Command::new("python3")
            .arg(&verifier_script)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("falha ao iniciar verificador externo python3");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.as_bytes())
            .expect("falha ao escrever JSON no stdin do verificador");
        let output = child
            .wait_with_output()
            .expect("falha ao aguardar saída do verificador externo");
        let exit_code = output.status.code().unwrap_or(-1);
        let verdict: ExternalVerificationVerdict = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|err| {
                panic!(
                    "verificador externo retornou saída não-JSON (exit={exit_code}, err={err}): stdout={}, stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        (exit_code, verdict)
    };

    // 4a. Recibos válidos (Stripe e Pix Automático/MED 2.0) devem passar com exit code 0.
    for receipt in [&stripe_receipt, &pix_receipt] {
        let json_payload = serde_json::to_string(receipt).expect("serializar recibo V1/H5");
        let (code, verdict) = run_verifier(&json_payload);
        assert_eq!(
            code, 0,
            "verificador externo deve aprovar recibo válido: {verdict:?}"
        );
        assert_eq!(verdict.schema, CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA);
        assert_eq!(verdict.status, "PASS");
        assert!(verdict.errors.is_empty());
        assert_eq!(
            verdict.receipt_digest_sha256.as_deref(),
            Some(receipt.receipt_digest_sha256.as_str())
        );
    }

    // 4b. Recibo adulterado (valor alterado, pricing_gate negado ou v1_log_digest corrompido)
    // deve falhar fechado com exit code != 0 e status FAIL_CLOSED.
    let mut tampered_amount: Value = serde_json::to_value(&stripe_receipt).unwrap();
    tampered_amount["amount_minor"] = json!(101);
    let (code_amt, verdict_amt) = run_verifier(&tampered_amount.to_string());
    assert_ne!(
        code_amt, 0,
        "verificador externo deve rejeitar amount_minor adulterado"
    );
    assert_eq!(verdict_amt.status, "FAIL_CLOSED");
    assert!(!verdict_amt.errors.is_empty());

    let mut tampered_gate: Value = serde_json::to_value(&pix_receipt).unwrap();
    tampered_gate["pricing_gate"]["verdict"] = json!("denied");
    tampered_gate["pricing_gate"]["denial_reason"] = json!("adulterado");
    let (code_gate, verdict_gate) = run_verifier(&tampered_gate.to_string());
    assert_ne!(
        code_gate, 0,
        "verificador externo deve rejeitar pricing_gate adulterado"
    );
    assert_eq!(verdict_gate.status, "FAIL_CLOSED");
    assert!(!verdict_gate.errors.is_empty());

    let mut tampered_v1: Value = serde_json::to_value(&pix_receipt).unwrap();
    tampered_v1["v1_log_digest"] = json!("0".repeat(64));
    let (code_v1, verdict_v1) = run_verifier(&tampered_v1.to_string());
    assert_ne!(
        code_v1, 0,
        "verificador externo deve rejeitar v1_log_digest adulterado"
    );
    assert_eq!(verdict_v1.status, "FAIL_CLOSED");
    assert!(!verdict_v1.errors.is_empty());
}

#[test]
fn test_cobrar_1_real_skeleton_records_idempotent_ledger_event() {
    use arkhe_platform::{
        ChargeCandidateAct, ChargeError, DeterministicChargeEngine, MeterOutcome,
        PricingGateDecision, PspRail, Ring6PolicyContext, SimulatedStripeSink,
        SingleUseChargeToken, WALKING_SKELETON_AMOUNT_MINOR, WALKING_SKELETON_CURRENCY,
    };
    use arkhe_provenance_mcp::billing_api::{execute_cobrar_1_real_skeleton, LedgerMeterEvent};
    use chrono::DateTime;

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let now = 1_766_600_000i64;
    let tenant_id = "org-idempotencia-br";
    let nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let purpose_digest = "c".repeat(64);

    let ledger = BillingLedger::new();
    let engine = DeterministicChargeEngine::new(
        verifying_key,
        Ring6PolicyContext::cobrar_1_real_default(11, 5),
    );
    let sink = SimulatedStripeSink::new();
    let pricing_gate = PricingGateDecision::allowed(
        tenant_id,
        "starter",
        "cohort-2026-q4-br",
        "pb-2026-v1",
        WALKING_SKELETON_CURRENCY,
        WALKING_SKELETON_AMOUNT_MINOR,
        false,
        now - 5,
    );
    let act = ChargeCandidateAct::cobrar_1_real(
        "act-cobrar-1-real-idempotente",
        tenant_id,
        PspRail::Stripe,
        &purpose_digest,
        11,
        5,
        now - 5,
        pricing_gate,
        None,
    );
    let token = SingleUseChargeToken::issue(
        nonce,
        &act,
        now - 10,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );

    // 1. Execução inicial registra exatamente 1 LedgerMeterEvent no BillingLedger.
    let receipt = execute_cobrar_1_real_skeleton(&engine, &ledger, &act, &token, &sink, now)
        .expect("execução inicial deve registrar LedgerMeterEvent idempotente");
    assert_eq!(sink.executed_tx_ids().len(), 1);
    assert_eq!(ledger.meter_event_count_for_tenant(tenant_id).unwrap(), 1);

    let window_start = DateTime::<Utc>::from_timestamp(now - 1, 0).unwrap();
    let window_end = DateTime::<Utc>::from_timestamp(now + 1, 0).unwrap();
    let events: Vec<LedgerMeterEvent> = ledger
        .meter_events_in_window(tenant_id, window_start, window_end)
        .unwrap();
    assert_eq!(events.len(), 1);

    let recorded = &events[0];
    let expected_recorded_at = DateTime::<Utc>::from_timestamp(now, 0).unwrap();
    assert_eq!(recorded.tenant_id, tenant_id);
    assert_eq!(recorded.seat, "walking-skeleton-stripe");
    assert_eq!(recorded.idempotency_key, format!("single_use:{nonce}"));
    assert_eq!(recorded.receipt_id, receipt.receipt_id);
    assert_eq!(recorded.overall, "PASS");
    assert_eq!(recorded.units, 1);
    assert_eq!(recorded.recorded_at, expected_recorded_at);
    assert_eq!(
        recorded.stripe_usage_record_id.as_deref(),
        Some(receipt.settlement.provider_tx_id.as_str())
    );

    // 2. Registro idempotente no BillingLedger retorna Replay sem duplicar unidades,
    // enquanto conflito de receipt_id na mesma chave falha fechado.
    let replay_outcome = ledger
        .record_event(recorded.clone())
        .expect("reenvio idêntico do LedgerMeterEvent deve ser idempotente");
    assert_eq!(replay_outcome, MeterOutcome::Replay);
    assert_eq!(ledger.meter_event_count_for_tenant(tenant_id).unwrap(), 1);

    let mut conflicting = recorded.clone();
    conflicting.receipt_id = "f".repeat(64);
    assert!(
        ledger.record_event(conflicting).is_err(),
        "conflito de receipt_id para a mesma chave de idempotência deve falhar fechado"
    );

    // 3. Replay da chave SINGLE_USE em execute_cobrar_1_real_skeleton é rejeitado fail-closed.
    let replay_err = execute_cobrar_1_real_skeleton(&engine, &ledger, &act, &token, &sink, now + 1)
        .expect_err("replay da chave SINGLE_USE deve ser rejeitado");
    assert_eq!(
        replay_err,
        ChargeError::SingleUseReplay {
            nonce_hex: nonce.to_string(),
        }
    );
    assert_eq!(sink.executed_tx_ids().len(), 1);
    assert_eq!(ledger.meter_event_count_for_tenant(tenant_id).unwrap(), 1);
}

fn invoke_external_v1_h5_verifier(receipt_json: &str) -> (bool, Value) {
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    let verifier_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../scripts/verify_charge_receipt_v1_h5.py");
    assert!(
        verifier_path.exists(),
        "verificador externo ausente em {}",
        verifier_path.display()
    );

    let mut child = Command::new("python3")
        .arg(&verifier_path)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar subprocesso python3 para verify_charge_receipt_v1_h5.py");

    {
        let mut stdin = child
            .stdin
            .take()
            .expect("stdin do verificador externo indisponível");
        if let Err(err) = stdin.write_all(receipt_json.as_bytes()) {
            if err.kind() != std::io::ErrorKind::BrokenPipe {
                panic!("falha ao enviar recibo JSON ao verificador externo: {err}");
            }
        }
    }

    let output = child
        .wait_with_output()
        .expect("falha ao aguardar término do verificador externo");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "saída JSON inválida do verificador externo ({err}): stdout={stdout} stderr={stderr}"
        )
    });
    (output.status.success(), parsed)
}

#[test]
fn test_external_v1_h5_receipt_verifier_rejects_tampered_payload() {
    use arkhe_platform::{
        ChargeCandidateAct, DeterministicChargeEngine, Med2DisputePolicy, PricingGateDecision,
        PspRail, Ring6PolicyContext, SimulatedPixAutomaticoMed2Sink, SimulatedStripeSink,
        SingleUseChargeToken, CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA, CHARGE_RECEIPT_V1_H5_SCHEMA,
        WALKING_SKELETON_AMOUNT_MINOR, WALKING_SKELETON_CURRENCY,
    };
    use arkhe_provenance_mcp::billing_api::execute_cobrar_1_real_skeleton;

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let now = 1_766_510_000i64;
    let purpose_digest = "c".repeat(64);
    let ledger = BillingLedger::new();
    let engine = DeterministicChargeEngine::new(
        verifying_key,
        Ring6PolicyContext::cobrar_1_real_default(12, 6),
    );
    let pricing_gate = PricingGateDecision::allowed(
        "org-acme-br",
        "starter",
        "cohort-2026-q4-br",
        "pb-2026-v1",
        WALKING_SKELETON_CURRENCY,
        WALKING_SKELETON_AMOUNT_MINOR,
        false,
        now - 5,
    );

    // 1. Emite recibo V1/H5 íntegro no trilho Stripe e valida aprovação no verificador externo.
    let stripe_sink = SimulatedStripeSink::new();
    let stripe_act = ChargeCandidateAct::cobrar_1_real(
        "act-verifier-stripe",
        "org-acme-br",
        PspRail::Stripe,
        &purpose_digest,
        12,
        6,
        now - 5,
        pricing_gate.clone(),
        None,
    );
    let stripe_token = SingleUseChargeToken::issue(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &stripe_act,
        now - 10,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );
    let stripe_receipt = execute_cobrar_1_real_skeleton(
        &engine,
        &ledger,
        &stripe_act,
        &stripe_token,
        &stripe_sink,
        now,
    )
    .expect("emissão de recibo Stripe V1/H5 deve suceder");

    let stripe_json = serde_json::to_string(&stripe_receipt).unwrap();
    let (stripe_ok, stripe_verdict) = invoke_external_v1_h5_verifier(&stripe_json);
    assert!(
        stripe_ok,
        "verificador externo deve aprovar recibo Stripe íntegro: {stripe_verdict}"
    );
    assert_eq!(
        stripe_verdict["schema"],
        CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA
    );
    assert_eq!(
        stripe_verdict["receipt_schema"],
        CHARGE_RECEIPT_V1_H5_SCHEMA
    );
    assert_eq!(stripe_verdict["status"], "PASS");
    assert_eq!(
        stripe_verdict["receipt_digest_sha256"],
        stripe_receipt.receipt_digest_sha256
    );
    assert_eq!(stripe_verdict["errors"], json!([]));

    // 2. Emite recibo V1/H5 íntegro no trilho Pix Automático / MED 2.0 e valida aprovação.
    let pix_sink = SimulatedPixAutomaticoMed2Sink::new();
    let pix_act = ChargeCandidateAct::cobrar_1_real(
        "act-verifier-pix-med2",
        "org-acme-br",
        PspRail::PixAutomaticoMed2,
        &purpose_digest,
        12,
        6,
        now + 1,
        pricing_gate,
        Some(Med2DisputePolicy {
            mandate_id: "mandato-verifier-001".to_string(),
            med2_enabled: true,
            dispute_window_hours: 1920,
            max_auto_debit_minor: WALKING_SKELETON_AMOUNT_MINOR,
        }),
    );
    let pix_token = SingleUseChargeToken::issue(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        &pix_act,
        now,
        now + 300,
        "ring6-billing-key-1",
        &signing_key,
    );
    let pix_receipt =
        execute_cobrar_1_real_skeleton(&engine, &ledger, &pix_act, &pix_token, &pix_sink, now + 2)
            .expect("emissão de recibo Pix Automático / MED 2.0 V1/H5 deve suceder");

    let pix_json = serde_json::to_string(&pix_receipt).unwrap();
    let (pix_ok, pix_verdict) = invoke_external_v1_h5_verifier(&pix_json);
    assert!(
        pix_ok,
        "verificador externo deve aprovar recibo Pix Automático / MED 2.0 íntegro: {pix_verdict}"
    );
    assert_eq!(pix_verdict["status"], "PASS");
    assert_eq!(
        pix_verdict["receipt_digest_sha256"],
        pix_receipt.receipt_digest_sha256
    );

    // 3. Casos negativos fail-closed: qualquer adulteração do payload DEVE ser rejeitada.
    let base_value: Value = serde_json::to_value(&stripe_receipt).unwrap();
    let mut tampered_cases: Vec<(&str, Value)> = Vec::new();

    // 3a. Adulteração de valor monetário (mantendo coerência entre receipt e settlement).
    let mut tampered_amount = base_value.clone();
    tampered_amount["amount_minor"] = json!(999);
    tampered_amount["settlement"]["amount_minor"] = json!(999);
    tampered_cases.push(("amount_minor adulterado", tampered_amount));

    // 3b. Adulteração de v1_log_digest.
    let mut tampered_v1 = base_value.clone();
    tampered_v1["v1_log_digest"] = json!("0".repeat(64));
    tampered_cases.push(("v1_log_digest adulterado", tampered_v1));

    // 3c. Adulteração de h5_anchor_digest.
    let mut tampered_h5 = base_value.clone();
    tampered_h5["h5_anchor_digest"] = json!("f".repeat(64));
    tampered_cases.push(("h5_anchor_digest adulterado", tampered_h5));

    // 3d. Adulteração de g0_decision para deny.
    let mut tampered_g0 = base_value.clone();
    tampered_g0["g0_decision"] = json!({
        "decision": "deny",
        "code": "FORGED",
        "reason": "bypass"
    });
    tampered_cases.push(("g0_decision adulterado", tampered_g0));

    // 3e. Adulteração de fs_state para in_flight.
    let mut tampered_fs = base_value.clone();
    tampered_fs["fs_state"] = json!("in_flight");
    tampered_cases.push(("fs_state adulterado", tampered_fs));

    // 3f. Injeção de campo desconhecido (deny_unknown_fields).
    let mut tampered_extra = base_value.clone();
    tampered_extra["injected_field"] = json!("evil");
    tampered_cases.push(("campo desconhecido injetado", tampered_extra));

    // 3g. Schema legado incompatível de governed_charge.rs.
    let mut tampered_schema = base_value;
    tampered_schema["schema"] = json!("arkhe.charge-receipt.v1-h5");
    tampered_cases.push(("schema legado incompatível", tampered_schema));

    for (label, tampered_payload) in tampered_cases {
        let payload_str = serde_json::to_string(&tampered_payload).unwrap();
        let (ok, verdict) = invoke_external_v1_h5_verifier(&payload_str);
        assert!(
            !ok,
            "verificador externo deve falhar fechado para caso '{label}': {verdict}"
        );
        assert_eq!(
            verdict["schema"], CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA,
            "schema de veredito inesperado para '{label}'"
        );
        assert_eq!(
            verdict["status"], "FAIL_CLOSED",
            "esperado status=FAIL_CLOSED para '{label}'"
        );
        let errors = verdict["errors"]
            .as_array()
            .expect("errors deve ser uma lista JSON");
        assert!(
            !errors.is_empty(),
            "lista de erros não pode estar vazia para '{label}'"
        );
        assert!(
            errors
                .iter()
                .all(|e| e.as_str().is_some_and(|s| s.starts_with("FAIL_CLOSED:"))),
            "todos os erros devem usar prefixo FAIL_CLOSED para '{label}': {errors:?}"
        );
    }

    // 3h. Rejeição de chaves JSON duplicadas (evita key-smuggling).
    let dup_key_payload = format!("{{\"amount_minor\":999,{}", &stripe_json[1..]);
    let (dup_ok, dup_verdict) = invoke_external_v1_h5_verifier(&dup_key_payload);
    assert!(
        !dup_ok,
        "verificador externo deve rejeitar chaves JSON duplicadas: {dup_verdict}"
    );
    assert_eq!(dup_verdict["status"], "FAIL_CLOSED");

    // 3i. Rejeição fail-closed de surrogate UTF-16 isolado (\ud800) na fronteira sintática.
    let provider_tx_id = stripe_receipt.settlement.provider_tx_id.as_str();
    let surrogate_payload = stripe_json.replacen(
        &format!("\"provider_tx_id\":\"{provider_tx_id}\""),
        &format!("\"provider_tx_id\":\"{provider_tx_id}\\ud800\""),
        1,
    );
    assert_ne!(
        surrogate_payload, stripe_json,
        "injeção de escape \\ud800 em settlement.provider_tx_id deve alterar o payload JSON"
    );
    let (surrogate_ok, surrogate_verdict) = invoke_external_v1_h5_verifier(&surrogate_payload);
    assert!(
        !surrogate_ok,
        "verificador externo deve rejeitar surrogate UTF-16 isolado em modo fail-closed: {surrogate_verdict}"
    );
    assert_eq!(
        surrogate_verdict["schema"],
        CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA
    );
    assert_eq!(surrogate_verdict["status"], "FAIL_CLOSED");
    assert_eq!(surrogate_verdict["checks_passed"], json!([]));
    let surrogate_errors = surrogate_verdict["errors"]
        .as_array()
        .expect("errors deve ser uma lista JSON para surrogate isolado");
    assert!(
        !surrogate_errors.is_empty(),
        "lista de erros não pode estar vazia para surrogate isolado"
    );
    assert!(
        surrogate_errors
            .iter()
            .all(|e| e.as_str().is_some_and(|s| s.starts_with("FAIL_CLOSED:"))),
        "todos os erros devem usar prefixo FAIL_CLOSED para surrogate isolado: {surrogate_errors:?}"
    );
    assert!(
        surrogate_errors.iter().any(|e| e
            .as_str()
            .is_some_and(|s| s.to_lowercase().contains("surrogate"))),
        "erro deve informar rejeição de surrogate UTF-16 isolado: {surrogate_errors:?}"
    );
}

#[test]
fn test_external_v1_h5_receipt_verifier_rejects_oversized_payload_fail_closed() {
    use arkhe_platform::CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA;

    let max_receipt_bytes = 1_048_576usize;
    let oversized_payload = format!("{{\"pad\":\"{}\"}}", "a".repeat(max_receipt_bytes));
    assert!(oversized_payload.len() > max_receipt_bytes);

    let (ok, verdict) = invoke_external_v1_h5_verifier(&oversized_payload);
    assert!(
        !ok,
        "verificador externo deve rejeitar payload acima de MAX_RECEIPT_BYTES com exit code != 0: {verdict}"
    );
    assert_eq!(verdict["schema"], CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA);
    assert_eq!(verdict["status"], "FAIL_CLOSED");
    assert_eq!(verdict["checks_passed"], json!([]));
    let errors = verdict["errors"]
        .as_array()
        .expect("errors deve ser uma lista JSON para payload acima do limite");
    assert!(!errors.is_empty(), "lista de erros não pode estar vazia");
    assert!(
        errors
            .iter()
            .all(|e| e.as_str().is_some_and(|s| s.starts_with("FAIL_CLOSED:"))),
        "todos os erros devem usar prefixo FAIL_CLOSED: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.as_str().is_some_and(|s| {
            let lower = s.to_lowercase();
            lower.contains("limite") && lower.contains("bytes")
        })),
        "erro deve mencionar violação do limite máximo de bytes: {errors:?}"
    );
}

#[test]
fn test_cobrar_1_real_skeleton_blocks_when_engine_capacity_reached() {
    use arkhe_platform::{
        ChargeCandidateAct, ChargeError, DeterministicChargeEngine, PricingGateDecision, PspRail,
        Ring6PolicyContext, SimulatedStripeSink, SingleUseChargeToken,
        WALKING_SKELETON_AMOUNT_MINOR, WALKING_SKELETON_CURRENCY,
    };
    use arkhe_provenance_mcp::billing_api::execute_cobrar_1_real_skeleton;

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[88u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let now = 1_766_530_000i64;
    let tenant_id = "org-cap-br";
    let purpose_digest = "d".repeat(64);
    let ledger = BillingLedger::new();
    let engine = DeterministicChargeEngine::new(
        verifying_key,
        Ring6PolicyContext::cobrar_1_real_default(14, 7),
    )
    .with_capacity_limits(4, 1);
    let sink = SimulatedStripeSink::new();
    let pricing_gate = PricingGateDecision::allowed(
        tenant_id,
        "starter",
        "cohort-2026-q4-br",
        "pb-2026-v1",
        WALKING_SKELETON_CURRENCY,
        WALKING_SKELETON_AMOUNT_MINOR,
        false,
        now - 5,
    );

    let act_1 = ChargeCandidateAct::cobrar_1_real(
        "act-cap-route-01",
        tenant_id,
        PspRail::Stripe,
        &purpose_digest,
        14,
        7,
        now - 5,
        pricing_gate.clone(),
        None,
    );
    let token_1 = SingleUseChargeToken::issue(
        "30000000000000000000000000000001",
        &act_1,
        now - 10,
        now + 300,
        "ring6-billing-key-cap",
        &signing_key,
    );
    execute_cobrar_1_real_skeleton(&engine, &ledger, &act_1, &token_1, &sink, now)
        .expect("primeira cobrança deve suceder dentro do limite de capacidade");
    assert_eq!(sink.executed_tx_ids().len(), 1);
    assert_eq!(ledger.meter_event_count_for_tenant(tenant_id).unwrap(), 1);

    let act_2 = ChargeCandidateAct::cobrar_1_real(
        "act-cap-route-02",
        tenant_id,
        PspRail::Stripe,
        &purpose_digest,
        14,
        7,
        now - 4,
        pricing_gate,
        None,
    );
    let nonce_2 = "30000000000000000000000000000002";
    let token_2 = SingleUseChargeToken::issue(
        nonce_2,
        &act_2,
        now - 10,
        now + 300,
        "ring6-billing-key-cap",
        &signing_key,
    );
    let err = execute_cobrar_1_real_skeleton(&engine, &ledger, &act_2, &token_2, &sink, now + 1)
        .expect_err("motor saturado deve falhar fechado antes de liquidar ou gravar no ledger");
    assert_eq!(
        err,
        ChargeError::CapacityLimitExceeded {
            component: "DeterministicChargeEngine::v1_journal",
            max_entries: 1,
        }
    );
    assert_eq!(
        sink.executed_tx_ids().len(),
        1,
        "sink PSP não deve liquidar cobrança quando o motor está saturado"
    );
    assert_eq!(
        ledger.meter_event_count_for_tenant(tenant_id).unwrap(),
        1,
        "BillingLedger não deve registrar evento quando o motor falha por capacidade"
    );
    assert_eq!(
        engine
            .single_use_state_checked(nonce_2)
            .expect("consulta checked do estado SINGLE_USE deve suceder"),
        None
    );
}

#[test]
fn test_cloud_billing_analytics_scd2_and_mv_contracts() {
    use arkhe_platform::{ChurnReason, MetricDefinitionVersion, SaasGovernanceError};
    use arkhe_provenance_mcp::billing_api::{
        SubscriptionScd2Metadata, DEFAULT_REVENUE_DEFINITION_VERSION,
        SQL_CLOSE_CURRENT_SUBSCRIPTION_SCD2, SQL_INSERT_FACT_REVENUE_EVENT,
        SQL_INSERT_SUBSCRIPTION_SCD2, SQL_SELECT_CURRENT_SUBSCRIPTION_SCD2,
    };
    use arkhe_provenance_mcp::billing_pg::{
        RetentionCohortMonthlyRow, TenantMrrMonthlyRow, TenantSubscriptionScd2Row,
        SQL_REFRESH_REVENUE_ANALYTICS_MVS, SQL_SELECT_RETENTION_COHORT_MONTHLY,
        SQL_SELECT_SUBSCRIPTION_SCD2_HISTORY, SQL_SELECT_TENANT_MRR_MONTHLY,
    };
    use chrono::NaiveDate;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../..")
        .canonicalize()
        .expect("raiz do repositório deve ser resolvível");
    let migration_rel =
        "packaging/core/deploy/cloud/migrations/20261228000012_revenue_analytics_scd2_and_mvs.sql";
    let migration_path = repo_root.join(migration_rel);
    let migration_bytes = std::fs::read(&migration_path)
        .expect("migração 20261228000012_revenue_analytics_scd2_and_mvs.sql deve existir");
    let migration_sql =
        String::from_utf8(migration_bytes.clone()).expect("migração SQL deve ser UTF-8 válido");

    // 1. Invariantes estruturais e de segurança (SCD2, tabela fato, MVs, FORCE RLS e sem trigger em tenant_billing_accounts)
    for token in [
        "SET LOCAL lock_timeout",
        "dim_tenant_subscription_scd2",
        "fact_billing_revenue_events",
        "mv_tenant_mrr_monthly",
        "mv_tenant_retention_cohort_monthly",
        "valid_from",
        "valid_to",
        "is_current",
        "churn_kind",
        "definition_version",
        "net_contribution_minor",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "arkhe_assert_tenant()",
        "arkhe_reject_mutation()",
        "REVOKE ALL ON dim_tenant_subscription_scd2 FROM PUBLIC",
        "REVOKE ALL ON fact_billing_revenue_events FROM PUBLIC",
        "REVOKE ALL ON mv_tenant_mrr_monthly, mv_tenant_retention_cohort_monthly FROM PUBLIC",
    ] {
        assert!(
            migration_sql.contains(token),
            "migração {migration_rel} deve conter invariante '{token}'"
        );
    }
    assert!(
        !migration_sql
            .to_ascii_uppercase()
            .contains("ON TENANT_BILLING_ACCOUNTS"),
        "Rank 2 exige SCD Type 2 explícito na camada de aplicação, sem trigger SQL em tenant_billing_accounts"
    );

    // 1b. Proibir tipos de ponto flutuante (FLOAT/DOUBLE/REAL) na migração financeira fora de comentários.
    let sql_without_line_comments: String = migration_sql
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_uppercase();
    for forbidden in [
        " DOUBLE ",
        " DOUBLE\n",
        " FLOAT ",
        " FLOAT4 ",
        " FLOAT8 ",
        " REAL ",
        " REAL,",
        "::FLOAT",
        "::DOUBLE",
        "::REAL",
    ] {
        assert!(
            !sql_without_line_comments.contains(forbidden),
            "migração financeira {migration_rel} não pode usar tipo de ponto flutuante ({forbidden})"
        );
    }

    // 1c. Migração aditiva 20261228000013: view SECURITY INVOKER filtrada por arkhe_assert_tenant() e refresh concorrente.
    let views_mig_name = "20261228000013_revenue_analytics_mv_views_and_refresh.sql";
    let views_mig_path = repo_root
        .join("packaging/core/deploy/cloud/migrations")
        .join(views_mig_name);
    let views_mig_bytes = std::fs::read(&views_mig_path)
        .expect("migração 20261228000013_revenue_analytics_mv_views_and_refresh.sql deve existir");
    let views_mig_sql = String::from_utf8(views_mig_bytes.clone())
        .expect("migração views SQL deve ser UTF-8 válido");
    for token in [
        "SET LOCAL lock_timeout",
        "CREATE OR REPLACE VIEW v_tenant_mrr_monthly",
        "WITH (security_invoker = true)",
        "WHERE tenant_id = arkhe_assert_tenant()",
        "REVOKE ALL ON v_tenant_mrr_monthly FROM PUBLIC",
        "CREATE OR REPLACE FUNCTION arkhe_refresh_revenue_analytics_mvs()",
        "REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_mrr_monthly;",
        "REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_retention_cohort_monthly;",
        "REVOKE ALL ON FUNCTION arkhe_refresh_revenue_analytics_mvs() FROM PUBLIC",
    ] {
        assert!(
            views_mig_sql.contains(token),
            "migração {views_mig_name} deve conter cláusula obrigatória '{token}'"
        );
    }

    // 1d. Migração de endurecimento 20261228000014: revoga SELECT direto em mv_tenant_mrr_monthly,
    //     ativa security_barrier na view, converte refresh para SECURITY DEFINER e expande coortes SCD2 via generate_series.
    let harden_mig_name = "20261228000014_harden_revenue_analytics_rls_and_cohorts.sql";
    let harden_mig_path = repo_root
        .join("packaging/core/deploy/cloud/migrations")
        .join(harden_mig_name);
    let harden_mig_bytes = std::fs::read(&harden_mig_path).expect(
        "migração 20261228000014_harden_revenue_analytics_rls_and_cohorts.sql deve existir",
    );
    let harden_mig_sql = String::from_utf8(harden_mig_bytes.clone())
        .expect("migração de endurecimento SQL deve ser UTF-8 válido");
    for token in [
        "SET LOCAL lock_timeout",
        "REVOKE ALL ON mv_tenant_mrr_monthly FROM PUBLIC, arkhe_cloud_billing_app",
        "CREATE OR REPLACE VIEW v_tenant_mrr_monthly",
        "security_invoker = false",
        "security_barrier = true",
        "WHERE tenant_id = arkhe_assert_tenant()",
        "REVOKE ALL ON v_tenant_mrr_monthly FROM PUBLIC",
        "GRANT SELECT ON v_tenant_mrr_monthly TO arkhe_cloud_billing_app",
        "CREATE OR REPLACE FUNCTION arkhe_refresh_revenue_analytics_mvs()",
        "SECURITY DEFINER",
        "SET search_path = pg_catalog, public",
        "REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_mrr_monthly;",
        "REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_retention_cohort_monthly;",
        "REVOKE ALL ON FUNCTION arkhe_refresh_revenue_analytics_mvs() FROM PUBLIC",
        "GRANT EXECUTE ON FUNCTION arkhe_refresh_revenue_analytics_mvs() TO arkhe_cloud_billing_app",
        "DROP MATERIALIZED VIEW IF EXISTS mv_tenant_retention_cohort_monthly",
        "CREATE MATERIALIZED VIEW mv_tenant_retention_cohort_monthly",
        "generate_series(",
        "CREATE UNIQUE INDEX uq_mv_tenant_retention_cohort_monthly_pk",
        "REVOKE ALL ON mv_tenant_retention_cohort_monthly FROM PUBLIC",
        "GRANT SELECT ON mv_tenant_retention_cohort_monthly TO arkhe_cloud_billing_app",
    ] {
        assert!(
            harden_mig_sql.contains(token),
            "migração {harden_mig_name} deve conter cláusula obrigatória '{token}'"
        );
    }

    // 1e. Migração 20261228000015: papel dedicado de refresh, isolamento total das MVs,
    // RPC SECURITY DEFINER de MRR por tenant e expansão mensal SCD2 via generate_series.
    let role_rpc_mig_name = "20261228000015_revenue_analytics_role_and_mrr_rpc.sql";
    let role_rpc_mig_path = repo_root
        .join("packaging/core/deploy/cloud/migrations")
        .join(role_rpc_mig_name);
    let role_rpc_mig_bytes = std::fs::read(&role_rpc_mig_path)
        .expect("migração 20261228000015_revenue_analytics_role_and_mrr_rpc.sql deve existir");
    let role_rpc_mig_sql = String::from_utf8(role_rpc_mig_bytes.clone())
        .expect("migração role/RPC SQL deve ser UTF-8 válido");
    for token in [
        "SET LOCAL lock_timeout",
        "arkhe_cloud_billing_analytics_refresh",
        "NOLOGIN NOSUPERUSER NOBYPASSRLS",
        "REVOKE ALL ON public.mv_tenant_mrr_monthly FROM PUBLIC, arkhe_cloud_billing_app",
        "REVOKE ALL ON public.mv_tenant_retention_cohort_monthly FROM PUBLIC, arkhe_cloud_billing_app",
        "DROP VIEW IF EXISTS public.v_tenant_mrr_monthly",
        "CREATE OR REPLACE FUNCTION public.arkhe_query_tenant_mrr_monthly",
        "SECURITY DEFINER",
        "SET search_path = pg_catalog, public",
        "arkhe_assert_tenant()",
        "BETWEEN p_from AND p_to",
        "generate_series(",
        "REVOKE ALL ON FUNCTION public.arkhe_refresh_revenue_analytics_mvs() FROM PUBLIC, arkhe_cloud_billing_app",
        "GRANT EXECUTE ON FUNCTION public.arkhe_refresh_revenue_analytics_mvs() TO arkhe_cloud_billing_analytics_refresh",
    ] {
        assert!(
            role_rpc_mig_sql.contains(token),
            "migração {role_rpc_mig_name} deve conter cláusula obrigatória '{token}'"
        );
    }

    // 2. Paridade com config/migrations.lock.json (rls_roles + rls_tables + checksums SHA-256)
    let lock_path = repo_root.join("config/migrations.lock.json");
    let lock_json: Value = serde_json::from_str(
        &std::fs::read_to_string(&lock_path).expect("config/migrations.lock.json deve ser legível"),
    )
    .expect("config/migrations.lock.json deve ser JSON válido");
    let cloud_suite = &lock_json["suites"]["cloud-billing"];
    let rls_roles: Vec<&str> = cloud_suite["rls_roles"]
        .as_array()
        .expect("cloud-billing.rls_roles deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        rls_roles.contains(&"arkhe_cloud_billing_analytics_refresh"),
        "arkhe_cloud_billing_analytics_refresh deve constar em cloud-billing.rls_roles"
    );
    let rls_tables: Vec<&str> = cloud_suite["rls_tables"]
        .as_array()
        .expect("cloud-billing.rls_tables deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        rls_tables.contains(&"dim_tenant_subscription_scd2"),
        "dim_tenant_subscription_scd2 deve constar em cloud-billing.rls_tables"
    );
    assert!(
        rls_tables.contains(&"fact_billing_revenue_events"),
        "fact_billing_revenue_events deve constar em cloud-billing.rls_tables"
    );
    let expected_sha = cloud_suite["migrations"]
        ["20261228000012_revenue_analytics_scd2_and_mvs.sql"]
        .as_str()
        .expect("checksum da migração 20261228000012 deve estar selado em migrations.lock.json");
    let actual_sha = hex::encode(Sha256::digest(&migration_bytes));
    assert_eq!(
        actual_sha, expected_sha,
        "checksum SHA-256 da migração 20261228000012 deve coincidir com config/migrations.lock.json"
    );
    let expected_views_sha = cloud_suite["migrations"][views_mig_name]
        .as_str()
        .expect("checksum da migração 20261228000013 deve estar selado em migrations.lock.json");
    let actual_views_sha = hex::encode(Sha256::digest(&views_mig_bytes));
    assert_eq!(
        actual_views_sha, expected_views_sha,
        "checksum SHA-256 da migração 20261228000013 deve coincidir com config/migrations.lock.json"
    );
    let expected_harden_sha = cloud_suite["migrations"][harden_mig_name]
        .as_str()
        .expect("checksum da migração 20261228000014 deve estar selado em migrations.lock.json");
    let actual_harden_sha = hex::encode(Sha256::digest(&harden_mig_bytes));
    assert_eq!(
        actual_harden_sha, expected_harden_sha,
        "checksum SHA-256 da migração 20261228000014 deve coincidir com config/migrations.lock.json"
    );
    let expected_role_rpc_sha = cloud_suite["migrations"][role_rpc_mig_name]
        .as_str()
        .expect("checksum da migração 20261228000015 deve estar selado em migrations.lock.json");
    let actual_role_rpc_sha = hex::encode(Sha256::digest(&role_rpc_mig_bytes));
    assert_eq!(
        actual_role_rpc_sha, expected_role_rpc_sha,
        "checksum SHA-256 da migração 20261228000015 deve coincidir com config/migrations.lock.json"
    );

    // 3. Contrato SQL explícito da camada de aplicação Rust em billing_pg.rs (escrita + leitura + refresh)
    assert!(SQL_SELECT_CURRENT_SUBSCRIPTION_SCD2.contains("dim_tenant_subscription_scd2"));
    assert!(SQL_SELECT_CURRENT_SUBSCRIPTION_SCD2.contains("is_current = true"));
    assert!(SQL_SELECT_CURRENT_SUBSCRIPTION_SCD2.contains("FOR UPDATE"));
    assert!(SQL_CLOSE_CURRENT_SUBSCRIPTION_SCD2.contains("valid_to"));
    assert!(SQL_CLOSE_CURRENT_SUBSCRIPTION_SCD2.contains("is_current = false"));
    assert!(SQL_INSERT_SUBSCRIPTION_SCD2.contains("churn_kind"));
    assert!(SQL_INSERT_SUBSCRIPTION_SCD2.contains("definition_version"));
    assert!(SQL_INSERT_FACT_REVENUE_EVENT.contains("fact_billing_revenue_events"));
    assert!(SQL_INSERT_FACT_REVENUE_EVENT.contains("ON CONFLICT (tenant_id, event_id) DO NOTHING"));
    assert!(SQL_SELECT_SUBSCRIPTION_SCD2_HISTORY.contains("FROM dim_tenant_subscription_scd2"));
    assert!(SQL_SELECT_TENANT_MRR_MONTHLY.contains("FROM arkhe_query_tenant_mrr_monthly($1, $2)"));
    assert!(
        !SQL_SELECT_TENANT_MRR_MONTHLY.contains("v_tenant_mrr_monthly"),
        "SQL_SELECT_TENANT_MRR_MONTHLY não deve mais depender da view legada v_tenant_mrr_monthly"
    );
    assert!(SQL_SELECT_RETENTION_COHORT_MONTHLY.contains("FROM mv_tenant_retention_cohort_monthly"));
    assert_eq!(
        SQL_REFRESH_REVENUE_ANALYTICS_MVS,
        "SELECT arkhe_refresh_revenue_analytics_mvs()"
    );

    let now = Utc::now();
    let month = NaiveDate::from_ymd_opt(2026, 12, 1).expect("data mensal válida");
    let scd_row = TenantSubscriptionScd2Row {
        version_id: 1,
        tenant_id: "org-acme-br".to_string(),
        stripe_customer_id: "cus_acme_001".to_string(),
        stripe_subscription_id: Some("sub_acme_001".to_string()),
        plan_tier: "pro".to_string(),
        status: "active".to_string(),
        churn_kind: None,
        definition_version: DEFAULT_REVENUE_DEFINITION_VERSION.to_string(),
        source_event_id: Some("evt_001".to_string()),
        source_event_type: Some("customer.subscription.updated".to_string()),
        valid_from: now,
        valid_to: None,
        is_current: true,
        created_at: now,
    };
    let mrr_row = TenantMrrMonthlyRow {
        tenant_id: "org-acme-br".to_string(),
        revenue_month: month,
        currency: "BRL".to_string(),
        plan_tier: "pro".to_string(),
        definition_version: DEFAULT_REVENUE_DEFINITION_VERSION.to_string(),
        paid_event_count: 1,
        gross_mrr_minor: 29_900,
        total_psp_fees_minor: 900,
        total_taxes_minor: 1_500,
        total_ai_inference_cost_minor: 500,
        contribution_mrr_minor: 27_000,
    };
    let cohort_row = RetentionCohortMonthlyRow {
        cohort_month: month,
        activity_month: month,
        month_offset: 0,
        plan_tier: "pro".to_string(),
        definition_version: DEFAULT_REVENUE_DEFINITION_VERSION.to_string(),
        total_tenants: 10,
        retained_tenants: 9,
        voluntary_churn_tenants: 1,
        involuntary_churn_tenants: 0,
    };
    assert_eq!(serde_json::to_value(&scd_row).unwrap()["version_id"], 1);
    assert_eq!(
        serde_json::to_value(&mrr_row).unwrap()["contribution_mrr_minor"],
        27_000
    );
    assert_eq!(
        serde_json::to_value(&cohort_row).unwrap()["retained_tenants"],
        9
    );

    // 4. Integração de domínio: MetricDefinitionVersion (saas_governance.rs) e ChurnReason (ring6_reconciliation.rs)
    let valid_def = MetricDefinitionVersion {
        version: "saas-metrics-v2".to_string(),
        effective_from: Utc::now(),
        formula_notes: "MRR líquido após PSP, impostos e inferência IA".to_string(),
        deductions_required: true,
    };
    let meta = SubscriptionScd2Metadata::from_metric_definition(
        Some(ChurnReason::Involuntary),
        &valid_def,
    )
    .expect("MetricDefinitionVersion válida deve construir SubscriptionScd2Metadata");
    assert_eq!(meta.definition_version, "saas-metrics-v2");
    assert_eq!(meta.churn_kind_sql(), Some("involuntary"));

    let invalid_def = MetricDefinitionVersion {
        version: "saas-metrics-unsafe".to_string(),
        effective_from: Utc::now(),
        formula_notes: "Sem deduções".to_string(),
        deductions_required: false,
    };
    let err = SubscriptionScd2Metadata::from_metric_definition(None, &invalid_def)
        .expect_err("definição sem deduções obrigatórias deve falhar fechado");
    assert!(matches!(
        err,
        SaasGovernanceError::InvalidMetricDefinition(_)
    ));

    let voluntary = SubscriptionScd2Metadata::from_webhook_context(
        "customer.subscription.deleted",
        "canceled",
        None,
    );
    assert_eq!(voluntary.churn_kind, Some(ChurnReason::Voluntary));
    assert_eq!(voluntary.churn_kind_sql(), Some("voluntary"));
    assert_eq!(
        voluntary.definition_version,
        DEFAULT_REVENUE_DEFINITION_VERSION
    );

    let involuntary = SubscriptionScd2Metadata::from_webhook_context(
        "invoice.payment_failed",
        "unpaid",
        Some("saas-metrics-v2"),
    );
    assert_eq!(involuntary.churn_kind, Some(ChurnReason::Involuntary));
    assert_eq!(involuntary.churn_kind_sql(), Some("involuntary"));
    assert_eq!(involuntary.definition_version, "saas-metrics-v2");

    let active = SubscriptionScd2Metadata::from_webhook_context(
        "customer.subscription.updated",
        "active",
        None,
    );
    assert_eq!(active.churn_kind, None);
    assert_eq!(active.churn_kind_sql(), None);
}

#[tokio::test]
async fn billing_checkout_session_rejects_duplicate_json_keys_with_problem_details() {
    let (oidc, auth_header) = build_oidc_and_jwt("tenant-f01");
    let state = AppState {
        cloud: CloudState {
            oidc: Some(oidc),
            stripe_client: Some(Arc::new(MockStripeClient)),
            stripe_checkout: Some(StripeCheckoutConfig {
                api_base_url: "https://api.stripe.com".to_string(),
                secret_key: "sk_test_f01".to_string(),
                allowed_redirect_origins: vec!["https://app.arkhe.test".to_string()],
                starter_price_id: "price_starter".to_string(),
                pro_price_id: "price_pro".to_string(),
                enterprise_price_id: "price_ent".to_string(),
            }),
            ..CloudState::default()
        },
        ..AppState::default()
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router_with(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dup_body = r#"{"plan_tier":"pro","plan_tier":"enterprise","success_url":"https://app.arkhe.test/ok","cancel_url":"https://app.arkhe.test/cancel"}"#;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/v1/billing/checkout-sessions"))
        .header("Authorization", &auth_header)
        .header("Content-Type", "application/json")
        .body(dup_body)
        .send()
        .await
        .expect("POST /v1/billing/checkout-sessions");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "POST /v1/billing/checkout-sessions deve retornar 400 Bad Request para chave JSON duplicada"
    );
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("application/problem+json"),
        "esperado Content-Type application/problem+json, obtido: {content_type}"
    );
    let body: Value = resp.json().await.expect("corpo ProblemDetails JSON");
    assert_eq!(body["status"], 400, "body={body}");
    assert_eq!(body["code"], "DUPLICATE_JSON_KEY", "body={body}");
    assert!(
        body["type"]
            .as_str()
            .is_some_and(|t| t.starts_with("urn:arkhe:problem:")),
        "ProblemDetails.type inválido: {body}"
    );
}
