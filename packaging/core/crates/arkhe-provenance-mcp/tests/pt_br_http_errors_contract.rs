//! Testes de contrato de mensagens de erro HTTP e notas multi-tenant em pt-BR
//! para `arkhe-provenance-mcp`.

use arkhe_flow::{Receipt, Trust};
use arkhe_platform::{CallerAuthKey, StripeBillingConfig};
use arkhe_provenance_mcp::{
    judge_with_rosters, router_with, AppState, CloudState, TenantRosters, VerifyRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_test_server(state: AppState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router_with(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("{addr}")
}

async fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    raw.push_str(body);
    stream.write_all(raw.as_bytes()).await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8(resp).unwrap();
    let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val: Value = serde_json::from_str(body_str.trim())
        .unwrap_or_else(|_| json!({ "raw": body_str.trim() }));
    (status, json_val)
}

#[test]
fn judge_with_rosters_emits_pt_br_multi_tenant_notes() {
    let receipt: Receipt =
        serde_json::from_str(include_str!("../../../fixtures/gate0/admission.json")).unwrap();
    let fixture_trust: Trust =
        serde_json::from_str(include_str!("../../../fixtures/gate0/trust.json")).unwrap();

    let mut other_trust = fixture_trust.clone();
    other_trust
        .keys
        .insert("flow".to_string(), "ff".repeat(32));

    let mut tenants = BTreeMap::new();
    tenants.insert("gate0".to_string(), vec![fixture_trust.clone()]);
    let rosters = TenantRosters {
        schema: arkhe_provenance_mcp::TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants: std::collections::BTreeSet::new(),
    };

    let make_req = |tenant: Option<&str>, trust: Trust| VerifyRequest {
        receipt: receipt.clone(),
        trust,
        expect_purpose: Some("gate0-lab".to_string()),
        subject_sha256: None,
        policy_sha256: None,
        admission_id: None,
        commit_id: None,
        artifact_sha256: None,
        model_sha256: None,
        data_sha256: None,
        pipeline_sha256: None,
        plan_sha256: None,
        output_sha256: None,
        action_id: None,
        tenant: tenant.map(str::to_string),
        invariant: None,
        expect_invariant: None,
        expect_invariant_version: None,
        anchor_checkpoint: None,
        anchor_inclusion: None,
        pqc_envelope: None,
    };

    // 1. Tenant não corresponde ao tenant do recibo de admissão
    let v_unknown = judge_with_rosters(
        &make_req(Some("desconhecido"), fixture_trust.clone()),
        Some(&rosters),
    );
    assert!(
        v_unknown
            .notes
            .iter()
            .any(|n| n.contains("não corresponde ao tenant solicitado 'desconhecido'")),
        "esperado nota pt-BR de tenant divergente, obtido: {:?}",
        v_unknown.notes
    );

    // 2. Roster divergente para o tenant registrado ('gate0')
    let v_mismatch = judge_with_rosters(&make_req(Some("gate0"), other_trust), Some(&rosters));
    assert!(
        v_mismatch.notes.iter().any(|n| (n.contains("lista de confiança")
            || n.contains("catálogo de confiança"))
            && n.contains("tenant 'gate0'")),
        "esperado nota pt-BR de divergência de lista de confiança, obtido: {:?}",
        v_mismatch.notes
    );
}

#[tokio::test]
async fn verify_http_and_cloud_endpoints_return_pt_br_errors() {
    let state = AppState {
        pool: None,
        platform: None,
        caller_auth: Some(CallerAuthKey {
            schema: "arkhe-caller-auth-key/v1".to_string(),
            public_key_hex: "00".repeat(32),
        }),
        tenant_rosters: None,
        cloud: CloudState {
            stripe_billing: Some(StripeBillingConfig {
                stripe_account_id: "acct_test".to_string(),
                meter_event_name: "arkhe_verify".to_string(),
                webhook_secret: "whsec_test_123".to_string(),
                currency: "brl".to_string(),
                unit_price_minor: 100,
                webhook_tolerance_seconds: 300,
                payment_links: BTreeMap::new(),
                customer_portal_url: None,
            }),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let addr = spawn_test_server(state).await;

    let valid_verify_body = serde_json::to_string(&json!({
        "receipt": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/admission.json")).unwrap(),
        "trust": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/trust.json")).unwrap(),
        "expect_purpose": "gate0-lab"
    }))
    .unwrap();

    // 1. /v1/verify sem Authorization -> 401 pt-BR
    let (status, body) = send_http(
        &addr,
        "POST",
        "/v1/verify",
        &[("Content-Type", "application/json")],
        &valid_verify_body,
    )
    .await;
    assert_eq!(status, 401, "body={body}");
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.to_lowercase()
            .contains("autenticação do chamador obrigatória"),
        "esperado erro 401 em pt-BR, obtido: {body}"
    );

    // 2. /v1/verify com token malformado -> 401 pt-BR
    let (status, body) = send_http(
        &addr,
        "POST",
        "/v1/verify",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer token-invalido"),
        ],
        &valid_verify_body,
    )
    .await;
    assert_eq!(status, 401, "body={body}");
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("token") || err.contains("inválid") || err.contains("Bearer"),
        "esperado erro 401 de token inválido em pt-BR, obtido: {body}"
    );

    // 3. /v1/billing/webhooks/stripe sem billing_ledger -> 501 pt-BR
    let (status, body) = send_http(
        &addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[("Content-Type", "application/json")],
        r#"{"type":"invoice.paid"}"#,
    )
    .await;
    assert_eq!(status, 501, "body={body}");
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("Stripe") && err.contains("não está configurado"),
        "esperado erro 501 pt-BR de faturamento Stripe, obtido: {body}"
    );

    // 4. /v1/billing/webhooks/stripe com billing_ledger e sem Stripe-Signature -> 401 pt-BR
    let stripe_state = AppState {
        cloud: CloudState {
            stripe_billing: Some(StripeBillingConfig {
                stripe_account_id: "acct_test".to_string(),
                meter_event_name: "arkhe_verify".to_string(),
                webhook_secret: "whsec_test_123".to_string(),
                currency: "brl".to_string(),
                unit_price_minor: 100,
                webhook_tolerance_seconds: 300,
                payment_links: BTreeMap::new(),
                customer_portal_url: None,
            }),
            billing_ledger: Some(std::sync::Arc::new(arkhe_platform::BillingLedger::default())),
            ..CloudState::default()
        },
        ..AppState::default()
    };
    let stripe_addr = spawn_test_server(stripe_state).await;
    let (status, body) = send_http(
        &stripe_addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[("Content-Type", "application/json")],
        r#"{"type":"invoice.paid"}"#,
    )
    .await;
    assert_eq!(status, 401, "body={body}");
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("Stripe-Signature"),
        "esperado nome do cabeçalho Stripe-Signature preservado em pt-BR, obtido: {body}"
    );
    assert!(
        !err.contains("missing Stripe-Signature header"),
        "regressão em inglês detectada: {body}"
    );

    // 5. /v1/billing/webhooks/stripe com assinatura inválida -> 401 pt-BR
    let (status, body) = send_http(
        &stripe_addr,
        "POST",
        "/v1/billing/webhooks/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", "t=1700000000,v1=deadbeef"),
        ],
        r#"{"type":"invoice.paid"}"#,
    )
    .await;
    assert_eq!(status, 401, "body={body}");
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("inválid") || err.contains("assinatura") || err.contains("Stripe-Signature"),
        "esperado erro pt-BR de assinatura inválida, obtido: {body}"
    );

    // 5. /v1/auth/revoke sem lista de revogação configurada -> 501 pt-BR
    let (status, body) = send_http(
        &addr,
        "POST",
        "/v1/auth/revoke",
        &[("Content-Type", "application/json")],
        r#"{"token_id":"jti-1","expires_at":1800000000}"#,
    )
    .await;
    assert_eq!(status, 501, "body={body}");
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("revogação") || err.contains("não está habilitada") || err.contains("configurad"),
        "esperado erro 501 pt-BR em /v1/auth/revoke, obtido: {body}"
    );
}

#[test]
fn source_files_have_no_english_http_error_regressions() {
    let lib_rs = include_str!("../src/lib.rs");
    let cloud_rs = include_str!("../src/cloud.rs");

    let forbidden_english = [
        "missing Authorization: Bearer header",
        "invalid bearer token",
        "missing X-Arkhe-Seat",
        "missing Stripe-Signature header",
        "invalid Stripe-Signature",
        "tenant missing in multi-tenant mode",
        "unknown tenant",
    ];
    for needle in forbidden_english {
        assert!(
            !lib_rs.contains(needle) && !cloud_rs.contains(needle),
            "regressão de literal de erro em inglês encontrada: {needle:?}"
        );
    }

    // Higiene pt-BR: nenhum termo pt-PT nos arquivos traduzidos
    for pt_pt in ["ficheiro", "registo", "artefacto", "controlo", "utilizador"] {
        assert!(
            !lib_rs.to_lowercase().contains(pt_pt) && !cloud_rs.to_lowercase().contains(pt_pt),
            "termo pt-PT proibido encontrado: {pt_pt:?}"
        );
    }
}
