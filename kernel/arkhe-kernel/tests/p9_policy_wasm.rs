//! Testes de integração *fail-closed* do verificador WASM (`wasmi`) da política P9 e recibos `SPT-Txn`.

use arkhe_kernel::p9_policy_wasm::{
    P9Policy, P9PolicyWasmError, P9PolicyWasmVerifier, P9TrustedContext, P9TxnRequest,
    EMBEDDED_P9_POLICY_WASM_BYTES, P9_TXN_REQUEST_SCHEMA, PINNED_P9_POLICY_WASM_SHA256,
    SPT_TXN_RECEIPT_SCHEMA,
};
use std::collections::BTreeSet;

fn sample_policy() -> P9Policy {
    P9Policy {
        policy_id: "p9-kernel-v1".into(),
        max_amount_cents: 50_000,
        period_budget_cents: 200_000,
        human_approval_threshold_cents: 10_000,
        max_ttl_secs: 300,
        max_nesting_depth: 16,
        require_human_approval: false,
        allowed_currencies: BTreeSet::from(["BRL".into(), "USD".into()]),
        allowed_counterparties: BTreeSet::from(["merchant-acme".into()]),
        allowed_capabilities: BTreeSet::from(["spt.checkout.pay".into()]),
        allowed_principals: BTreeSet::from(["agent-alpha".into()]),
    }
}

fn sample_context(policy: P9Policy) -> P9TrustedContext {
    P9TrustedContext {
        policy,
        host_now: 1_760_000_100,
        cumulative_spent_cents: 25_000,
    }
}

fn sample_request(policy_digest: String) -> P9TxnRequest {
    P9TxnRequest {
        schema_version: P9_TXN_REQUEST_SCHEMA.into(),
        operation_id: "op-2026-0001".into(),
        spt_token_id: "spt_tok_0192837465".into(),
        principal_id: "agent-alpha".into(),
        counterparty_id: "merchant-acme".into(),
        currency: "BRL".into(),
        amount_cents: 5_000,
        token_ceiling_cents: 10_000,
        capability_scope: "spt.checkout.pay".into(),
        policy_digest,
        not_before: 1_760_000_000,
        expires_at: 1_760_000_250,
        nonce: "0123456789abcdef0123456789abcdef".into(),
        human_approval_digest: None,
        metadata_digest: None,
    }
}

#[test]
fn embedded_p9_wasm_loads_with_pinned_sha256_and_zero_imports() {
    let verifier =
        P9PolicyWasmVerifier::new_embedded().expect("artefato WASM P9 embarcado deve carregar");
    assert_eq!(verifier.wasm_sha256(), PINNED_P9_POLICY_WASM_SHA256);
    assert_eq!(verifier.abi_version().unwrap(), 1);
}

#[test]
fn rejects_tampered_wasm_bytes_fail_closed() {
    let mut tampered = EMBEDDED_P9_POLICY_WASM_BYTES.to_vec();
    tampered[0] ^= 0xff;
    let err = P9PolicyWasmVerifier::from_bytes(&tampered, PINNED_P9_POLICY_WASM_SHA256)
        .expect_err("bit-flip no WASM deve ser rejeitado pelo pin SHA-256");
    assert!(matches!(err, P9PolicyWasmError::Sha256Mismatch { .. }));
}

#[test]
fn wasmi_evaluates_p9_issues_spt_txn_receipt_and_verifies_roundtrip() {
    let verifier = P9PolicyWasmVerifier::new_embedded().unwrap();
    let policy = sample_policy();
    let policy_digest = verifier.compute_policy_digest(&policy).unwrap();
    assert_eq!(policy_digest.len(), 64);

    let ctx = sample_context(policy);
    let req = sample_request(policy_digest.clone());

    let outcome = verifier.evaluate_and_issue_spt_txn(&req, &ctx).unwrap();
    assert_eq!(outcome.verdict, "ALLOW");
    assert_eq!(outcome.rejection_code, None);
    assert_eq!(
        outcome.policy_digest.as_deref(),
        Some(policy_digest.as_str())
    );

    let receipt = outcome.receipt.expect("recibo SPT-Txn esperado em ALLOW");
    assert_eq!(receipt.schema_version, SPT_TXN_RECEIPT_SCHEMA);
    assert_eq!(receipt.receipt_type, "SPT-Txn");
    assert_eq!(receipt.policy_version, "P9");
    assert_eq!(receipt.tau_level, "PROPOSAL");
    assert_eq!(receipt.amount_cents, 5_000);
    assert_eq!(receipt.receipt_digest.len(), 64);

    assert!(verifier
        .verify_spt_txn_receipt(&receipt, &req, &ctx)
        .unwrap());

    // Qualquer adulteração no recibo deve falhar fechado na verificação WASM.
    let mut tampered_receipt = receipt.clone();
    tampered_receipt.amount_cents = 5_001;
    assert!(!verifier
        .verify_spt_txn_receipt(&tampered_receipt, &req, &ctx)
        .unwrap());
}

#[test]
fn wasmi_enforces_all_p9_fail_closed_denial_codes_without_receipt() {
    let verifier = P9PolicyWasmVerifier::new_embedded().unwrap();
    let policy = sample_policy();
    let policy_digest = verifier.compute_policy_digest(&policy).unwrap();
    let ctx = sample_context(policy);

    // 1. Limite de valor excedido
    let mut req = sample_request(policy_digest.clone());
    req.amount_cents = 50_001;
    req.token_ceiling_cents = 60_000;
    let out = verifier.evaluate_and_issue_spt_txn(&req, &ctx).unwrap();
    assert_eq!(out.verdict, "DENY");
    assert_eq!(
        out.rejection_code.as_deref(),
        Some("ERR_P9_AMOUNT_EXCEEDS_LIMIT")
    );
    assert!(out.receipt.is_none());

    // 2. Teto do token SPT excedido
    let mut req = sample_request(policy_digest.clone());
    req.amount_cents = 10_001;
    req.token_ceiling_cents = 10_000;
    let out = verifier.evaluate_and_issue_spt_txn(&req, &ctx).unwrap();
    assert_eq!(out.verdict, "DENY");
    assert_eq!(
        out.rejection_code.as_deref(),
        Some("ERR_P9_TOKEN_CEILING_EXCEEDED")
    );
    assert!(out.receipt.is_none());

    // 3. Aprovação humana obrigatória acima do limiar
    let mut req = sample_request(policy_digest.clone());
    req.amount_cents = 15_000;
    req.token_ceiling_cents = 20_000;
    let out = verifier.evaluate_and_issue_spt_txn(&req, &ctx).unwrap();
    assert_eq!(out.verdict, "DENY");
    assert_eq!(
        out.rejection_code.as_deref(),
        Some("ERR_P9_HUMAN_APPROVAL_REQUIRED")
    );
    assert!(out.receipt.is_none());

    // 4. Janela temporal expirada
    let mut req = sample_request(policy_digest.clone());
    req.expires_at = ctx.host_now;
    let out = verifier.evaluate_and_issue_spt_txn(&req, &ctx).unwrap();
    assert_eq!(out.verdict, "DENY");
    assert_eq!(out.rejection_code.as_deref(), Some("ERR_P9_TIME_WINDOW"));
    assert!(out.receipt.is_none());

    // 5. Digest de política divergente
    let mut req = sample_request("0".repeat(64));
    req.amount_cents = 1_000;
    let out = verifier.evaluate_and_issue_spt_txn(&req, &ctx).unwrap();
    assert_eq!(out.verdict, "DENY");
    assert_eq!(
        out.rejection_code.as_deref(),
        Some("ERR_P9_POLICY_DIGEST_MISMATCH")
    );
    assert!(out.receipt.is_none());

    // 6. Profundidade JSON excessiva (P9)
    let deep_json = format!("{}{}", "[".repeat(40), "]".repeat(40));
    let ctx_json = serde_json::to_string(&ctx).unwrap();
    let out_json = verifier.evaluate_json(&deep_json, &ctx_json).unwrap();
    let out: arkhe_kernel::p9_policy_wasm::P9EvaluationOutcome =
        serde_json::from_str(&out_json).unwrap();
    assert_eq!(out.verdict, "DENY");
    assert_eq!(out.rejection_code.as_deref(), Some("ERR_P9_MAX_DEPTH"));
    assert!(out.receipt.is_none());
}
