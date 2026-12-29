//! Testes de integração *fail-closed* do verificador WASM (`wasmi`) da política P9 e recibos `SPT-Txn`.

use arkhe_kernel::{
    p9_policy_wasm::{
        P9Policy, P9PolicyWasmError, P9PolicyWasmVerifier, P9TrustedContext, P9TxnRequest,
        SignedStatusListSnapshot, EMBEDDED_P9_POLICY_WASM_BYTES, P9_TXN_REQUEST_SCHEMA,
        PINNED_P9_POLICY_WASM_SHA256, SPT_TXN_RECEIPT_SCHEMA,
    },
    scope_enforcement::{
        DecisionProvenance, DeterministicScopeEnforcer, GrantTtlSpec, InverseActionSpec,
        ScopeDecisionKind, ScopeEnforcer, ScopeEvaluationRequest, ScopePolicy, ScopeTier,
    },
};
use ed25519_dalek::SigningKey;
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
        trusted_status_list_pubkey_hex: None,
        min_status_list_sequence: 0,
    }
}

fn sample_context(policy: P9Policy) -> P9TrustedContext {
    P9TrustedContext {
        policy,
        host_now: 1_760_000_100,
        cumulative_spent_cents: 25_000,
        status_list_snapshot: None,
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
        delegation_depth: 0,
        parent_expires_at: None,
        parent_ttl_secs: None,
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

/// T-R-32 (`R-I34..R-I35`): prova paridade estrita entre o avaliador WASM (`wasmi`)
/// e o núcleo Rust (`DeterministicScopeEnforcer` / `CapabilityBroker`) rejeitando
/// TTL não monotônico (`R-I34`) e grant revogado via snapshot assinado da `status-list` (`R-I35`).
#[test]
fn test_tr32_wasm_and_broker_reject_non_monotonic_ttl_and_revoked_grant() {
    let verifier = P9PolicyWasmVerifier::new_embedded().unwrap();
    let enforcer = DeterministicScopeEnforcer;
    let status_list_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let trusted_pk_hex = hex::encode(status_list_key.verifying_key().to_bytes());

    let mut wasm_policy = sample_policy();
    wasm_policy.trusted_status_list_pubkey_hex = Some(trusted_pk_hex.clone());
    wasm_policy.min_status_list_sequence = 10;
    let policy_digest = verifier.compute_policy_digest(&wasm_policy).unwrap();

    let kernel_policy = ScopePolicy {
        deny_list: vec![],
        allow_list: vec!["spt.checkout.pay:ApproveExpense".into()],
        allowed_tiers: vec![ScopeTier::Standard],
        max_delegation_depth: 3,
        max_ttl_secs: Some(300),
        trusted_status_list_pubkey_hex: Some(trusted_pk_hex),
        min_status_list_sequence: 10,
    };

    let active_snapshot = SignedStatusListSnapshot::sign_with_key(
        "arkhe-status-list-p9",
        10,
        1_760_000_000,
        1_760_000_600,
        BTreeSet::from(["spt_tok_revoked_999".to_string()]),
        &status_list_key,
    );

    let make_kernel_request =
        |grant_id: &str, grant_ttl: GrantTtlSpec, snapshot: Option<SignedStatusListSnapshot>| {
            ScopeEvaluationRequest {
                principal: "agent-alpha".into(),
                action: "ApproveExpense".into(),
                target_scope: "spt.checkout.pay".into(),
                operation_id: "op-tr32-0001".into(),
                scope_tier: Some(ScopeTier::Standard),
                raw_scope_tier: None,
                reversible: true,
                inverse_action: Some(InverseActionSpec {
                    action_id: "revert_checkout".into(),
                    target_scope: "spt.checkout.pay".into(),
                    parameters_digest: "c".repeat(64),
                    timeout_secs: 60,
                }),
                explicit_elevation: false,
                provenance: Some(DecisionProvenance {
                    capability_version_hash: "a".repeat(64),
                    model_hash: "b".repeat(64),
                    playbook_version: "playbook-v2.0.0".into(),
                }),
                delegation_depth: 1,
                evaluated_at_unix: 1_760_000_100,
                grant_id: Some(grant_id.into()),
                grant_ttl: Some(grant_ttl),
                status_list_snapshot: snapshot,
            }
        };

    // 1. Caso nominal válido (TTL monotônico + grant ativo no snapshot assinado): ambos ALLOW.
    let mut valid_ctx = sample_context(wasm_policy.clone());
    valid_ctx.status_list_snapshot = Some(active_snapshot.clone());
    let mut valid_req = sample_request(policy_digest.clone());
    valid_req.delegation_depth = 1;
    valid_req.parent_expires_at = Some(1_760_000_300);
    valid_req.parent_ttl_secs = Some(300);

    let wasm_allow = verifier
        .evaluate_and_issue_spt_txn(&valid_req, &valid_ctx)
        .unwrap();
    let kernel_allow = enforcer.evaluate(
        &kernel_policy,
        &make_kernel_request(
            &valid_req.spt_token_id,
            GrantTtlSpec {
                not_before: valid_req.not_before,
                expires_at: valid_req.expires_at,
                parent_expires_at: valid_req.parent_expires_at,
                parent_ttl_secs: valid_req.parent_ttl_secs,
            },
            Some(active_snapshot.clone()),
        ),
    );
    assert_eq!(wasm_allow.verdict, "ALLOW");
    let allow_receipt = wasm_allow
        .receipt
        .as_ref()
        .expect("recibo SPT-Txn esperado em ALLOW com status-list válida");
    assert!(verifier
        .verify_spt_txn_receipt(allow_receipt, &valid_req, &valid_ctx)
        .unwrap());
    assert_eq!(kernel_allow.decision, ScopeDecisionKind::Allow);

    // 2. R-I34: TTL não monotônico (expires_at > parent_expires_at, ttl > parent_ttl_secs,
    //    e delegation_depth > 0 sem limite do pai) -> ambos rejeitam com R-I34:NON_MONOTONIC_TTL.
    let mut non_mono_exp = valid_req.clone();
    non_mono_exp.expires_at = 1_760_000_280;
    non_mono_exp.parent_expires_at = Some(1_760_000_250);

    let mut non_mono_ttl = valid_req.clone();
    non_mono_ttl.parent_ttl_secs = Some(200); // request ttl = 250s > 200s

    let mut missing_parent_bound = valid_req.clone();
    missing_parent_bound.delegation_depth = 1;
    missing_parent_bound.parent_expires_at = None;
    missing_parent_bound.parent_ttl_secs = None;

    for bad_r34 in [non_mono_exp, non_mono_ttl, missing_parent_bound] {
        let wasm_r34 = verifier
            .evaluate_and_issue_spt_txn(&bad_r34, &valid_ctx)
            .unwrap();
        let kernel_r34 = enforcer.evaluate(
            &kernel_policy,
            &make_kernel_request(
                &bad_r34.spt_token_id,
                GrantTtlSpec {
                    not_before: bad_r34.not_before,
                    expires_at: bad_r34.expires_at,
                    parent_expires_at: bad_r34.parent_expires_at,
                    parent_ttl_secs: bad_r34.parent_ttl_secs,
                },
                Some(active_snapshot.clone()),
            ),
        );
        assert_eq!(wasm_r34.verdict, "DENY");
        assert_eq!(
            wasm_r34.rejection_code.as_deref(),
            Some("R-I34:NON_MONOTONIC_TTL")
        );
        assert!(wasm_r34.receipt.is_none());
        assert_eq!(kernel_r34.decision, ScopeDecisionKind::Deny);
        assert_eq!(
            kernel_r34.deny_reason.as_ref().map(|r| r.code()),
            Some("R-I34:NON_MONOTONIC_TTL")
        );
    }

    // 3. R-I35: grant revogado no snapshot assinado -> ambos rejeitam com R-I35:GRANT_REVOKED.
    let mut revoked_req = valid_req.clone();
    revoked_req.spt_token_id = "spt_tok_revoked_999".into();

    let wasm_r35 = verifier
        .evaluate_and_issue_spt_txn(&revoked_req, &valid_ctx)
        .unwrap();
    let kernel_r35 = enforcer.evaluate(
        &kernel_policy,
        &make_kernel_request(
            &revoked_req.spt_token_id,
            GrantTtlSpec {
                not_before: revoked_req.not_before,
                expires_at: revoked_req.expires_at,
                parent_expires_at: revoked_req.parent_expires_at,
                parent_ttl_secs: revoked_req.parent_ttl_secs,
            },
            Some(active_snapshot.clone()),
        ),
    );
    assert_eq!(wasm_r35.verdict, "DENY");
    assert_eq!(
        wasm_r35.rejection_code.as_deref(),
        Some("R-I35:GRANT_REVOKED")
    );
    assert!(wasm_r35.receipt.is_none());
    assert_eq!(kernel_r35.decision, ScopeDecisionKind::Deny);
    assert_eq!(
        kernel_r35.deny_reason.as_ref().map(|r| r.code()),
        Some("R-I35:GRANT_REVOKED")
    );

    // 4. R-I35: snapshot ausente quando política exige status-list -> ambos rejeitam com R-I35:MISSING_STATUS_LIST_SNAPSHOT.
    let mut missing_ctx = valid_ctx.clone();
    missing_ctx.status_list_snapshot = None;
    let wasm_missing = verifier
        .evaluate_and_issue_spt_txn(&valid_req, &missing_ctx)
        .unwrap();
    let kernel_missing = enforcer.evaluate(
        &kernel_policy,
        &make_kernel_request(
            &valid_req.spt_token_id,
            GrantTtlSpec {
                not_before: valid_req.not_before,
                expires_at: valid_req.expires_at,
                parent_expires_at: valid_req.parent_expires_at,
                parent_ttl_secs: valid_req.parent_ttl_secs,
            },
            None,
        ),
    );
    assert_eq!(wasm_missing.verdict, "DENY");
    assert_eq!(
        wasm_missing.rejection_code.as_deref(),
        Some("R-I35:MISSING_STATUS_LIST_SNAPSHOT")
    );
    assert_eq!(kernel_missing.decision, ScopeDecisionKind::Deny);
    assert_eq!(
        kernel_missing.deny_reason.as_ref().map(|r| r.code()),
        Some("R-I35:MISSING_STATUS_LIST_SNAPSHOT")
    );

    // 5. R-I35: assinatura adulterada, snapshot expirado e rollback de sequência -> ambos rejeitam com R-I35:INVALID_STATUS_LIST_SNAPSHOT.
    let mut forged_snapshot = active_snapshot.clone();
    forged_snapshot.revoked_grants.clear();

    let expired_snapshot = SignedStatusListSnapshot::sign_with_key(
        "arkhe-status-list-p9",
        10,
        1_759_999_000,
        1_760_000_050, // < host_now (1_760_000_100)
        BTreeSet::new(),
        &status_list_key,
    );

    let rollback_snapshot = SignedStatusListSnapshot::sign_with_key(
        "arkhe-status-list-p9",
        9, // < min_status_list_sequence (10)
        1_760_000_000,
        1_760_000_600,
        BTreeSet::new(),
        &status_list_key,
    );

    for bad_snapshot in [forged_snapshot, expired_snapshot, rollback_snapshot] {
        let mut bad_ctx = valid_ctx.clone();
        bad_ctx.status_list_snapshot = Some(bad_snapshot.clone());

        let wasm_bad = verifier
            .evaluate_and_issue_spt_txn(&revoked_req, &bad_ctx)
            .unwrap();
        let kernel_bad = enforcer.evaluate(
            &kernel_policy,
            &make_kernel_request(
                &revoked_req.spt_token_id,
                GrantTtlSpec {
                    not_before: revoked_req.not_before,
                    expires_at: revoked_req.expires_at,
                    parent_expires_at: revoked_req.parent_expires_at,
                    parent_ttl_secs: revoked_req.parent_ttl_secs,
                },
                Some(bad_snapshot),
            ),
        );
        assert_eq!(wasm_bad.verdict, "DENY");
        assert_eq!(
            wasm_bad.rejection_code.as_deref(),
            Some("R-I35:INVALID_STATUS_LIST_SNAPSHOT")
        );
        assert_eq!(kernel_bad.decision, ScopeDecisionKind::Deny);
        assert_eq!(
            kernel_bad.deny_reason.as_ref().map(|r| r.code()),
            Some("R-I35:INVALID_STATUS_LIST_SNAPSHOT")
        );
    }
}
