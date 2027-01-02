//! Teste real de consumidor/integração (`P4-R5`) validando a emissão literal dos
//! 5 códigos canônicos de P2 nos enums de erro de runtime de `arkhe-governance`:
//! - `BYPASS_ATTEMPT_DENIED`
//! - `TARGET_AUTH_REJECTED`
//! - `REVOKED_AT_USE`
//! - `ECON_ISOLATION_VIOLATION`
//! - `LEDGER_PERSISTENCE_FAILURE`

use arkhe_governance::activation::{
    activate, candidate_digest, ActivationError, ActivationEvent, ActivationStore, Active,
    CommitError, Proposal, TargetKind, PROPOSAL_SCHEMA,
};
use arkhe_governance::authority_snapshot::AuthoritySnapshotError;
use arkhe_governance::mandate::{Ceilings, Constitution, MandateError, CONSTITUTION_SCHEMA};
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyBundleError, PolicyPayload, SignaturePolicy, TrustStore,
};
use arkhe_governance::{
    EconomicIsolationGuard, EconomicPayloadOrigin, EconomicProvisioningPayload,
    FailClosedEconomicIsolationGuard, GovernanceTargetSurface, P2CanonicalError,
    P2CanonicalErrorCode, ECON_ISOLATION_TAG, P2_CANONICAL_ERROR_CODES,
    P2_CODE_BYPASS_ATTEMPT_DENIED, P2_CODE_ECON_ISOLATION_VIOLATION,
    P2_CODE_LEDGER_PERSISTENCE_FAILURE, P2_CODE_REVOKED_AT_USE, P2_CODE_TARGET_AUTH_REJECTED,
};
use ed25519_dalek::SigningKey;

struct FailingPersistenceStore;

impl ActivationStore for FailingPersistenceStore {
    fn active(&self, _policy_id: &str) -> Result<Option<Active>, String> {
        Ok(None)
    }

    fn is_consumed(&self, _proposal_id: &str) -> Result<bool, String> {
        Ok(false)
    }

    fn commit(
        &mut self,
        _expected_candidate_digest: Option<&str>,
        _next: &Active,
        _event: &ActivationEvent,
    ) -> Result<(), CommitError> {
        Err(CommitError::Storage(
            "falha simulada de persistência durável no ledger de ativação".into(),
        ))
    }
}

#[test]
fn p4_r5_arkhe_governance_emits_all_five_literal_p2_canonical_error_codes() {
    // 0. Garante integridade da lista canônica e roundtrip serde/Display dos 5 códigos literais.
    assert_eq!(
        P2_CANONICAL_ERROR_CODES,
        [
            "BYPASS_ATTEMPT_DENIED",
            "TARGET_AUTH_REJECTED",
            "REVOKED_AT_USE",
            "ECON_ISOLATION_VIOLATION",
            "LEDGER_PERSISTENCE_FAILURE",
        ]
    );
    for literal in P2_CANONICAL_ERROR_CODES {
        let parsed = P2CanonicalErrorCode::from_code(literal)
            .expect("código canônico P2 deve ser reconhecido");
        assert_eq!(parsed.as_str(), literal);
        assert_eq!(parsed.to_string(), literal);
        let json = serde_json::to_string(&parsed).expect("serialização JSON do código P2");
        assert_eq!(json, format!("\"{literal}\""));
        let decoded: P2CanonicalErrorCode =
            serde_json::from_str(&json).expect("desserialização JSON do código P2");
        assert_eq!(decoded, parsed);
    }

    // 1. ECON_ISOLATION_VIOLATION — guardião real FC-07 / ADV-SA-09 bloqueia vote_weight != 0.
    let econ_guard = FailClosedEconomicIsolationGuard;
    let econ_err = econ_guard
        .admit_governance_vote(
            GovernanceTargetSurface::L10FederationQuorum,
            &EconomicProvisioningPayload {
                origin: EconomicPayloadOrigin::BillingLoopVuRjRlhmN9M,
                source_ref: "inv-p4-r5-01".into(),
                isolation_tag: Some(ECON_ISOLATION_TAG.into()),
                vote_weight: 5,
                target_surface: Some(GovernanceTargetSurface::L10FederationQuorum),
                requested_governance_influence: true,
            },
        )
        .expect_err("payload econômico com vote_weight != 0 deve falhar fechado");
    assert_eq!(
        econ_err.p2_canonical_code(),
        P2CanonicalErrorCode::EconIsolationViolation
    );
    assert_eq!(econ_err.p2_code_str(), P2_CODE_ECON_ISOLATION_VIOLATION);

    // 2. BYPASS_ATTEMPT_DENIED — tentativa de delegar decisão reservada da Constituição.
    let invalid_constitution = Constitution {
        schema: CONSTITUTION_SCHEMA.into(),
        effects: vec!["deploy_prod".into()],
        reserved: vec!["deploy_prod".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 0,
            daily_minor: 0,
        },
        max_mandate_seconds: 3600,
        jurisdictions: vec!["BR".into()],
    };
    let mandate_err = invalid_constitution
        .validate()
        .expect_err("delegação de efeito reservado deve falhar fechado");
    assert!(matches!(
        mandate_err,
        MandateError::ReservedDecisionDelegated(_)
    ));
    assert_eq!(
        mandate_err.p2_canonical_code(),
        P2CanonicalErrorCode::BypassAttemptDenied
    );
    assert_eq!(mandate_err.p2_code_str(), P2_CODE_BYPASS_ATTEMPT_DENIED);

    // 3. REVOKED_AT_USE — bundle expirado ou kill-switch engajado no momento do uso.
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("founder-key-1", &signing_key)
        .expect("registrar chave no TrustStore");

    let candidate = b"policy-artifact-v1";
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "aa".repeat(16),
        agent_id: "agent-p4-r5".into(),
        previous_candidate_digest: None,
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(candidate),
        context_digest: format!("blake3:{}", "ab".repeat(32)),
        scope: "governance".into(),
    };
    let signed_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "pol-p4-r5".into(),
            statements: serde_json::to_value(&proposal).expect("serializar proposta"),
        },
        1,
        1,
        "founder",
        "founder-key-1",
        1_000,
        1_100,
        &signing_key,
    );

    let revoked_err = signed_bundle
        .verify(&trust_store, 0, SignaturePolicy::Required, 1_200)
        .expect_err("bundle expirado deve ser rejeitado no momento do uso");
    assert_eq!(revoked_err, PolicyBundleError::Expired);
    assert_eq!(
        revoked_err.p2_canonical_code(),
        P2CanonicalErrorCode::RevokedAtUse
    );
    assert_eq!(revoked_err.p2_code_str(), P2_CODE_REVOKED_AT_USE);

    let kill_switch_err = AuthoritySnapshotError::KillSwitchEngaged { epoch: 42 };
    assert_eq!(kill_switch_err.p2_code_str(), P2_CODE_REVOKED_AT_USE);

    // 4. TARGET_AUTH_REJECTED — assinatura rejeitada por chave desconhecida no TrustStore.
    let other_key = SigningKey::from_bytes(&[9u8; 32]);
    let mut other_store = TrustStore::new();
    other_store
        .insert_signing("other-key-1", &other_key)
        .expect("registrar outra chave no TrustStore");
    let target_auth_err = signed_bundle
        .verify(&other_store, 0, SignaturePolicy::Required, 1_050)
        .expect_err("chave desconhecida no TrustStore deve falhar fechado");
    assert_eq!(target_auth_err, PolicyBundleError::UnknownKey);
    assert_eq!(
        target_auth_err.p2_canonical_code(),
        P2CanonicalErrorCode::TargetAuthRejected
    );
    assert_eq!(target_auth_err.p2_code_str(), P2_CODE_TARGET_AUTH_REJECTED);

    // 5. LEDGER_PERSISTENCE_FAILURE — falha de commit durável em `activate()`.
    let mut failing_store = FailingPersistenceStore;
    let persistence_err = activate(
        &mut failing_store,
        &signed_bundle,
        candidate,
        &trust_store,
        SignaturePolicy::Required,
        1_050,
    )
    .expect_err(
        "falha de persistência no ActivationStore deve propagar LEDGER_PERSISTENCE_FAILURE",
    );
    assert!(matches!(persistence_err, ActivationError::Storage(_)));
    assert_eq!(
        persistence_err.p2_canonical_code(),
        P2CanonicalErrorCode::LedgerPersistenceFailure
    );
    assert_eq!(
        persistence_err.p2_code_str(),
        P2_CODE_LEDGER_PERSISTENCE_FAILURE
    );
}
