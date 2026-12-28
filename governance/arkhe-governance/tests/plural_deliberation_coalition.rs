//! Teste de integração cross-camada (`P-04` -> `arkhe-governance` -> `P-06`).
//!
//! Prova que `PolicyResolver` (`DataCoalitionPolicyResolver`, reaproveitando
//! `PolicyBinding` e `PolicyResolver` em `arkhe-governance`) rejeita contratos
//! de licenciamento e liberação de tesouraria de Data Coalitions quando o
//! atestado `P-04` apresenta polarização (ausência de *bridging* entre grupos)
//! ou omite o hash do registro explícito de dissenso.

use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_governance::{
    plural_deliberation::{
        derive_proposal_id, proposal_id_hash, DataCoalitionPolicyResolver,
        PluralDeliberationAttestation, PluralDeliberationRequirement,
        SignedPluralDeliberationAttestation, PLURAL_DELIBERATION_SCHEMA_VERSION,
    },
    policy_bundle::TrustStore,
    PolicyBinding, PolicyResolver, PolicyVerdict,
};
use ed25519_dalek::SigningKey;

const NOW_UNIX: u64 = 1_700_000_100;
const SAMPLE_PARAMS_DIGEST: Digest32 = Digest32([0x55u8; 32]);

fn sample_binding() -> PolicyBinding {
    PolicyBinding {
        policy_id: "arkhe/data-coalition-p06".to_string(),
        version: 1,
        policy_digest: Digest32([0x22u8; 32]),
    }
}

fn sample_intent_with_params(
    intent_type: WorkIntentType,
    proposal_id: [u8; 32],
    parameters_digest: Digest32,
) -> WorkIntent {
    WorkIntent {
        requested_by: "coalition-operator".to_string(),
        intent_type,
        target: Digest32(proposal_id),
        parameters_digest,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32([0x77u8; 32])),
        claimed_created_at: NOW_UNIX as i64,
    }
}

fn sample_intent(intent_type: WorkIntentType, proposal_id: [u8; 32]) -> WorkIntent {
    sample_intent_with_params(intent_type, proposal_id, SAMPLE_PARAMS_DIGEST)
}

fn sample_bridged_attestation(
    proposal_id: [u8; 32],
    policy_digest: [u8; 32],
    execution_digest: [u8; 32],
) -> PluralDeliberationAttestation {
    let mut att = PluralDeliberationAttestation {
        schema_version: PLURAL_DELIBERATION_SCHEMA_VERSION.to_string(),
        proposal_id,
        policy_digest,
        execution_digest,
        bridging_score_bps: 7_500,
        group_count: 2,
        min_group_support_bps: 7_500,
        participant_count: 8,
        dissent_count: 2,
        dissent_log_hash: [0x33u8; 32],
        issued_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        attestation_digest: [0u8; 32],
    };
    att.attestation_digest = att.compute_digest();
    att
}

fn build_resolver(signing_key: &SigningKey) -> DataCoalitionPolicyResolver {
    let mut trust = TrustStore::new();
    trust
        .insert_signing("arkhe-reputation-p04-v1", signing_key)
        .unwrap();
    DataCoalitionPolicyResolver::new(PluralDeliberationRequirement::default(), trust, NOW_UNIX)
}

#[test]
fn policy_resolver_allows_bridged_p04_attestation_with_dissent_hash() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let binding = sample_binding();
    let salt = proposal_id_hash("COALITION-LIC-001");
    let proposal_id = derive_proposal_id(SAMPLE_PARAMS_DIGEST, salt);
    let intent = sample_intent(WorkIntentType::SignContract, proposal_id);

    let att = sample_bridged_attestation(
        proposal_id,
        binding.policy_digest.0,
        intent.parameters_digest.0,
    );
    let signed = SignedPluralDeliberationAttestation::sign(att, "arkhe-reputation-p04-v1", &key);

    let mut resolver = build_resolver(&key);
    resolver.register_attestation(signed, salt);

    assert!(resolver
        .required_plural_deliberation(&intent, &binding)
        .is_some());
    assert_eq!(resolver.resolve(&intent, &binding), PolicyVerdict::Allow);

    // Liberação de tesouraria (ApproveExpense) vinculada ao mesmo atestado também passa.
    let treasury_intent = sample_intent(WorkIntentType::ApproveExpense, proposal_id);
    assert_eq!(
        resolver.resolve(&treasury_intent, &binding),
        PolicyVerdict::Allow
    );
}

#[test]
fn policy_resolver_rejects_mismatched_parameters_digest() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let binding = sample_binding();
    let salt = proposal_id_hash("COALITION-LIC-PREIMAGE");
    let proposal_id = derive_proposal_id(SAMPLE_PARAMS_DIGEST, salt);

    let att =
        sample_bridged_attestation(proposal_id, binding.policy_digest.0, SAMPLE_PARAMS_DIGEST.0);
    let signed = SignedPluralDeliberationAttestation::sign(att, "arkhe-reputation-p04-v1", &key);

    let mut resolver = build_resolver(&key);
    resolver.register_attestation(signed, salt);

    // Adulteração de parameters_digest mantendo o mesmo intent.target (proposal_id) DEVE falhar fechado.
    let tampered_intent = sample_intent_with_params(
        WorkIntentType::ApproveExpense,
        proposal_id,
        Digest32([0x99u8; 32]),
    );
    match resolver.resolve(&tampered_intent, &binding) {
        PolicyVerdict::Deny(reason) => {
            assert!(
                reason.contains("pré-imagem"),
                "motivo de recusa inesperado: {reason}"
            );
        }
        other => {
            panic!("parameters_digest divergente deveria ser negado fail-closed, obtido {other:?}")
        }
    }

    // parameters_digest zerado também DEVE falhar fechado mesmo se proposal_id derivasse de zero.
    let zero_params = Digest32([0u8; 32]);
    let zero_proposal_id = derive_proposal_id(zero_params, salt);
    let zero_att =
        sample_bridged_attestation(zero_proposal_id, binding.policy_digest.0, zero_params.0);
    let zero_signed =
        SignedPluralDeliberationAttestation::sign(zero_att, "arkhe-reputation-p04-v1", &key);
    resolver.register_attestation(zero_signed, salt);
    let zero_intent =
        sample_intent_with_params(WorkIntentType::SignContract, zero_proposal_id, zero_params);
    assert!(matches!(
        resolver.resolve(&zero_intent, &binding),
        PolicyVerdict::Deny(_)
    ));
}

#[test]
fn policy_resolver_rejects_polarized_attestation_without_bridging() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let binding = sample_binding();
    let salt = proposal_id_hash("COALITION-POLARIZED");
    let proposal_id = derive_proposal_id(SAMPLE_PARAMS_DIGEST, salt);
    let intent = sample_intent(WorkIntentType::SignContract, proposal_id);

    let mut polarized = sample_bridged_attestation(
        proposal_id,
        binding.policy_digest.0,
        intent.parameters_digest.0,
    );
    polarized.bridging_score_bps = 0;
    polarized.min_group_support_bps = 0;
    let signed =
        SignedPluralDeliberationAttestation::sign(polarized, "arkhe-reputation-p04-v1", &key);

    let mut resolver = build_resolver(&key);
    resolver.register_attestation(signed, salt);

    match resolver.resolve(&intent, &binding) {
        PolicyVerdict::Deny(reason) => {
            assert!(
                reason.contains("polarizada"),
                "motivo de recusa inesperado: {reason}"
            );
        }
        other => panic!("atestado polarizado deveria ser negado, obtido {other:?}"),
    }
}

#[test]
fn policy_resolver_rejects_missing_dissent_log_hash() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let binding = sample_binding();
    let salt = proposal_id_hash("COALITION-NO-DISSENT-HASH");
    let proposal_id = derive_proposal_id(SAMPLE_PARAMS_DIGEST, salt);
    let intent = sample_intent(WorkIntentType::ApproveExpense, proposal_id);

    let mut omitted = sample_bridged_attestation(
        proposal_id,
        binding.policy_digest.0,
        intent.parameters_digest.0,
    );
    omitted.dissent_log_hash = [0u8; 32];
    let signed =
        SignedPluralDeliberationAttestation::sign(omitted, "arkhe-reputation-p04-v1", &key);

    let mut resolver = build_resolver(&key);
    resolver.register_attestation(signed, salt);

    match resolver.resolve(&intent, &binding) {
        PolicyVerdict::Deny(reason) => {
            assert!(
                reason.contains("dissenso"),
                "motivo de recusa inesperado: {reason}"
            );
        }
        other => panic!("omissão de dissent_log_hash deveria ser negada, obtido {other:?}"),
    }
}

#[test]
fn policy_resolver_rejects_policy_binding_mismatch_expired_and_tampered_attestation() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[9u8; 32]);
    let binding = sample_binding();
    let salt = proposal_id_hash("COALITION-SECURITY");
    let proposal_id = derive_proposal_id(SAMPLE_PARAMS_DIGEST, salt);
    let intent = sample_intent(WorkIntentType::SignContract, proposal_id);

    // 1. PolicyBinding divergente
    let wrong_policy =
        sample_bridged_attestation(proposal_id, [0x99u8; 32], intent.parameters_digest.0);
    let mut resolver = build_resolver(&key);
    resolver.register_attestation(
        SignedPluralDeliberationAttestation::sign(wrong_policy, "arkhe-reputation-p04-v1", &key),
        salt,
    );
    assert!(matches!(
        resolver.resolve(&intent, &binding),
        PolicyVerdict::Deny(_)
    ));

    // 2. Assinatura de chave não confiável
    let valid_att = sample_bridged_attestation(
        proposal_id,
        binding.policy_digest.0,
        intent.parameters_digest.0,
    );
    let mut resolver_rogue = build_resolver(&key);
    resolver_rogue.register_attestation(
        SignedPluralDeliberationAttestation::sign(
            valid_att.clone(),
            "arkhe-reputation-p04-v1",
            &rogue_key,
        ),
        salt,
    );
    assert!(matches!(
        resolver_rogue.resolve(&intent, &binding),
        PolicyVerdict::Deny(_)
    ));

    // 3. Atestado expirado
    let mut expired_att = valid_att.clone();
    expired_att.expires_at = NOW_UNIX - 1;
    let mut resolver_expired = build_resolver(&key);
    resolver_expired.register_attestation(
        SignedPluralDeliberationAttestation::sign(expired_att, "arkhe-reputation-p04-v1", &key),
        salt,
    );
    assert!(matches!(
        resolver_expired.resolve(&intent, &binding),
        PolicyVerdict::Deny(_)
    ));

    // 4. Digest adulterado após assinatura
    let mut tampered =
        SignedPluralDeliberationAttestation::sign(valid_att, "arkhe-reputation-p04-v1", &key);
    tampered.attestation.bridging_score_bps = 9_999;
    let mut resolver_tampered = build_resolver(&key);
    resolver_tampered.register_attestation(tampered, salt);
    assert!(matches!(
        resolver_tampered.resolve(&intent, &binding),
        PolicyVerdict::Deny(_)
    ));
}

#[test]
fn policy_resolver_rejects_mismatched_or_zero_execution_digest() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let binding = sample_binding();
    let salt = proposal_id_hash("COALITION-EXEC-BINDING");
    let proposal_id = derive_proposal_id(SAMPLE_PARAMS_DIGEST, salt);
    let intent = sample_intent(WorkIntentType::ApproveExpense, proposal_id);

    // 1. Atestado assinado para `execution_digest` divergente de `WorkIntent.parameters_digest`
    //    mesmo quando a pré-imagem de `proposal_id` coincide.
    let mismatched_att =
        sample_bridged_attestation(proposal_id, binding.policy_digest.0, [0x99u8; 32]);
    let signed = SignedPluralDeliberationAttestation::sign(
        mismatched_att.clone(),
        "arkhe-reputation-p04-v1",
        &key,
    );
    let mut resolver = build_resolver(&key);
    resolver.register_attestation(signed, salt);

    match resolver.resolve(&intent, &binding) {
        PolicyVerdict::Deny(reason) => {
            assert!(
                reason.contains("execution_digest"),
                "motivo de recusa inesperado: {reason}"
            );
        }
        other => panic!("execution_digest divergente deveria ser negado, obtido {other:?}"),
    }

    // 2. Atacante altera `execution_digest` no atestado após assinatura para casar com o intent.
    let mut forged =
        SignedPluralDeliberationAttestation::sign(mismatched_att, "arkhe-reputation-p04-v1", &key);
    forged.attestation.execution_digest = intent.parameters_digest.0;
    let mut resolver_forged = build_resolver(&key);
    resolver_forged.register_attestation(forged, salt);
    assert!(
        matches!(
            resolver_forged.resolve(&intent, &binding),
            PolicyVerdict::Deny(_)
        ),
        "alterar execution_digest após assinatura deve invalidar o digest assinado"
    );

    // 3. `execution_digest` nulo (`[0u8; 32]`) deve falhar fechado mesmo com pré-imagem válida.
    let zero_att = sample_bridged_attestation(proposal_id, binding.policy_digest.0, [0u8; 32]);
    let mut resolver_zero = build_resolver(&key);
    resolver_zero.register_attestation(
        SignedPluralDeliberationAttestation::sign(zero_att, "arkhe-reputation-p04-v1", &key),
        salt,
    );
    match resolver_zero.resolve(&intent, &binding) {
        PolicyVerdict::Deny(reason) => {
            assert!(
                reason.contains("execution_digest"),
                "motivo de recusa inesperado: {reason}"
            );
        }
        other => panic!("execution_digest zero deveria falhar fechado, obtido {other:?}"),
    }
}
