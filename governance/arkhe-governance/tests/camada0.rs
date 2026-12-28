//! Camada 0, as files the code checks.
//!
//! The constitution and the mandates committed under `governance/camada0/` are
//! real `SignedPolicyBundle`s: they verify under the production posture
//! (`SignaturePolicy::Required`), they refuse to be reinstated after a version
//! bump, they expire, and they break if a statement is edited. The mandates are
//! then checked for containment: a delegation may only narrow what it descends
//! from.

use arkhe_governance::mandate::{
    mandate_within_constitution, mandate_within_mandate, Constitution, Mandate, MandateError,
};
use arkhe_governance::policy_bundle::{
    PolicyBundleError, PolicyPayload, SignaturePolicy, SignedPolicyBundle, TrustStore,
};
use serde_json::Value;

const CONSTITUTION: &str = include_str!("../../camada0/CONSTITUTION-v1.json");
const MANDATE_ENGINEERING: &str = include_str!("../../camada0/MANDATE-engineering-v1.json");
const MANDATE_EVIDENCE: &str = include_str!("../../camada0/MANDATE-evidence-v1.json");
const TRUST_STORE: &str = include_str!("../../camada0/DEV-TRUST-STORE.json");
const TRUST_REGISTRY: &str = include_str!("../../trust-registry/public-keys.json");

/// Inside every window of the committed files.
const NOW: i64 = 1_795_200_000;
const NINETY_ONE_DAYS: i64 = 91 * 86_400;

fn bundle(source: &str) -> SignedPolicyBundle {
    serde_json::from_str(source).expect("the committed bundle parses")
}

/// The deployment's trust store, built from the committed anchors. The bundle
/// never carries its own trust material.
fn trust_store() -> TrustStore {
    let document: Value = serde_json::from_str(TRUST_STORE).unwrap();
    let mut store = TrustStore::new();
    for anchor in document["anchors"].as_array().unwrap() {
        let key: [u8; 32] = hex::decode(anchor["public_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        store
            .insert(anchor["key_id"].as_str().unwrap(), key)
            .expect("the anchor is a valid key");
    }
    store
}

fn constitution() -> (Constitution, String) {
    let bundle = bundle(CONSTITUTION);
    let constitution: Constitution =
        serde_json::from_value(bundle.payload.statements.clone()).expect("statements are typed");
    let digest = format!("blake3:{}", bundle.payload_digest().to_hex());
    (constitution, digest)
}

fn mandate(source: &str) -> (Mandate, SignedPolicyBundle) {
    let bundle = bundle(source);
    let mandate: Mandate =
        serde_json::from_value(bundle.payload.statements.clone()).expect("statements are typed");
    (mandate, bundle)
}

#[test]
fn the_committed_constitution_verifies_under_the_production_posture() {
    let bundle = bundle(CONSTITUTION);
    let binding = bundle
        .verify(&trust_store(), 1, SignaturePolicy::Required, NOW)
        .expect("the committed constitution verifies");
    assert_eq!(binding.policy_id, "arkhe-constitution");
    assert_eq!(binding.version, 1);
    assert_eq!(binding.policy_digest, bundle.payload_digest());
}

#[test]
fn an_empty_trust_store_is_a_configuration_error_not_a_pass() {
    assert_eq!(
        bundle(CONSTITUTION).verify(&TrustStore::new(), 1, SignaturePolicy::Required, NOW),
        Err(PolicyBundleError::TrustStoreRequired)
    );
}

#[test]
fn a_retired_constitution_cannot_be_reinstated() {
    // The deployment has already accepted version 2; re-presenting version 1,
    // still validly signed, is a rollback.
    assert_eq!(
        bundle(CONSTITUTION).verify(&trust_store(), 2, SignaturePolicy::Required, NOW),
        Err(PolicyBundleError::RollbackDetected)
    );
}

#[test]
fn the_constitution_has_an_end_and_a_beginning() {
    let bundle = bundle(CONSTITUTION);
    assert_eq!(
        bundle.verify(
            &trust_store(),
            1,
            SignaturePolicy::Required,
            bundle.issued_at - 1
        ),
        Err(PolicyBundleError::NotYetValid)
    );
    assert_eq!(
        bundle.verify(
            &trust_store(),
            1,
            SignaturePolicy::Required,
            bundle.expires_at
        ),
        Err(PolicyBundleError::Expired),
        "expires_at is exclusive, so a yearly review is not optional"
    );
}

#[test]
fn an_unsigned_constitution_is_refused_in_production() {
    let mut bundle = bundle(CONSTITUTION);
    bundle.signature = None;
    assert_eq!(
        bundle.verify(&trust_store(), 1, SignaturePolicy::Required, NOW),
        Err(PolicyBundleError::UnsignedBundle)
    );
}

#[test]
fn raising_a_ceiling_after_signing_breaks_the_signature() {
    let mut bundle = bundle(CONSTITUTION);
    bundle.payload.statements["ceilings"]["daily_minor"] = Value::from(100_000_000u64);
    assert_eq!(
        bundle.verify(&trust_store(), 1, SignaturePolicy::Required, NOW),
        Err(PolicyBundleError::InvalidSignature),
        "the signature covers the statements, so the ceilings are not editable"
    );
}

#[test]
fn the_committed_mandates_verify_and_stay_inside_the_constitution() {
    let (constitution, digest) = constitution();
    for source in [MANDATE_ENGINEERING, MANDATE_EVIDENCE] {
        let (mandate, bundle) = mandate(source);
        bundle
            .verify(&trust_store(), 1, SignaturePolicy::Required, NOW)
            .expect("the committed mandate verifies");
        assert_eq!(
            mandate_within_constitution(
                &constitution,
                &digest,
                &mandate,
                bundle.issued_at,
                bundle.expires_at,
            ),
            Ok(()),
            "{} is outside the constitution",
            bundle.payload.policy_id
        );
        // No committed mandate spends anything.
        assert_eq!(mandate.ceilings.per_action_minor, 0);
        assert_eq!(mandate.ceilings.daily_minor, 0);
    }
}

#[test]
fn a_mandate_cannot_carry_a_reserved_decision() {
    let (constitution, digest) = constitution();
    let (mut mandate, bundle) = mandate(MANDATE_ENGINEERING);
    assert!(constitution
        .reserved
        .iter()
        .any(|r| r == "promote_to_production"));
    mandate.effects.push("promote_to_production".into());
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &mandate,
            bundle.issued_at,
            bundle.expires_at
        ),
        Err(MandateError::ReservedDecisionDelegated(
            "promote_to_production".into()
        ))
    );
}

#[test]
fn a_mandate_cannot_permit_what_the_constitution_omits() {
    let (constitution, digest) = constitution();
    let (mut mandate, bundle) = mandate(MANDATE_EVIDENCE);
    mandate.effects.push("send_external_email".into());
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &mandate,
            bundle.issued_at,
            bundle.expires_at
        ),
        Err(MandateError::EffectNotPermitted(
            "send_external_email".into()
        ))
    );
}

#[test]
fn a_mandate_cannot_raise_a_ceiling_or_change_currency() {
    let (constitution, digest) = constitution();
    let (mandate, bundle) = mandate(MANDATE_EVIDENCE);

    let mut greedy = mandate.clone();
    greedy.ceilings.daily_minor = constitution.ceilings.daily_minor + 1;
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &greedy,
            bundle.issued_at,
            bundle.expires_at
        ),
        Err(MandateError::CeilingExceeded {
            limit: constitution.ceilings.daily_minor,
            requested: constitution.ceilings.daily_minor + 1,
        })
    );

    let mut foreign = mandate;
    foreign.ceilings.currency = "USD".into();
    assert!(matches!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &foreign,
            bundle.issued_at,
            bundle.expires_at
        ),
        Err(MandateError::CurrencyMismatch { .. })
    ));
}

#[test]
fn a_mandate_cannot_outlive_the_longest_delegation() {
    let (constitution, digest) = constitution();
    let (mandate, bundle) = mandate(MANDATE_EVIDENCE);
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &mandate,
            bundle.issued_at,
            bundle.issued_at + NINETY_ONE_DAYS,
        ),
        Err(MandateError::WindowTooLong {
            maximum: constitution.max_mandate_seconds,
            requested: NINETY_ONE_DAYS,
        })
    );
}

#[test]
fn a_mandate_from_another_constitution_is_refused() {
    let (constitution, digest) = constitution();
    let (mut mandate, bundle) = mandate(MANDATE_EVIDENCE);
    mandate.constitution_digest = format!("blake3:{}", "0".repeat(64));
    assert!(matches!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &mandate,
            bundle.issued_at,
            bundle.expires_at
        ),
        Err(MandateError::ConstitutionMismatch { .. })
    ));
}

#[test]
fn a_subdelegation_may_only_narrow_its_parent() {
    let (constitution, digest) = constitution();
    let (parent, parent_bundle) = mandate(MANDATE_ENGINEERING);
    let parent_digest = format!("blake3:{}", parent_bundle.payload_digest().to_hex());

    // A narrower child: a subset of the parent's effects.
    let mut child = parent.clone();
    child.parent_mandate_digest = Some(parent_digest.clone());
    child.cell = "engineering/tests".into();
    child.purpose = "Run the test suite only.".into();
    child.effects = vec!["run_tests".into()];
    assert_eq!(
        mandate_within_mandate(
            &constitution,
            &digest,
            &parent,
            &parent_digest,
            &child,
            parent_bundle.issued_at,
            parent_bundle.expires_at,
        ),
        Ok(())
    );

    // The same child asking for one effect the parent does not hold, even
    // though the constitution permits it.
    let mut wider = child.clone();
    wider.effects.push("prepare_evidence_bundle".into());
    assert!(constitution
        .effects
        .iter()
        .any(|e| e == "prepare_evidence_bundle"));
    assert_eq!(
        mandate_within_mandate(
            &constitution,
            &digest,
            &parent,
            &parent_digest,
            &wider,
            parent_bundle.issued_at,
            parent_bundle.expires_at,
        ),
        Err(MandateError::EffectNotPermitted(
            "prepare_evidence_bundle".into()
        )),
        "a subdelegation inherits from its parent, not from the constitution"
    );

    // And a child that does not name its parent.
    let mut orphan = child;
    orphan.parent_mandate_digest = None;
    assert!(matches!(
        mandate_within_mandate(
            &constitution,
            &digest,
            &parent,
            &parent_digest,
            &orphan,
            parent_bundle.issued_at,
            parent_bundle.expires_at,
        ),
        Err(MandateError::ParentMismatch { .. })
    ));
}

#[test]
fn a_constitution_that_reserves_what_it_permits_is_refused() {
    let (mut constitution, _) = constitution();
    constitution.reserved.push("run_tests".into());
    assert_eq!(
        constitution.validate(),
        Err(MandateError::ReservedDecisionDelegated("run_tests".into())),
        "permitting and reserving the same effect is not a policy, it is a contradiction"
    );
}

/// The constitution's digest is what every mandate cites, so it must be
/// reproducible from the committed bytes alone.
#[test]
fn the_constitution_digest_the_mandates_cite_is_the_committed_one() {
    let (_, digest) = constitution();
    let payload: PolicyPayload = bundle(CONSTITUTION).payload;
    assert_eq!(digest, format!("blake3:{}", payload.digest().to_hex()));
    for source in [MANDATE_ENGINEERING, MANDATE_EVIDENCE] {
        let (mandate, _) = mandate(source);
        assert_eq!(mandate.constitution_digest, digest);
    }
}

const COMMITTED_TRUST_REGISTRY: &str = include_str!("../../trust-registry/public-keys.json");

#[allow(clippy::too_many_arguments)]
fn build_trust_registry_fixture(
    org_a: &str,
    org_b: &str,
    jurisdiction_a: &str,
    jurisdiction_b: &str,
    min_distinct_orgs: u32,
    min_distinct_jurisdictions: u32,
    revocation_epoch: u64,
    snapshot_issued_at: i64,
    snapshot_ttl_seconds: u64,
) -> (
    arkhe_governance::policy_bundle::GovernanceTrustRegistry,
    Vec<arkhe_governance::policy_bundle::QuorumApproval>,
) {
    use arkhe_governance::policy_bundle::{
        CustodyModel, GovernanceTrustRegistry, QuorumApproval, TrustedGovernanceKey,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let signer_a = SigningKey::from_bytes(&[11u8; 32]);
    let signer_b = SigningKey::from_bytes(&[22u8; 32]);
    let registry = GovernanceTrustRegistry {
        version: 2,
        registry_id: "camada0-test-registry".into(),
        threshold: 2,
        min_distinct_orgs,
        min_distinct_jurisdictions,
        min_independent_custody: 1,
        revocation_epoch,
        snapshot_issued_at,
        snapshot_ttl_seconds,
        keys: vec![
            TrustedGovernanceKey {
                key_id: "key-a".into(),
                public_key: signer_a.verifying_key().to_bytes(),
                active: true,
                policy_ids: vec!["arkhe-constitution".into()],
                valid_from_ms: (NOW - 3_600) * 1_000,
                valid_until_ms: (NOW + 86_400) * 1_000,
                org_id: org_a.into(),
                custody_model: CustodyModel::IndependentCustodian,
                jurisdiction: jurisdiction_a.into(),
            },
            TrustedGovernanceKey {
                key_id: "key-b".into(),
                public_key: signer_b.verifying_key().to_bytes(),
                active: true,
                policy_ids: vec!["arkhe-constitution".into()],
                valid_from_ms: (NOW - 3_600) * 1_000,
                valid_until_ms: (NOW + 86_400) * 1_000,
                org_id: org_b.into(),
                custody_model: CustodyModel::HsmQuorum,
                jurisdiction: jurisdiction_b.into(),
            },
        ],
    };
    let registry_digest = registry.digest();
    let approvals = [("key-a", &signer_a), ("key-b", &signer_b)]
        .into_iter()
        .map(|(key_id, signer)| {
            let msg = format!("approval:{}:{}", registry_digest.to_hex(), key_id);
            QuorumApproval {
                key_id: key_id.into(),
                signature_hex: hex::encode(signer.sign(msg.as_bytes()).to_bytes()),
            }
        })
        .collect();
    (registry, approvals)
}

#[test]
fn quorum_from_same_org_fails_institutional_separation() {
    use arkhe_governance::policy_bundle::TrustRegistryError;

    // 2-de-2 chaves distintas em jurisdições diferentes, mas sob o mesmo org_id:
    // redundância de custódia não pode passar como separação institucional.
    let (registry, approvals) =
        build_trust_registry_fixture("org-alpha", "org-alpha", "BR", "CH", 2, 2, 5, NOW, 3_600);
    let digest = registry.digest();
    let result = registry.verify_quorum("arkhe-constitution", &approvals, digest, 5, NOW, |id| {
        format!("approval:{}:{}", digest.to_hex(), id).into_bytes()
    });
    assert_eq!(
        result,
        Err(TrustRegistryError::InsufficientInstitutionalSeparation {
            required: 2,
            found: 1,
        })
    );
}

#[test]
fn quorum_from_single_jurisdiction_fails_diversity_policy() {
    use arkhe_governance::policy_bundle::TrustRegistryError;

    // 2 organizações distintas, mas na mesma jurisdição quando a política exige >= 2.
    let (registry, approvals) =
        build_trust_registry_fixture("org-alpha", "org-beta", "BR", "BR", 2, 2, 5, NOW, 3_600);
    let digest = registry.digest();
    let result = registry.verify_quorum("arkhe-constitution", &approvals, digest, 5, NOW, |id| {
        format!("approval:{}:{}", digest.to_hex(), id).into_bytes()
    });
    assert_eq!(
        result,
        Err(TrustRegistryError::InsufficientJurisdictionalDiversity {
            required: 2,
            found: 1,
        })
    );

    // Quando a política torna a diversidade jurisdicional opcional (min_distinct_jurisdictions = 1),
    // o mesmo quórum multi-org passa.
    let (optional_registry, optional_approvals) =
        build_trust_registry_fixture("org-alpha", "org-beta", "BR", "BR", 2, 1, 5, NOW, 3_600);
    let optional_digest = optional_registry.digest();
    let verified = optional_registry
        .verify_quorum(
            "arkhe-constitution",
            &optional_approvals,
            optional_digest,
            5,
            NOW,
            |id| format!("approval:{}:{}", optional_digest.to_hex(), id).into_bytes(),
        )
        .expect("política com min_distinct_jurisdictions=1 aceita mesma jurisdição");
    assert_eq!(verified.distinct_orgs, 2);
    assert_eq!(verified.distinct_jurisdictions, 1);
    assert_eq!(verified.independent_custody_signers, 2);
}

#[test]
fn quorum_with_only_self_custody_fails_independence_policy() {
    use arkhe_governance::policy_bundle::{CustodyModel, QuorumApproval, TrustRegistryError};
    use ed25519_dalek::{Signer, SigningKey};

    let signer_a = SigningKey::from_bytes(&[11u8; 32]);
    let signer_b = SigningKey::from_bytes(&[22u8; 32]);
    let sign_all = |registry_digest: arkhe_core::Digest32| -> Vec<QuorumApproval> {
        [("key-a", &signer_a), ("key-b", &signer_b)]
            .into_iter()
            .map(|(key_id, signer)| {
                let msg = format!("approval:{}:{}", registry_digest.to_hex(), key_id);
                QuorumApproval {
                    key_id: key_id.into(),
                    signature_hex: hex::encode(signer.sign(msg.as_bytes()).to_bytes()),
                }
            })
            .collect()
    };

    // 2-de-2 organizações e jurisdições distintas, mas 100% SelfCustody quando a política exige >= 1 independente.
    let (mut self_only_registry, _) =
        build_trust_registry_fixture("org-alpha", "org-beta", "BR", "CH", 2, 2, 5, NOW, 3_600);
    self_only_registry.keys[0].custody_model = CustodyModel::SelfCustody;
    self_only_registry.keys[1].custody_model = CustodyModel::SelfCustody;
    self_only_registry.min_independent_custody = 1;
    let self_only_digest = self_only_registry.digest();
    let self_only_approvals = sign_all(self_only_digest);
    let result = self_only_registry.verify_quorum(
        "arkhe-constitution",
        &self_only_approvals,
        self_only_digest,
        5,
        NOW,
        |id| format!("approval:{}:{}", self_only_digest.to_hex(), id).into_bytes(),
    );
    assert_eq!(
        result,
        Err(TrustRegistryError::InsufficientCustodyIndependence {
            required: 1,
            found: 0,
        })
    );

    // Quando o registro declara explicitamente min_independent_custody = 0, o mesmo quórum passa e expõe 0 signatários independentes.
    let mut explicit_self_registry = self_only_registry.clone();
    explicit_self_registry.min_independent_custody = 0;
    let explicit_self_digest = explicit_self_registry.digest();
    assert_ne!(
        explicit_self_digest, self_only_digest,
        "min_independent_custody deve integrar o digest canônico do registro"
    );
    let explicit_self_approvals = sign_all(explicit_self_digest);
    let verified_self = explicit_self_registry
        .verify_quorum(
            "arkhe-constitution",
            &explicit_self_approvals,
            explicit_self_digest,
            5,
            NOW,
            |id| format!("approval:{}:{}", explicit_self_digest.to_hex(), id).into_bytes(),
        )
        .expect("min_independent_custody=0 aceita quórum SelfCustody explicitamente");
    assert_eq!(verified_self.independent_custody_signers, 0);

    // 1 SelfCustody + 1 IndependentCustodian satisfaz min_independent_custody = 1, mas falha para 2.
    let mut mixed_registry = self_only_registry.clone();
    mixed_registry.keys[1].custody_model = CustodyModel::IndependentCustodian;
    mixed_registry.min_independent_custody = 1;
    let mixed_digest = mixed_registry.digest();
    let mixed_approvals = sign_all(mixed_digest);
    let verified_mixed = mixed_registry
        .verify_quorum(
            "arkhe-constitution",
            &mixed_approvals,
            mixed_digest,
            5,
            NOW,
            |id| format!("approval:{}:{}", mixed_digest.to_hex(), id).into_bytes(),
        )
        .expect("um signatário com custódia independente satisfaz min_independent_custody=1");
    assert_eq!(verified_mixed.independent_custody_signers, 1);

    let mut strict_mixed_registry = mixed_registry;
    strict_mixed_registry.min_independent_custody = 2;
    let strict_mixed_digest = strict_mixed_registry.digest();
    let strict_mixed_approvals = sign_all(strict_mixed_digest);
    assert_eq!(
        strict_mixed_registry.verify_quorum(
            "arkhe-constitution",
            &strict_mixed_approvals,
            strict_mixed_digest,
            5,
            NOW,
            |id| format!("approval:{}:{}", strict_mixed_digest.to_hex(), id).into_bytes(),
        ),
        Err(TrustRegistryError::InsufficientCustodyIndependence {
            required: 2,
            found: 1,
        })
    );

    // IndependentCustodian + HsmQuorum conta 2 signatários independentes.
    let (mut both_independent_registry, _) =
        build_trust_registry_fixture("org-alpha", "org-beta", "BR", "CH", 2, 2, 5, NOW, 3_600);
    both_independent_registry.min_independent_custody = 2;
    let both_digest = both_independent_registry.digest();
    let both_approvals = sign_all(both_digest);
    let verified_both = both_independent_registry
        .verify_quorum(
            "arkhe-constitution",
            &both_approvals,
            both_digest,
            5,
            NOW,
            |id| format!("approval:{}:{}", both_digest.to_hex(), id).into_bytes(),
        )
        .expect("IndependentCustodian + HsmQuorum satisfaz min_independent_custody=2");
    assert_eq!(verified_both.independent_custody_signers, 2);

    // min_independent_custody acima do número total de chaves falha em validate().
    let mut impossible_registry = both_independent_registry;
    impossible_registry.min_independent_custody = 3;
    assert!(matches!(
        impossible_registry.validate(),
        Err(TrustRegistryError::InvalidRegistry(_))
    ));
}

#[test]
fn expired_snapshot_or_stale_revocation_epoch_is_rejected() {
    use arkhe_governance::policy_bundle::TrustRegistryError;

    let (registry, approvals) =
        build_trust_registry_fixture("org-alpha", "org-beta", "BR", "CH", 2, 2, 4, NOW, 3_600);
    let digest = registry.digest();
    let msg = |id: &str| format!("approval:{}:{}", digest.to_hex(), id).into_bytes();

    // Época de revogação abaixo do piso pinado é recusada.
    assert_eq!(
        registry.verify_quorum("arkhe-constitution", &approvals, digest, 5, NOW, msg),
        Err(TrustRegistryError::StaleRevocationEpoch {
            pinned_min_epoch: 5,
            found_epoch: 4,
        })
    );

    // Fronteira exata do TTL (`now == snapshot_issued_at + snapshot_ttl_seconds`) ainda é válida.
    let verified = registry
        .verify_quorum(
            "arkhe-constitution",
            &approvals,
            digest,
            4,
            NOW + 3_600,
            msg,
        )
        .expect("fronteira inclusiva do TTL deve passar");
    assert_eq!(verified.revocation_epoch, 4);

    // Um segundo após o TTL (`now > snapshot_issued_at + snapshot_ttl_seconds`) é recusado.
    assert_eq!(
        registry.verify_quorum(
            "arkhe-constitution",
            &approvals,
            digest,
            4,
            NOW + 3_601,
            msg,
        ),
        Err(TrustRegistryError::SnapshotExpired {
            snapshot_issued_at: NOW,
            snapshot_ttl_seconds: 3_600,
            now: NOW + 3_601,
        })
    );
}

#[test]
fn committed_unprovisioned_trust_registry_parses_v2_and_fails_closed() {
    use arkhe_governance::policy_bundle::GovernanceTrustRegistry;

    let registry: GovernanceTrustRegistry = serde_json::from_str(COMMITTED_TRUST_REGISTRY)
        .expect("public-keys.json deve aderir ao esquema v2");
    assert_eq!(registry.version, 2);
    assert_eq!(
        registry.registry_id,
        "UNPROVISIONED-INDEPENDENT-GOVERNANCE-REGISTRY"
    );
    assert_eq!(registry.min_independent_custody, 1);
    assert!(registry.keys.is_empty());
    assert!(
        registry.validate().is_err(),
        "registro não provisionado deve falhar fechado"
    );
}

#[test]
fn a_mandate_cannot_exceed_constitution_jurisdictions() {
    let (constitution, digest) = constitution();
    let (mandate, bundle) = mandate(MANDATE_ENGINEERING);

    // Jurisdição fora da Constituição ("US" quando a Constituição só autoriza ["BR"]).
    let mut foreign = mandate.clone();
    foreign.jurisdictions = vec!["BR".into(), "US".into()];
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &foreign,
            bundle.issued_at,
            bundle.expires_at,
        ),
        Err(MandateError::JurisdictionNotPermitted("US".into()))
    );

    // Lista de jurisdições vazia em mandato é recusada fail-closed.
    let mut empty = mandate.clone();
    empty.jurisdictions.clear();
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &empty,
            bundle.issued_at,
            bundle.expires_at,
        ),
        Err(MandateError::EmptyJurisdictions)
    );

    // Código inválido em mandato é recusado fail-closed.
    let mut malformed = mandate;
    malformed.jurisdictions = vec!["br".into()];
    assert_eq!(
        mandate_within_constitution(
            &constitution,
            &digest,
            &malformed,
            bundle.issued_at,
            bundle.expires_at,
        ),
        Err(MandateError::InvalidJurisdiction("br".into()))
    );
}

#[test]
fn a_subdelegation_cannot_widen_parent_jurisdictions() {
    let (mut constitution, digest) = constitution();
    constitution.jurisdictions = vec!["BR".into(), "US".into(), "EU".into()];

    let (mut parent, parent_bundle) = mandate(MANDATE_ENGINEERING);
    parent.jurisdictions = vec!["BR".into(), "EU".into()];
    let parent_digest = format!("blake3:{}", parent_bundle.payload_digest().to_hex());

    // Subdelegação que estreita as jurisdições do pai ("BR" ⊂ ["BR", "EU"]) é aceita.
    let mut narrowed_child = parent.clone();
    narrowed_child.parent_mandate_digest = Some(parent_digest.clone());
    narrowed_child.cell = "engineering/br".into();
    narrowed_child.jurisdictions = vec!["BR".into()];
    assert_eq!(
        mandate_within_mandate(
            &constitution,
            &digest,
            &parent,
            &parent_digest,
            &narrowed_child,
            parent_bundle.issued_at,
            parent_bundle.expires_at,
        ),
        Ok(())
    );

    // Subdelegação que solicita "US" (permitido na Constituição, mas ausente no pai) é recusada.
    let mut widened_child = narrowed_child.clone();
    widened_child.jurisdictions = vec!["BR".into(), "US".into()];
    assert_eq!(
        mandate_within_mandate(
            &constitution,
            &digest,
            &parent,
            &parent_digest,
            &widened_child,
            parent_bundle.issued_at,
            parent_bundle.expires_at,
        ),
        Err(MandateError::JurisdictionNotPermitted("US".into())),
        "subdelegation cannot reclaim a jurisdiction the parent mandate does not hold"
    );

    // Subdelegação com lista de jurisdições vazia é recusada.
    let mut empty_child = narrowed_child;
    empty_child.jurisdictions.clear();
    assert_eq!(
        mandate_within_mandate(
            &constitution,
            &digest,
            &parent,
            &parent_digest,
            &empty_child,
            parent_bundle.issued_at,
            parent_bundle.expires_at,
        ),
        Err(MandateError::EmptyJurisdictions)
    );
}

#[test]
fn an_empty_or_invalid_constitution_jurisdiction_is_refused() {
    let (base, _) = constitution();

    // Lista vazia.
    let mut empty = base.clone();
    empty.jurisdictions.clear();
    assert_eq!(empty.validate(), Err(MandateError::EmptyJurisdictions));

    // Códigos inválidos (minúsculas, tamanho != 2, caracteres não-alfabéticos, vazio).
    for invalid in ["br", "BRA", "B", "B1", "", "BR "] {
        let mut c = base.clone();
        c.jurisdictions = vec![invalid.into()];
        assert_eq!(
            c.validate(),
            Err(MandateError::InvalidJurisdiction(invalid.into())),
            "invalid jurisdiction code '{invalid}' must be refused"
        );
    }

    // Duplicatas.
    let mut duplicate = base.clone();
    duplicate.jurisdictions = vec!["BR".into(), "US".into(), "BR".into()];
    assert_eq!(
        duplicate.validate(),
        Err(MandateError::InvalidJurisdiction("BR".into()))
    );

    // Múltiplos códigos ISO-3166-1 alpha-2 em caixa alta (BR, US, EU) são aceitos.
    let mut valid_multi = base;
    valid_multi.jurisdictions = vec!["BR".into(), "US".into(), "EU".into()];
    assert_eq!(valid_multi.validate(), Ok(()));
}

#[test]
fn stale_revocation_epoch_or_expired_trust_snapshot_is_rejected() {
    let registry_doc: Value =
        serde_json::from_str(TRUST_REGISTRY).expect("committed trust registry parses");
    let revocation_epoch = registry_doc["revocation_epoch"]
        .as_u64()
        .expect("trust registry must declare monotonic revocation_epoch");
    let snapshot_ttl_seconds = registry_doc["snapshot_ttl_seconds"]
        .as_u64()
        .expect("trust registry must declare snapshot_ttl_seconds");
    assert!(snapshot_ttl_seconds > 0);

    let constitution = bundle(CONSTITUTION);
    let fresh_store = trust_store()
        .with_revocation_epoch(revocation_epoch)
        .with_snapshot_ttl(NOW - 60, snapshot_ttl_seconds);
    assert!(constitution
        .verify_with_revocation_epoch(
            &fresh_store,
            1,
            revocation_epoch,
            SignaturePolicy::Required,
            NOW,
        )
        .is_ok());

    // Rollback ou snapshot com revocation_epoch abaixo do piso monotônico exigido: rejeitado.
    assert_eq!(
        constitution.verify_with_revocation_epoch(
            &fresh_store,
            1,
            revocation_epoch + 1,
            SignaturePolicy::Required,
            NOW,
        ),
        Err(PolicyBundleError::StaleRevocationEpoch)
    );
    let store_with_higher_floor = fresh_store
        .clone()
        .with_min_revocation_epoch(revocation_epoch + 1);
    assert_eq!(
        constitution.verify(&store_with_higher_floor, 1, SignaturePolicy::Required, NOW),
        Err(PolicyBundleError::StaleRevocationEpoch)
    );

    // Snapshot expirado (exatamente no limite do TTL e além dele): rejeitado fail-closed.
    let expired_at = NOW - i64::try_from(snapshot_ttl_seconds).expect("ttl fits i64");
    let expired_store = trust_store()
        .with_revocation_epoch(revocation_epoch)
        .with_snapshot_ttl(expired_at, snapshot_ttl_seconds);
    assert_eq!(
        constitution.verify_with_revocation_epoch(
            &expired_store,
            1,
            revocation_epoch,
            SignaturePolicy::Required,
            NOW,
        ),
        Err(PolicyBundleError::SnapshotExpired)
    );
    assert_eq!(
        constitution.verify(&expired_store, 1, SignaturePolicy::Required, NOW + 1),
        Err(PolicyBundleError::SnapshotExpired)
    );
}

#[test]
fn constitution_rejects_empty_or_malformed_jurisdictions() {
    let (base, _) = constitution();
    assert_eq!(base.validate(), Ok(()));

    let mut empty = base.clone();
    empty.jurisdictions.clear();
    assert_eq!(
        empty.validate(),
        Err(MandateError::EmptyJurisdictions),
        "constituição sem jurisdições deve falhar fechado"
    );

    for malformed in ["", "B", "BRA", "br", "Br", "12", "B1", "BR ", " BR", "B-"] {
        let mut invalid = base.clone();
        invalid.jurisdictions = vec!["BR".into(), malformed.into()];
        assert_eq!(
            invalid.validate(),
            Err(MandateError::InvalidJurisdiction(malformed.into())),
            "jurisdição malformada `{malformed}` deve ser rejeitada"
        );
    }

    let mut multi = base;
    multi.jurisdictions = vec!["BR".into(), "US".into(), "PT".into()];
    assert_eq!(multi.validate(), Ok(()));
}

#[test]
fn policy_digest_changes_when_jurisdictions_change() {
    use arkhe_governance::authority_snapshot::{
        compute_authority_policy_digest, GovernanceAuthoritySnapshot, KillSwitchStateProvider,
        KillSwitchStatus,
    };
    use arkhe_governance::policy_bundle::sign_policy_bundle;
    use ed25519_dalek::SigningKey;

    struct StaticKillSwitch(KillSwitchStatus);
    impl KillSwitchStateProvider for StaticKillSwitch {
        fn kill_switch_status(&self) -> Result<KillSwitchStatus, String> {
            Ok(self.0)
        }
    }

    let (base_constitution, constitution_digest) = constitution();
    let (base_mandate, mandate_bundle) = mandate(MANDATE_ENGINEERING);
    let mandate_digest = format!("blake3:{}", mandate_bundle.payload_digest().to_hex());

    let digest_br = compute_authority_policy_digest(
        &constitution_digest,
        &mandate_digest,
        &base_mandate.effects,
        &base_constitution.reserved,
        &base_mandate.ceilings,
        &["BR".into()],
        0,
        false,
        None,
    );
    let digest_us = compute_authority_policy_digest(
        &constitution_digest,
        &mandate_digest,
        &base_mandate.effects,
        &base_constitution.reserved,
        &base_mandate.ceilings,
        &["US".into()],
        0,
        false,
        None,
    );
    let digest_br_us = compute_authority_policy_digest(
        &constitution_digest,
        &mandate_digest,
        &base_mandate.effects,
        &base_constitution.reserved,
        &base_mandate.ceilings,
        &["BR".into(), "US".into()],
        0,
        false,
        None,
    );
    let digest_us_br_dup = compute_authority_policy_digest(
        &constitution_digest,
        &mandate_digest,
        &base_mandate.effects,
        &base_constitution.reserved,
        &base_mandate.ceilings,
        &["US".into(), "BR".into(), "BR".into()],
        0,
        false,
        None,
    );

    assert_ne!(
        digest_br, digest_us,
        "alterar jurisdição deve alterar policy_digest"
    );
    assert_ne!(
        digest_br, digest_br_us,
        "adicionar jurisdição deve alterar policy_digest"
    );
    assert_eq!(
        digest_br_us, digest_us_br_dup,
        "conjunto canônico de jurisdições deve ser invariante a ordem e duplicatas"
    );

    // Verifica emissão e verificação ponta a ponta do GovernanceAuthoritySnapshot.
    let signer = SigningKey::from_bytes(&[0x42; 32]);
    let mut store = TrustStore::new();
    store
        .insert_signing("camada0-jurisdiction-key", &signer)
        .unwrap();

    let mut const_a = base_constitution.clone();
    const_a.jurisdictions = vec!["BR".into()];
    let const_bundle_a = sign_policy_bundle(
        PolicyPayload {
            policy_id: "arkhe-constitution-a".into(),
            statements: serde_json::to_value(&const_a).unwrap(),
        },
        1,
        1,
        "founder",
        "camada0-jurisdiction-key",
        NOW - 10,
        NOW + 86_400,
        &signer,
    );
    let mut mandate_a = base_mandate.clone();
    mandate_a.constitution_digest = format!("blake3:{}", const_bundle_a.payload_digest().to_hex());
    mandate_a.jurisdictions = vec!["BR".into()];
    let mandate_bundle_a = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-a".into(),
            statements: serde_json::to_value(&mandate_a).unwrap(),
        },
        1,
        1,
        "founder",
        "camada0-jurisdiction-key",
        NOW - 5,
        NOW + 3_600,
        &signer,
    );

    let mut const_b = base_constitution;
    const_b.jurisdictions = vec!["US".into(), "BR".into()];
    let const_bundle_b = sign_policy_bundle(
        PolicyPayload {
            policy_id: "arkhe-constitution-b".into(),
            statements: serde_json::to_value(&const_b).unwrap(),
        },
        1,
        1,
        "founder",
        "camada0-jurisdiction-key",
        NOW - 10,
        NOW + 86_400,
        &signer,
    );
    let mut mandate_b = base_mandate;
    mandate_b.constitution_digest = format!("blake3:{}", const_bundle_b.payload_digest().to_hex());
    mandate_b.jurisdictions = vec!["US".into(), "BR".into()];
    let mandate_bundle_b = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-b".into(),
            statements: serde_json::to_value(&mandate_b).unwrap(),
        },
        1,
        1,
        "founder",
        "camada0-jurisdiction-key",
        NOW - 5,
        NOW + 3_600,
        &signer,
    );

    let ks = StaticKillSwitch(KillSwitchStatus {
        engaged: false,
        epoch: 1,
    });
    let snap_a = GovernanceAuthoritySnapshot::emit(
        &const_bundle_a,
        &mandate_bundle_a,
        &store,
        1,
        1,
        SignaturePolicy::Required,
        &ks,
        None,
        None,
        "camada0-test",
        "camada0-jurisdiction-key",
        &signer,
        NOW,
    )
    .expect("snapshot A deve emitir");
    let snap_b = GovernanceAuthoritySnapshot::emit(
        &const_bundle_b,
        &mandate_bundle_b,
        &store,
        1,
        1,
        SignaturePolicy::Required,
        &ks,
        None,
        None,
        "camada0-test",
        "camada0-jurisdiction-key",
        &signer,
        NOW,
    )
    .expect("snapshot B deve emitir");

    assert_eq!(snap_a.jurisdictions, vec!["BR".to_string()]);
    assert_eq!(
        snap_b.jurisdictions,
        vec!["BR".to_string(), "US".to_string()]
    );
    assert_ne!(snap_a.policy_digest, snap_b.policy_digest);
    snap_a
        .verify(&store, SignaturePolicy::Required, NOW)
        .expect("snapshot A deve verificar");
    snap_b
        .verify(&store, SignaturePolicy::Required, NOW)
        .expect("snapshot B deve verificar");
}
