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

const TRUST_REGISTRY_JSON: &str = include_str!("../../trust-registry/public-keys.json");

fn trust_registry_fixture(
    org_ids: [&str; 2],
    jurisdictions: [&str; 2],
    min_distinct_orgs: u32,
    min_distinct_jurisdictions: u32,
    revocation_epoch: u64,
    snapshot_ttl_seconds: u64,
) -> (
    arkhe_governance::policy_bundle::GovernanceTrustRegistry,
    Vec<arkhe_governance::policy_bundle::GovernanceApproval>,
) {
    use arkhe_governance::policy_bundle::{
        CustodyModel, GovernanceApproval, GovernanceTrustRegistry, TrustedGovernanceKey,
        TRUST_REGISTRY_SCHEMA_VERSION,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let signers = [
        SigningKey::from_bytes(&[41u8; 32]),
        SigningKey::from_bytes(&[42u8; 32]),
    ];
    let now_ms = NOW * 1_000;
    let registry = GovernanceTrustRegistry {
        version: TRUST_REGISTRY_SCHEMA_VERSION,
        registry_id: "camada0-independent-registry".into(),
        threshold: 2,
        min_distinct_orgs,
        min_distinct_jurisdictions,
        revocation_epoch,
        snapshot_ttl_seconds,
        keys: signers
            .iter()
            .enumerate()
            .map(|(i, signer)| TrustedGovernanceKey {
                key_id: format!("gov-key-{i}"),
                public_key: signer.verifying_key().to_bytes(),
                active: true,
                policy_ids: vec!["arkhe-constitution".into()],
                valid_from_ms: now_ms - 60_000,
                valid_until_ms: now_ms + 3_600_000,
                org_id: org_ids[i].into(),
                custody_model: if i == 0 {
                    CustodyModel::HsmQuorum
                } else {
                    CustodyModel::IndependentCustodian
                },
                jurisdiction: jurisdictions[i].into(),
            })
            .collect(),
    };
    let registry_digest = registry.digest();
    let approvals = signers
        .iter()
        .enumerate()
        .map(|(i, signer)| {
            let key_id = format!("gov-key-{i}");
            let msg = format!(
                "AKG:TRUST-REGISTRY:TEST:{}:{key_id}",
                registry_digest.to_hex()
            );
            let sig = signer.sign(msg.as_bytes());
            GovernanceApproval {
                key_id,
                signature_hex: hex::encode(sig.to_bytes()),
            }
        })
        .collect();
    (registry, approvals)
}

#[test]
fn quorum_from_same_org_fails_institutional_separation() {
    use arkhe_governance::policy_bundle::TrustRegistryError;

    // 2-de-2 assinaturas válidas de chaves distintas, mas ambas da mesma organização
    // (`org_id = "founder-corp"`), não podem satisfazer `min_distinct_orgs = 2`.
    let (registry, approvals) = trust_registry_fixture(
        ["founder-corp", "founder-corp"],
        ["BR", "CH"],
        2,
        1,
        5,
        3600,
    );
    let digest = registry.digest();
    let result = registry.verify_quorum(
        &approvals,
        "arkhe-constitution",
        digest,
        5,
        NOW - 60,
        NOW,
        |key_id| format!("AKG:TRUST-REGISTRY:TEST:{}:{key_id}", digest.to_hex()).into_bytes(),
    );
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

    // 2 organizações distintas, mas ambas na mesma jurisdição ("BR"), falham quando
    // a política exige `min_distinct_jurisdictions = 2`.
    let (registry, approvals) =
        trust_registry_fixture(["org-alpha", "org-beta"], ["BR", "BR"], 2, 2, 5, 3600);
    let digest = registry.digest();
    let result = registry.verify_quorum(
        &approvals,
        "arkhe-constitution",
        digest,
        5,
        NOW - 60,
        NOW,
        |key_id| format!("AKG:TRUST-REGISTRY:TEST:{}:{key_id}", digest.to_hex()).into_bytes(),
    );
    assert_eq!(
        result,
        Err(TrustRegistryError::InsufficientJurisdictionalDiversity {
            required: 2,
            found: 1,
        })
    );
}

#[test]
fn expired_snapshot_or_stale_revocation_epoch_is_rejected() {
    use arkhe_governance::policy_bundle::TrustRegistryError;

    let (registry, approvals) =
        trust_registry_fixture(["org-alpha", "org-beta"], ["BR", "CH"], 2, 2, 4, 600);
    let digest = registry.digest();
    let signing_bytes =
        |key_id: &str| format!("AKG:TRUST-REGISTRY:TEST:{}:{key_id}", digest.to_hex()).into_bytes();

    // 1) Época de revogação desatualizada (`revocation_epoch = 4 < pinned_min_epoch = 5`).
    assert_eq!(
        registry.verify_quorum(
            &approvals,
            "arkhe-constitution",
            digest,
            5,
            NOW - 60,
            NOW,
            signing_bytes,
        ),
        Err(TrustRegistryError::StaleRevocationEpoch {
            pinned_min_epoch: 5,
            found: 4,
        })
    );

    // 2) Snapshot expirado (`now = snapshot_issued_at + ttl + 1`).
    let snapshot_issued_at = NOW - 601;
    assert_eq!(
        registry.verify_quorum(
            &approvals,
            "arkhe-constitution",
            digest,
            4,
            snapshot_issued_at,
            NOW,
            signing_bytes,
        ),
        Err(TrustRegistryError::SnapshotExpired {
            now: NOW,
            expires_at: snapshot_issued_at + 600,
        })
    );

    // 3) Limite exato (`now == snapshot_issued_at + ttl`) continua válido.
    let exact_edge = NOW - 600;
    let verified = registry
        .verify_quorum(
            &approvals,
            "arkhe-constitution",
            digest,
            4,
            exact_edge,
            NOW,
            signing_bytes,
        )
        .expect("exact TTL boundary and matching revocation_epoch must verify");
    assert_eq!(verified.distinct_orgs, 2);
    assert_eq!(verified.distinct_jurisdictions, 2);
    assert_eq!(verified.revocation_epoch, 4);
    assert_eq!(verified.snapshot_expires_at, NOW);
}

#[test]
fn unprovisioned_trust_registry_file_parses_v2_and_fails_closed() {
    use arkhe_governance::policy_bundle::{
        GovernanceTrustRegistry, TrustRegistryError, TRUST_REGISTRY_SCHEMA_VERSION,
    };

    let registry: GovernanceTrustRegistry =
        serde_json::from_str(TRUST_REGISTRY_JSON).expect("public-keys.json parses as v2 schema");
    assert_eq!(registry.version, TRUST_REGISTRY_SCHEMA_VERSION);
    assert_eq!(
        registry.registry_id,
        "UNPROVISIONED-INDEPENDENT-GOVERNANCE-REGISTRY"
    );
    assert!(registry.keys.is_empty());
    assert!(matches!(
        registry.validate(),
        Err(TrustRegistryError::InvalidRegistry(_))
    ));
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
    const_b.jurisdictions = vec!["US".into(), "BR".into(), "BR".into()];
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
