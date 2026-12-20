use arkhe_core::Digest32;
use arkhe_kernel::semantic_evidence::{
    DefinitionMeta, InMemoryDefinitionRegistry, SemanticActionGate, SemanticClaimAssertion,
    SemanticEvidenceItem, SemanticEvidenceStanding, SemanticFilter, SemanticGateError,
    SignedSemanticReceipt,
};
use ed25519_dalek::{Signer, SigningKey};

struct MockSemanticMcpServer {
    signing_key: SigningKey,
    policy_hash: Digest32,
}

impl MockSemanticMcpServer {
    fn new(seed: u8, policy_hash: Digest32) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[seed; 32]),
            policy_hash,
        }
    }

    fn issue_receipt(
        &self,
        measure_id: &str,
        definition_version: &str,
        definition_hash: Digest32,
        lineage_available: bool,
    ) -> SignedSemanticReceipt {
        let sql_canonical = format!("SELECT completed_pct FROM measures WHERE id = '{measure_id}'");
        let sql_hash = SemanticEvidenceItem::sha256_bytes(sql_canonical.as_bytes());
        let lineage_hash = SemanticEvidenceItem::sha256_bytes(b"wormgraph:lineage:v1");
        let item = SemanticEvidenceItem {
            measure_id: measure_id.to_string(),
            definition_version: definition_version.to_string(),
            definition_hash,
            applied_filters: vec![SemanticFilter {
                field: "tenant_id".to_string(),
                op: "eq".to_string(),
                value: "gov-01".to_string(),
            }],
            value_json: "{\"value\":85}".to_string(),
            sql_canonical,
            sql_hash,
            lineage_hash,
            lineage_available,
            policy_hash: self.policy_hash,
        };
        let subject = SemanticEvidenceItem::sha256_bytes(measure_id.as_bytes());
        let envelope = item.to_envelope(subject, vec![]).expect("envelope");
        let sig = self
            .signing_key
            .sign(&item.signing_bytes().expect("signing bytes"));
        SignedSemanticReceipt {
            item,
            envelope,
            semantic_layer_signature_hex: hex::encode(sig.to_bytes()),
        }
    }
}

fn fixture() -> (
    MockSemanticMcpServer,
    InMemoryDefinitionRegistry,
    Digest32,
    Digest32,
) {
    let policy_hash = SemanticEvidenceItem::sha256_bytes(b"rls:policy:v1");
    let def_hash = SemanticEvidenceItem::sha256_bytes(b"measure:completed_percentage:v2.1.4");
    let server = MockSemanticMcpServer::new(7, policy_hash);
    let mut registry = InMemoryDefinitionRegistry::default();
    registry.insert(DefinitionMeta {
        measure_id: "completed_percentage".to_string(),
        definition_version: "v2.1.4".to_string(),
        definition_hash: def_hash,
    });
    (server, registry, policy_hash, def_hash)
}

#[test]
fn test_valid_receipt_approved() {
    let (server, registry, policy_hash, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    let approved = gate.verify(&receipt, &claim, policy_hash).expect("approved");
    assert_eq!(approved.standing, SemanticEvidenceStanding::Measured);
    assert_eq!(approved.definition_version, "v2.1.4");
}

#[test]
fn test_invalid_signature_rejected() {
    let (server, registry, policy_hash, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let mut receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    receipt.semantic_layer_signature_hex = "00".repeat(64);
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    assert_eq!(
        gate.verify(&receipt, &claim, policy_hash),
        Err(SemanticGateError::RejectedInvalidSignature)
    );
}

#[test]
fn test_definition_version_drift_rejected() {
    let (server, registry, policy_hash, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v1.0.0".to_string(),
    };
    assert_eq!(
        gate.verify(&receipt, &claim, policy_hash),
        Err(SemanticGateError::RejectedDefinitionVersionDrift {
            asserted: "v1.0.0".to_string(),
            actual: "v2.1.4".to_string(),
        })
    );
}

#[test]
fn test_definition_hash_unresolved_rejected() {
    let (server, registry, policy_hash, _) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let forged_hash = SemanticEvidenceItem::sha256_bytes(b"forged");
    let receipt = server.issue_receipt("completed_percentage", "v2.1.4", forged_hash, true);
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    assert_eq!(
        gate.verify(&receipt, &claim, policy_hash),
        Err(SemanticGateError::RejectedDefinitionUncertified {
            measure_id: "completed_percentage".to_string(),
            definition_version: "v2.1.4".to_string(),
        })
    );
}

#[test]
fn test_policy_hash_stale_rejected() {
    let (server, registry, _, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    let newer_policy = SemanticEvidenceItem::sha256_bytes(b"rls:policy:v2");
    assert_eq!(
        gate.verify(&receipt, &claim, newer_policy),
        Err(SemanticGateError::RejectedPolicyStale)
    );
}

#[test]
fn test_lineage_unavailable_standing_reported() {
    let (server, registry, policy_hash, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, false);
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    let approved = gate.verify(&receipt, &claim, policy_hash).expect("approved");
    assert_eq!(approved.standing, SemanticEvidenceStanding::Reported);
}

#[test]
fn test_unknown_field_rejected() {
    let (server, _, _, def_hash) = fixture();
    let receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    let mut val = serde_json::to_value(&receipt).expect("to_value");
    val.as_object_mut()
        .unwrap()
        .insert("extra_field".to_string(), serde_json::json!(true));
    let res: Result<SignedSemanticReceipt, _> = serde_json::from_value(val);
    assert!(res.is_err(), "deny_unknown_fields must reject extra field");
}

#[test]
fn test_zero_digest_rejected() {
    let (server, registry, policy_hash, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let mut receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    receipt.item.lineage_hash = Digest32::ZERO;
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    assert_eq!(
        gate.verify(&receipt, &claim, policy_hash),
        Err(SemanticGateError::RejectedInvalidDigest("lineage_hash"))
    );
}

#[test]
fn test_sql_canonical_mismatch() {
    let (server, registry, policy_hash, def_hash) = fixture();
    let vk = server.signing_key.verifying_key();
    let gate = SemanticActionGate::new(&vk, &registry);
    let mut receipt = server.issue_receipt("completed_percentage", "v2.1.4", def_hash, true);
    receipt.item.sql_canonical = "SELECT 999 FROM tampered".to_string();
    let claim = SemanticClaimAssertion {
        measure_id: "completed_percentage".to_string(),
        asserted_definition_version: "v2.1.4".to_string(),
    };
    assert_eq!(
        gate.verify(&receipt, &claim, policy_hash),
        Err(SemanticGateError::RejectedSqlUnverifiable)
    );
}
