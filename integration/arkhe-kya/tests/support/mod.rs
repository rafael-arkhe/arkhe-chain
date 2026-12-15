use arkhe_kya_experimental::*;
use ed25519_dalek::{Signer, SigningKey};

// Public deterministic fixture seeds ONLY. Never use these keys for a principal.
pub fn fixture() -> (Passport, Context) {
    let principal = SigningKey::from_bytes(&[1; 32]);
    let agent = SigningKey::from_bytes(&[2; 32]);
    let mandate = Mandate {
        profile: PROFILE.into(),
        label: LABEL.into(),
        principal_did: did_key(principal.verifying_key().as_bytes()),
        agent_id: did_key(agent.verifying_key().as_bytes()),
        audience: "test-counterparty".into(),
        actions: vec!["read:proof".into()],
        not_before: 1000,
        expires_at: 2000,
    };
    let record = AgentIntegrityRecord {
        profile: PROFILE.into(),
        label: LABEL.into(),
        agent_id: mandate.agent_id.clone(),
        principal_did: mandate.principal_did.clone(),
        declared_model_blake3: blake3::hash(b"not a real GGUF; synthetic model bytes")
            .to_hex()
            .to_string(),
        mandate_digest: mandate_digest(&mandate).unwrap(),
        audience: mandate.audience.clone(),
        challenge: "counterparty-test-challenge-0001".into(),
        issued_at: 1100,
    };
    let mut passport = Passport {
        principal_signature: hex::encode(
            principal
                .sign(&mandate_payload(&mandate).unwrap())
                .to_bytes(),
        ),
        agent_signature: hex::encode(agent.sign(&record_payload(&record).unwrap()).to_bytes()),
        mandate,
        record,
        inclusion: Inclusion {
            leaf_count: 3,
            leaf_index: 1,
            proof: arkhe_verify_core::mmr::InclusionProof {
                profile: arkhe_verify_core::mmr::profile::AKG_MMR_V2_PROFILE_ID.into(),
                leaf_index: 1,
                total_leaves: 3,
                hashes: vec![],
                directions: vec![],
            },
        },
    };
    let leaf = inclusion_leaf(&passport).unwrap();
    let mmr = arkhe_verify_core::mmr::Mmr::from_raw_leaves(&[
        b"other-0".to_vec(),
        leaf,
        b"other-2".to_vec(),
    ]);
    let root = mmr.root();
    passport.inclusion.proof = mmr.generate_proof(1).unwrap();
    let context = Context {
        trusted_principal_did: passport.mandate.principal_did.clone(),
        audience: "test-counterparty".into(),
        action: "read:proof".into(),
        challenge: passport.record.challenge.clone(),
        now: 1150,
        expected_root: hex::encode(root),
        expected_leaf_count: 3,
        expected_model_blake3: Some(passport.record.declared_model_blake3.clone()),
    };
    (passport, context)
}
