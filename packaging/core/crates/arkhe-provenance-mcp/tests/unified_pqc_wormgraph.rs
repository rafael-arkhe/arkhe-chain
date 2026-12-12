use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_provenance_mcp::{verify_pqc_envelope, AppState, PqcProofEnvelope};
use arkhe_verify_core::mmr::InclusionProof;
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../../../tests/vectors/akg_unified_v1.json");

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

#[tokio::test]
async fn provenance_mcp_verifies_unified_mldsa65_mmr_v2_and_persists_in_wormgraph() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid vectors");
    let pk_hex = doc["ml_dsa_65"]["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let valid_sig = &doc["ml_dsa_65"]["valid_vectors"][0];
    let vp = &doc["akg_mmr_v2"]["valid_proof"];

    let proof = InclusionProof {
        profile: vp["profile"].as_str().unwrap().to_string(),
        leaf_index: vp["leaf_index"].as_u64().unwrap(),
        total_leaves: vp["total_leaves"].as_u64().unwrap(),
        hashes: vp["hashes_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
        directions: vp["directions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string())
            .collect(),
    };

    let envelope = PqcProofEnvelope {
        public_key_hex: pk_hex,
        signature_hex: valid_sig["signature_hex"].as_str().unwrap().to_string(),
        context_ascii: valid_sig["context_ascii"].as_str().unwrap().to_string(),
        message_hex: Some(valid_sig["message_hex"].as_str().unwrap().to_string()),
        payload_json: None,
        mmr_proof: Some(proof),
        mmr_leaf_hex: Some(vp["leaf_hex"].as_str().unwrap().to_string()),
        mmr_root_hex: Some(doc["akg_mmr_v2"]["root_hex"].as_str().unwrap().to_string()),
    };

    let digest = verify_pqc_envelope(&envelope).expect("valid unified PQC envelope must pass");
    let state = AppState::default();
    let ev = EvidenceEnvelope {
        record_hash: digest,
        kind: "arkhe-receipt/v1".to_string(),
        subject: digest,
        payload_digest: digest,
        policy_digest: None,
        causal_parents: Vec::new(),
    };
    let committed = state
        .wormgraph
        .append_verified(ev.clone())
        .await
        .expect("wormgraph append");
    assert_eq!(committed, digest);
    assert_eq!(
        state.wormgraph.get(digest).await.expect("wormgraph get"),
        Some(ev)
    );

    // Legacy ML-DSA-44 vector must fail closed.
    let legacy = doc["ml_dsa_65"]["invalid_vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "legacy_mldsa44_rejected")
        .unwrap();
    let bad_env = PqcProofEnvelope {
        public_key_hex: legacy["public_key_hex"].as_str().unwrap().to_string(),
        signature_hex: legacy["signature_hex"].as_str().unwrap().to_string(),
        context_ascii: legacy["context_ascii"].as_str().unwrap().to_string(),
        message_hex: Some(legacy["message_hex"].as_str().unwrap().to_string()),
        payload_json: None,
        mmr_proof: None,
        mmr_leaf_hex: None,
        mmr_root_hex: None,
    };
    assert!(verify_pqc_envelope(&bad_env).is_err());
}
