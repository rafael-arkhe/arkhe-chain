use arkhe_core::evidence::{EvidenceCommitter, EvidenceReader};
use arkhe_flow::{Receipt, Trust, RECEIPT_SCHEMA, TRUST_SCHEMA};
use arkhe_provenance_mcp::{
    verify_pqc_envelope, AppState, PqcProofEnvelope, PqcVerificationContext,
};
use arkhe_verify_core::mmr::InclusionProof;
use arkhe_wormgraph::WormGraph;
use serde_json::{json, Value};
use std::collections::BTreeMap;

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
        public_key_hex: pk_hex.clone(),
        signature_hex: valid_sig["signature_hex"].as_str().unwrap().to_string(),
        context_ascii: valid_sig["context_ascii"].as_str().unwrap().to_string(),
        message_hex: Some(valid_sig["message_hex"].as_str().unwrap().to_string()),
        payload_json: None,
        mmr_proof: Some(proof),
        mmr_leaf_hex: Some(vp["leaf_hex"].as_str().unwrap().to_string()),
        mmr_root_hex: Some(doc["akg_mmr_v2"]["root_hex"].as_str().unwrap().to_string()),
    };

    let mut keys = BTreeMap::new();
    keys.insert("pqc_mldsa65".to_string(), pk_hex);
    let trust = Trust {
        schema: TRUST_SCHEMA.to_string(),
        purpose: "unified-pqc-vector".to_string(),
        keys,
    };
    let receipt = Receipt {
        schema: RECEIPT_SCHEMA.to_string(),
        id: valid_sig["message_hex"].as_str().unwrap().to_string(),
        body: json!({"kind": "admission", "issuer": "flow"}),
        signer: "00".repeat(32),
        signature: "00".repeat(64),
    };
    let ctx = PqcVerificationContext::new(&trust, &receipt, None);

    let digest = verify_pqc_envelope(&envelope, &ctx).expect("valid unified PQC envelope must pass");
    let state = AppState::default();
    let ev =
        WormGraph::build_canonical_envelope("arkhe-receipt/v1", digest, digest, None, Vec::new());
    let committed = state
        .wormgraph
        .append_verified(ev.clone())
        .await
        .expect("wormgraph append");
    assert_eq!(committed, ev.record_hash);
    assert_eq!(
        state.wormgraph.get(committed).await.expect("wormgraph get"),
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
    assert!(verify_pqc_envelope(&bad_env, &ctx).is_err());
}
