use arkhe_core::evidence::EvidenceReader;
use arkhe_provenance_mcp::{
    verify_and_record_envelope, AppState, Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId,
    RECEIPT_ENVELOPE_VERSION_V1,
};
use arkhe_verify_core::mmr::{verify_inclusion_proof, InclusionProof};
use fips204::traits::{KeyGen, SerDes, Signer};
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
    let leaf = decode_hex_32(vp["leaf_hex"].as_str().unwrap());
    let root = decode_hex_32(doc["akg_mmr_v2"]["root_hex"].as_str().unwrap());
    assert!(
        verify_inclusion_proof(&leaf, &proof, &root),
        "golden AKG-MMR-v2 proof must verify"
    );

    let (pk65, sk65) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x65u8; 32]);
    let mut envelope = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        leaf,
        Some(MmrProofRef {
            root,
            leaf_index: proof.leaf_index,
            total_leaves: proof.total_leaves,
        }),
        Vec::new(),
    );
    let digest = envelope.canonical_digest();
    envelope.signature = sk65
        .try_sign_with_seed(&[0u8; 32], &digest, envelope.context.as_bytes())
        .expect("sign ml-dsa-65")
        .to_vec();

    let state = AppState::default();
    let committed =
        verify_and_record_envelope(&envelope, &pk65.into_bytes(), None, None, &state.wormgraph)
            .await
            .expect("valid canonical ReceiptEnvelope must pass and persist in WormGraph");
    assert!(state
        .wormgraph
        .get(committed)
        .await
        .expect("wormgraph get")
        .is_some());

    // Legacy ML-DSA-44 suite must fail closed under default SuitePolicy::mldsa65_only().
    let legacy = doc["ml_dsa_65"]["invalid_vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "legacy_mldsa44_rejected")
        .unwrap();
    let legacy_pk = hex::decode(legacy["public_key_hex"].as_str().unwrap()).expect("valid pk hex");
    let legacy_sig = hex::decode(legacy["signature_hex"].as_str().unwrap()).expect("valid sig hex");
    let bad_env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::MlDsa44,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest: leaf,
        mmr_proof: None,
        signature: legacy_sig,
    };
    assert!(
        verify_and_record_envelope(&bad_env, &legacy_pk, None, None, &state.wormgraph)
            .await
            .is_err()
    );
}
