use arkhe_core::evidence::{EvidenceCommitter, EvidenceReader};
use arkhe_flow::{
    admission_body, policy_bytes, secret_from_seed, sha256_hex, sign_body, trust_from_secrets,
    AnchorCheckpoint, ANCHOR_CHECKPOINT_SCHEMA,
};
use arkhe_provenance_mcp::{
    canonical_receipt_digest, verify_pqc_envelope, AppState, PqcProofEnvelope,
    PqcVerificationContext,
};
use arkhe_verify_core::mmr::Mmr;
use arkhe_wormgraph::WormGraph;
use fips204::traits::{KeyGen, SerDes, Signer};
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../../../tests/vectors/akg_unified_v1.json");

#[tokio::test]
async fn provenance_mcp_verifies_unified_mldsa65_mmr_v2_and_persists_in_wormgraph() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid vectors");
    let valid_sig = &doc["ml_dsa_65"]["valid_vectors"][0];
    let context_ascii = valid_sig["context_ascii"].as_str().unwrap().to_string();

    // 1. Construct explicit Trust, Receipt, and AnchorCheckpoint fixtures bound to the vector.
    let flow = secret_from_seed("flow", [0x11; 32]).unwrap();
    let storage = secret_from_seed("storage", [0x12; 32]).unwrap();
    let anchor = secret_from_seed("anchor", [0x13; 32]).unwrap();
    let mut trust = trust_from_secrets("unified-pqc-vector", &[flow.clone(), storage, anchor])
        .expect("trust fixture");

    let (pk65, sk65) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x65; 32]);
    let pk_hex = hex::encode(pk65.into_bytes());
    trust.keys.insert("pqc_mldsa65".to_string(), pk_hex.clone());

    let receipt = sign_body(
        &flow,
        &admission_body(
            "tenant-unified",
            "emit",
            &sha256_hex(b"unified-pqc-subject"),
            &sha256_hex(&policy_bytes()),
        )
        .unwrap(),
    )
    .expect("signed receipt fixture");

    let bound_digest = canonical_receipt_digest(&receipt).expect("canonical receipt digest");
    let sig_bytes = sk65
        .try_sign_with_seed(&[0u8; 32], &bound_digest.0, context_ascii.as_bytes())
        .expect("ml-dsa-65 sign");

    // Build a multi-leaf AKG-MMR-v2 tree containing the bound receipt digest and anchor its root.
    let mut mmr = Mmr::new();
    mmr.append_bytes(b"prior-leaf-0");
    mmr.append_bytes(b"prior-leaf-1");
    let leaf_index = mmr.append(bound_digest.0);
    mmr.append_bytes(b"trailing-leaf-3");
    let proof = mmr
        .generate_proof(leaf_index as usize)
        .expect("valid mmr proof");
    let root_hex = hex::encode(mmr.root());

    let checkpoint = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: "akg-mmr-v2".to_string(),
        origin: "arkhe:unified-pqc-vector".to_string(),
        tree_size: proof.total_leaves,
        root_sha256: root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: None,
    };

    let envelope = PqcProofEnvelope {
        public_key_hex: pk_hex,
        signature_hex: hex::encode(sig_bytes),
        context_ascii,
        message_hex: Some(hex::encode(bound_digest.0)),
        payload_json: None,
        mmr_proof: Some(proof),
        mmr_leaf_hex: Some(hex::encode(bound_digest.0)),
        mmr_root_hex: Some(root_hex),
    };

    let ctx = PqcVerificationContext::new(&trust, &receipt, Some(&checkpoint));
    let digest =
        verify_pqc_envelope(&envelope, &ctx).expect("valid unified PQC envelope must pass");
    assert_eq!(digest, bound_digest);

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
