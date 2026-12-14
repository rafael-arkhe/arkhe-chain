use arkhe_verify_wasm::{
    mmr_root_hex, verify_ml_dsa_65_with_context, verify_mmr_consistency_v2, verify_mmr_inclusion_v2,
};
use serde_json::{json, Value};

const VECTORS_JSON: &str =
    include_str!("../../../../tests/vectors/akg_federated_conformance_v1.json");

#[test]
fn federated_conformance_wasm_mldsa65_mmr_v2_and_tee_blake3() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid conformance json");
    assert_eq!(doc["schema"], "akg-federated-conformance/v1");
    assert_eq!(doc["profile"]["signature"], "ML-DSA-65");
    assert_eq!(doc["profile"]["mmr"], "AKG-MMR-v2");

    // 1. ML-DSA-65 valid named contexts
    let pk_hex = doc["ml_dsa_65"]["public_key_hex"].as_str().unwrap();
    let trust_root_json = format!("[\"{pk_hex}\"]");
    for entry in doc["ml_dsa_65"]["valid_vectors"].as_array().unwrap() {
        let ctx_hex = entry["context_hex"].as_str().unwrap();
        let msg = hex::decode(entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(entry["signature_hex"].as_str().unwrap()).unwrap();
        assert!(
            verify_ml_dsa_65_with_context(&msg, &sig, pk_hex, &trust_root_json, ctx_hex),
            "valid vector {} must verify",
            entry["id"]
        );
    }

    // 2. ML-DSA-65 invalid vectors (empty context & context mismatch fail closed)
    for entry in doc["ml_dsa_65"]["invalid_vectors"].as_array().unwrap() {
        let ctx_hex = entry["context_hex"].as_str().unwrap();
        let msg = hex::decode(entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(entry["signature_hex"].as_str().unwrap()).unwrap();
        assert!(
            !verify_ml_dsa_65_with_context(&msg, &sig, pk_hex, &trust_root_json, ctx_hex),
            "invalid vector {} must be rejected",
            entry["id"]
        );
    }

    // 3. AKG-MMR-v2 root, inclusion, and consistency
    let leaves_json = serde_json::to_string(&doc["akg_mmr_v2"]["leaves_hex"]).unwrap();
    let expected_root = doc["akg_mmr_v2"]["root_hex"].as_str().unwrap();
    assert_eq!(mmr_root_hex(&leaves_json), expected_root);

    let decode_hex_32_vec = |arr: &Value| -> Vec<[u8; 32]> {
        arr.as_array()
            .unwrap()
            .iter()
            .map(|h| {
                hex::decode(h.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect()
    };

    let inc = &doc["akg_mmr_v2"]["valid_inclusion_proof"];
    let inc_proof_json = serde_json::to_string(&json!({
        "profile": inc["profile"],
        "leaf_index": inc["leaf_index"],
        "total_leaves": inc["total_leaves"],
        "hashes": decode_hex_32_vec(&inc["hashes_hex"]),
        "directions": inc["directions"],
    }))
    .unwrap();
    let leaf_hex = inc["leaf_hex"].as_str().unwrap();
    assert!(verify_mmr_inclusion_v2(
        leaf_hex,
        &inc_proof_json,
        expected_root
    ));
    let bad_root = doc["akg_mmr_v2"]["invalid_root_hex"].as_str().unwrap();
    assert!(!verify_mmr_inclusion_v2(
        leaf_hex,
        &inc_proof_json,
        bad_root
    ));

    let cons = &doc["akg_mmr_v2"]["valid_consistency_proof"];
    let cons_proof_json = serde_json::to_string(&json!({
        "profile": cons["profile"],
        "old_size": cons["old_size"],
        "new_size": cons["new_size"],
        "old_peaks": decode_hex_32_vec(&cons["old_peaks_hex"]),
        "right_siblings": decode_hex_32_vec(&cons["right_siblings_hex"]),
        "new_peaks": decode_hex_32_vec(&cons["new_peaks_hex"]),
    }))
    .unwrap();
    assert!(verify_mmr_consistency_v2(
        cons["old_root_hex"].as_str().unwrap(),
        cons["new_root_hex"].as_str().unwrap(),
        &cons_proof_json
    ));

    // 4. TEE CosmWasm BLAKE3 co-attestation parity
    let tee = &doc["tee_co_attestation"];
    let domain = tee["domain_ascii"].as_str().unwrap().as_bytes();
    assert_eq!(domain, b"ARKHE-TEE-COATTEST-V1");
    let scheme_id = tee["scheme_id"].as_str().unwrap().as_bytes();
    let action_digest = hex::decode(tee["action_digest_hex"].as_str().unwrap()).unwrap();
    let proof_digest = hex::decode(tee["proof_digest_hex"].as_str().unwrap()).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(scheme_id);
    hasher.update(&action_digest);
    hasher.update(&proof_digest);
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(hasher.finalize().as_bytes());
    assert_eq!(
        hex::encode(report_data),
        tee["cosmwasm_blake3_v1"]["report_data_hex"]
            .as_str()
            .unwrap()
    );
}
