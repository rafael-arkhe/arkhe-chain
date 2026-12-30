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

#[test]
fn f01_static_guard_forbids_direct_serde_json_deserialization_in_wasm_prod_src() {
    use std::fs;
    use std::path::{Path, PathBuf};

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("ler diretório src de arkhe-verify-wasm") {
            let path = entry.expect("entrada válida").path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    fn is_cfg_test_attr(trimmed: &str) -> bool {
        if !trimmed.starts_with("#[cfg(") {
            return false;
        }
        trimmed.contains("cfg(test)")
            || trimmed.contains("(test,")
            || trimmed.contains(", test)")
            || trimmed.contains(", test,")
    }

    fn scan_prod_source(rel: &str, source: &str) -> Vec<String> {
        let mut violations = Vec::new();
        let mut pending_cfg_test = false;
        let mut test_brace_depth: usize = 0;

        for (idx, raw_line) in source.lines().enumerate() {
            let line_no = idx + 1;
            let code = raw_line.split("//").next().unwrap_or("");
            let trimmed = code.trim();

            if test_brace_depth > 0 {
                let opens = code.matches('{').count();
                let closes = code.matches('}').count();
                test_brace_depth = test_brace_depth
                    .saturating_add(opens)
                    .saturating_sub(closes);
                continue;
            }

            if is_cfg_test_attr(trimmed) {
                pending_cfg_test = true;
                continue;
            }

            if pending_cfg_test {
                if code.contains('{') {
                    let opens = code.matches('{').count();
                    let closes = code.matches('}').count();
                    test_brace_depth = opens.saturating_sub(closes);
                    pending_cfg_test = false;
                    continue;
                }
                if trimmed.ends_with(';') {
                    pending_cfg_test = false;
                    continue;
                }
                if trimmed.is_empty() || trimmed.starts_with("#[") {
                    continue;
                }
                continue;
            }

            if code.contains("serde_json::from_str") || code.contains("serde_json::from_slice") {
                violations.push(format!(
                    "{rel}:{line_no}: uso direto proibido de serde_json::from_str/from_slice fora de #[cfg(test)] (F0.1)"
                ));
            }
        }
        violations
    }

    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();
    assert!(
        !files.is_empty(),
        "esperava ao menos um arquivo .rs em {}",
        src_dir.display()
    );

    let mut violations = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")))
            .unwrap()
            .display()
            .to_string();
        let content = fs::read_to_string(&file).expect("ler arquivo .rs");
        violations.extend(scan_prod_source(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "violação da fronteira estrita F0.1 em arkhe-verify-wasm/src/:\n{}",
        violations.join("\n")
    );
}
