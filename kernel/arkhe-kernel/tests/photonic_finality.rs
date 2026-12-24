//! Testes de integração consumidores do verificador externo independente
//! `photonic-h5-verifier` para bundles `PhotonicH5BundleV1`.

use arkhe_core::photonic::{
    derive_authorization_digest, derive_bias_drift_entry_digest, derive_candidate_act_digest,
    derive_h5_anchor_digest, derive_receipt_digest, finality_signing_message, FinalityReceipt,
    H5IoReconciliation, OpticalCandidateAct, PhotonicH5BundleV1, PhotonicProfile,
    Ring6BiasDriftChain, Ring6BiasDriftEntry, PHOTONIC_FS_STATE_CONSUMED,
    PHOTONIC_G0_DECISION_ALLOW, PHOTONIC_H5_BUNDLE_SCHEMA_V1, PHOTONIC_H5_RECONCILIATION_ROUTE,
    PHOTONIC_H5_VERDICT_SCHEMA_V1, RING6_GENESIS_PREV_DIGEST_HEX, RING6_PHOTONIC_ESCALATION_PATH,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("deve resolver raiz do workspace Cargo")
}

fn compile_and_locate_external_verifier() -> PathBuf {
    let root = workspace_root();
    let manifest_path = root.join("tools/photonic-h5-verifier/Cargo.toml");
    assert!(
        manifest_path.is_file(),
        "manifesto do verificador externo ausente em {}",
        manifest_path.display()
    );

    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "-p",
            "photonic-h5-verifier",
            "--message-format=json",
        ])
        .output()
        .expect("falha ao invocar cargo build -p photonic-h5-verifier");
    assert!(
        output.status.success(),
        "falha ao compilar o binário independente photonic-h5-verifier: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("saída JSON do cargo deve ser UTF-8");
    for line in stdout.lines() {
        if let Ok(msg) = serde_json::from_str::<Value>(line) {
            if msg.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
                && msg
                    .get("target")
                    .and_then(|t| t.get("name"))
                    .and_then(Value::as_str)
                    == Some("photonic-h5-verifier")
            {
                if let Some(exe) = msg.get("executable").and_then(Value::as_str) {
                    let bin_path = PathBuf::from(exe);
                    assert!(
                        bin_path.is_file(),
                        "binário compilado photonic-h5-verifier não encontrado em {}",
                        bin_path.display()
                    );
                    return bin_path;
                }
            }
        }
    }
    panic!("cargo build não retornou o caminho do executável photonic-h5-verifier");
}

fn invoke_external_verifier(bin: &Path, bundle_json: &str, pubkey_hex: &str) -> (i32, Value) {
    let mut child = Command::new(bin)
        .args(["--bundle", "-", "--pubkey-hex", pubkey_hex])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar binário photonic-h5-verifier");

    child
        .stdin
        .take()
        .expect("stdin pipe ausente")
        .write_all(bundle_json.as_bytes())
        .expect("falha ao escrever bundle JSON no stdin");

    let output = child
        .wait_with_output()
        .expect("falha ao aguardar término do photonic-h5-verifier");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(output.stdout).expect("stdout deve ser UTF-8 válido");
    let verdict: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("veredito JSON inválido do verificador ({err}): stdout={stdout:?} stderr={stderr:?}")
    });
    (code, verdict)
}

fn build_signed_photonic_bundle(
    profile: PhotonicProfile,
    signing_key: &SigningKey,
) -> (PhotonicH5BundleV1, String) {
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let nonce_hex = "0123456789abcdef0123456789abcdef".to_string();
    let input_fp = blake3::hash(b"optical-input-frame-v1").to_hex().to_string();
    let output_fp = blake3::hash(b"optical-output-frame-v1")
        .to_hex()
        .to_string();

    let mut candidate_act = OpticalCandidateAct {
        act_id: format!("act-photonic-{}", profile.as_str().to_lowercase()),
        profile,
        lane_id: "lane-c-band-01".to_string(),
        wavelength_nm: 1550,
        input_fingerprint_blake3: input_fp.clone(),
        output_fingerprint_blake3: output_fp.clone(),
        single_use_nonce_hex: nonce_hex.clone(),
        issued_at_unix: 1_766_500_100,
        candidate_act_digest: String::new(),
    };
    candidate_act.candidate_act_digest = derive_candidate_act_digest(&candidate_act).to_hex();

    let mut entry0 = Ring6BiasDriftEntry {
        sequence: 0,
        prev_entry_digest: RING6_GENESIS_PREV_DIGEST_HEX.to_string(),
        bias_drift_ppm: 18,
        observed_at_unix: 1_766_500_090,
        entry_digest: String::new(),
    };
    entry0.entry_digest = derive_bias_drift_entry_digest(&entry0).to_hex();

    let mut entry1 = Ring6BiasDriftEntry {
        sequence: 1,
        prev_entry_digest: entry0.entry_digest.clone(),
        bias_drift_ppm: -42,
        observed_at_unix: 1_766_500_095,
        entry_digest: String::new(),
    };
    entry1.entry_digest = derive_bias_drift_entry_digest(&entry1).to_hex();

    let chain_head_digest = entry1.entry_digest.clone();
    let ring6_bias_drift = Ring6BiasDriftChain {
        escalation_path: RING6_PHOTONIC_ESCALATION_PATH.to_string(),
        policy_epoch: 14,
        safety_plane_epoch: 7,
        max_bias_drift_ppm: 250,
        entries: vec![entry0, entry1],
        chain_head_digest: chain_head_digest.clone(),
    };

    let mut h5_reconciliation = H5IoReconciliation {
        reconciliation_route: PHOTONIC_H5_RECONCILIATION_ROUTE.to_string(),
        fs_state: PHOTONIC_FS_STATE_CONSUMED.to_string(),
        candidate_act_digest: candidate_act.candidate_act_digest.clone(),
        input_fingerprint_blake3: input_fp,
        output_fingerprint_blake3: output_fp,
        ring6_chain_head_digest: chain_head_digest.clone(),
        single_use_nonce_hex: nonce_hex.clone(),
        policy_epoch: ring6_bias_drift.policy_epoch,
        safety_plane_epoch: ring6_bias_drift.safety_plane_epoch,
        h5_anchor_digest: String::new(),
    };
    h5_reconciliation.h5_anchor_digest = derive_h5_anchor_digest(&h5_reconciliation).to_hex();

    let mut finality_receipt = FinalityReceipt {
        receipt_id: String::new(),
        profile,
        fs_state: PHOTONIC_FS_STATE_CONSUMED.to_string(),
        g0_decision: PHOTONIC_G0_DECISION_ALLOW.to_string(),
        candidate_act_digest: candidate_act.candidate_act_digest.clone(),
        ring6_chain_head_digest: chain_head_digest,
        h5_anchor_digest: h5_reconciliation.h5_anchor_digest.clone(),
        single_use_nonce_hex: nonce_hex,
        issued_at_unix: 1_766_500_105,
        signer_key_id: "photonic-finality-ed25519-k1".to_string(),
        receipt_digest: String::new(),
        authorization_digest: String::new(),
        signature_hex: String::new(),
    };

    let receipt_digest = derive_receipt_digest(&finality_receipt);
    let auth_digest = derive_authorization_digest(
        profile,
        &finality_receipt.candidate_act_digest,
        &finality_receipt.ring6_chain_head_digest,
        &finality_receipt.h5_anchor_digest,
        &receipt_digest.to_hex(),
        &pubkey_hex,
    );
    let signing_msg = finality_signing_message(&receipt_digest, &auth_digest);
    let signature = signing_key.sign(&signing_msg);

    finality_receipt.receipt_id = receipt_digest.to_hex();
    finality_receipt.receipt_digest = receipt_digest.to_hex();
    finality_receipt.authorization_digest = auth_digest.to_hex();
    finality_receipt.signature_hex = hex::encode(signature.to_bytes());

    let bundle = PhotonicH5BundleV1 {
        schema: PHOTONIC_H5_BUNDLE_SCHEMA_V1.to_string(),
        candidate_act,
        ring6_bias_drift,
        h5_reconciliation,
        finality_receipt,
    };
    (bundle, pubkey_hex)
}

#[test]
fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    // 1. Garante isolamento de TCB: Cargo.toml do verificador não depende de arkhe-kernel nem de outros crates arkhe-*.
    let verifier_manifest_path = workspace_root().join("tools/photonic-h5-verifier/Cargo.toml");
    let manifest_raw = std::fs::read_to_string(&verifier_manifest_path).unwrap_or_else(|err| {
        panic!(
            "manifesto do verificador externo ausente em {}: {err}",
            verifier_manifest_path.display()
        )
    });
    assert!(
        !manifest_raw.contains("arkhe-kernel"),
        "tools/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-kernel"
    );
    assert!(
        !manifest_raw.contains("arkhe-core"),
        "tools/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-core"
    );
    assert!(
        !manifest_raw.contains("PhotonicFinalitySink"),
        "tools/photonic-h5-verifier/Cargo.toml não pode referenciar PhotonicFinalitySink"
    );
    for required_dep in ["serde_json", "blake3", "ed25519-dalek"] {
        assert!(
            manifest_raw.contains(required_dep),
            "dependência obrigatória ausente em tools/photonic-h5-verifier/Cargo.toml: {required_dep}"
        );
    }

    // 2. Compila e localiza o binário independente.
    let verifier_bin = compile_and_locate_external_verifier();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);

    // 3. Caminho feliz: todos os três perfis (IETF-204, IETF-205, Optical-Lane) passam e re-derivam a autorização exata.
    for profile in [
        PhotonicProfile::Ietf204,
        PhotonicProfile::Ietf205,
        PhotonicProfile::OpticalLane,
    ] {
        let (bundle, pubkey_hex) = build_signed_photonic_bundle(profile, &signing_key);
        let raw_json = serde_json::to_string(&bundle).expect("serialização do bundle");
        let (code, verdict) = invoke_external_verifier(&verifier_bin, &raw_json, &pubkey_hex);
        assert_eq!(
            code, 0,
            "verificador deve aprovar bundle válido para perfil {:?}: {verdict}",
            profile
        );
        assert_eq!(verdict["schema"], PHOTONIC_H5_VERDICT_SCHEMA_V1);
        assert_eq!(verdict["status"], "PASS");
        assert_eq!(
            verdict["derived_authorization_digest"],
            bundle.finality_receipt.authorization_digest
        );
        assert_eq!(
            verdict["receipt_digest"],
            bundle.finality_receipt.receipt_digest
        );
        assert_eq!(verdict["errors"], serde_json::json!([]));
    }

    // 4. Rejeição fail-closed: adulteração de fingerprint de I/O em H5.
    let (mut tampered_io, pubkey_hex) =
        build_signed_photonic_bundle(PhotonicProfile::OpticalLane, &signing_key);
    tampered_io.h5_reconciliation.output_fingerprint_blake3 = "f".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&tampered_io).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "fingerprint de I/O adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 5. Rejeição fail-closed: bias drift Ring 6 acima do limite permitido.
    let (mut tampered_drift, pubkey_hex) =
        build_signed_photonic_bundle(PhotonicProfile::Ietf204, &signing_key);
    tampered_drift.ring6_bias_drift.entries[1].bias_drift_ppm = 999;
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&tampered_drift).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "bias drift acima do limite deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 6. Rejeição fail-closed: encadeamento Ring 6 quebrado.
    let (mut broken_chain, pubkey_hex) =
        build_signed_photonic_bundle(PhotonicProfile::Ietf205, &signing_key);
    broken_chain.ring6_bias_drift.entries[1].prev_entry_digest = "a".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&broken_chain).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "cadeia Ring 6 quebrada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 7. Rejeição fail-closed: chave pública incorreta.
    let (valid_bundle, _) = build_signed_photonic_bundle(PhotonicProfile::Ietf204, &signing_key);
    let wrong_key = SigningKey::from_bytes(&[0x99; 32]);
    let wrong_pubkey_hex = hex::encode(wrong_key.verifying_key().to_bytes());
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&valid_bundle).unwrap(),
        &wrong_pubkey_hex,
    );
    assert_ne!(code, 0, "chave pública divergente deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 8. Rejeição fail-closed: assinatura Ed25519 corrompida.
    let (mut bad_sig, pubkey_hex) =
        build_signed_photonic_bundle(PhotonicProfile::OpticalLane, &signing_key);
    let mut sig_bytes = hex::decode(&bad_sig.finality_receipt.signature_hex).unwrap();
    sig_bytes[0] ^= 0xff;
    bad_sig.finality_receipt.signature_hex = hex::encode(sig_bytes);
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&bad_sig).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "assinatura corrompida deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 9. Rejeição fail-closed: campo extra desconhecido injetado no JSON.
    let (valid_bundle, pubkey_hex) =
        build_signed_photonic_bundle(PhotonicProfile::Ietf204, &signing_key);
    let mut raw_val = serde_json::to_value(&valid_bundle).unwrap();
    raw_val
        .as_object_mut()
        .unwrap()
        .insert("extra_rogue_field".to_string(), serde_json::json!(true));
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&raw_val).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "campo desconhecido deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");
}
