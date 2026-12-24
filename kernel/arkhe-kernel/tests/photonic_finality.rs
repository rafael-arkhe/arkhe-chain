//! Teste de integração ponta a ponta (consumidor fail-closed) para o verificador
//! externo independente `scripts/verify_photonic_receipt_v1_h5.py`.
//!
//! Exporta bundles reais `PhotonicH5BundleV1` assinados em Ed25519 a partir do
//! walking skeleton de finalidade fotônica (Perfis IETF 204, IETF 205 e OpticalLane),
//! invoca o verificador standalone em Python e valida `exit 0` no caso íntegro e
//! `exit != 0` (`FAIL_CLOSED`) sob adulteração de qualquer parâmetro crítico.

use arkhe_core::photonic::{
    GnmiOpticalEvidence, IoFingerprintReconciliation, OpticalCandidateDescriptor,
    PhotonicFinalityReceipt, PhotonicH5BundleV1, PhotonicProfile, Ring6ChainLink,
    PHOTONIC_H5_BUNDLE_SCHEMA,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("kernel/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn build_signed_photonic_h5_bundle(
    profile: PhotonicProfile,
    seed: [u8; 32],
    wavelength_nm: u64,
    policy_epoch: u64,
    nonce: &str,
) -> PhotonicH5BundleV1 {
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let issued_at_unix = 1_766_500_120u64;

    let mut descriptor = OpticalCandidateDescriptor {
        act_id: format!("act-photonic-{}-001", profile.as_str()),
        channel_id: "ch-cband-042".to_string(),
        wavelength_nm,
        modulation_format: match profile {
            PhotonicProfile::Ietf204 => "dp_16qam".to_string(),
            PhotonicProfile::Ietf205 => "dp_qpsk".to_string(),
            PhotonicProfile::OpticalLane => "pam4".to_string(),
        },
        tx_power_mdbm: 250,
        policy_epoch,
        nonce: nonce.to_string(),
        candidate_act_digest_blake3: String::new(),
    };
    descriptor.candidate_act_digest_blake3 = descriptor.compute_digest_blake3();

    let mut gnmi_evidence = GnmiOpticalEvidence {
        target_node: "roadm-sp-01.arkhe.net".to_string(),
        path: "/openconfig-optical-amplifier:optical-amplifier/state/actual-gain".to_string(),
        observed_wavelength_nm: wavelength_nm,
        osnr_mdbm: 24_500,
        bias_drift_pm: 12,
        observed_at_unix: issued_at_unix - 1,
        telemetry_digest_blake3: String::new(),
    };
    gnmi_evidence.telemetry_digest_blake3 = gnmi_evidence.compute_telemetry_digest_blake3();

    let reconciled_digest = IoFingerprintReconciliation::compute_reconciled_digest_blake3(
        profile,
        policy_epoch,
        nonce,
        &descriptor.candidate_act_digest_blake3,
        &gnmi_evidence.telemetry_digest_blake3,
    );
    let io_fingerprint = IoFingerprintReconciliation {
        input_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        output_digest_blake3: gnmi_evidence.telemetry_digest_blake3.clone(),
        reconciled_digest_blake3: reconciled_digest.clone(),
        reconciliation_status: "matched".to_string(),
    };

    let mut link0 = Ring6ChainLink {
        seq: 0,
        stage: "R5_POLICY_ADMIT".to_string(),
        prev_hash_blake3: Ring6ChainLink::genesis_prev_hash_blake3(),
        policy_epoch,
        safety_plane_epoch: 9,
        bias_drift_pm: 8,
        payload_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        verdict: "admitted".to_string(),
        link_hash_blake3: String::new(),
    };
    link0.link_hash_blake3 = link0.compute_link_hash_blake3();

    let mut link1 = Ring6ChainLink {
        seq: 1,
        stage: "R8_H5_RECONCILE".to_string(),
        prev_hash_blake3: link0.link_hash_blake3.clone(),
        policy_epoch,
        safety_plane_epoch: 9,
        bias_drift_pm: gnmi_evidence.bias_drift_pm,
        payload_digest_blake3: reconciled_digest,
        verdict: "admitted".to_string(),
        link_hash_blake3: String::new(),
    };
    link1.link_hash_blake3 = link1.compute_link_hash_blake3();

    let mut finality_receipt = PhotonicFinalityReceipt {
        receipt_id: String::new(),
        candidate_act_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        nonce: nonce.to_string(),
        policy_epoch,
        fs_state: "consumed".to_string(),
        decision: "allow".to_string(),
        issued_at_unix,
        receipt_digest_sha256: String::new(),
        signature_hex: String::new(),
    };
    let receipt_digest = finality_receipt.compute_receipt_digest_sha256(profile);
    finality_receipt.receipt_id = receipt_digest.clone();
    finality_receipt.receipt_digest_sha256 = receipt_digest;

    let mut bundle = PhotonicH5BundleV1 {
        schema: PHOTONIC_H5_BUNDLE_SCHEMA.to_string(),
        profile,
        descriptor,
        finality_receipt,
        gnmi_evidence,
        io_fingerprint,
        ring6_chain: vec![link0, link1],
        h5_root: String::new(),
        public_key_hex,
    };
    bundle.h5_root = bundle
        .compute_h5_root_sha256()
        .expect("ring6_chain não-vazia gera h5_root");

    // Verificação cruzada do SHA-256 interno de arkhe-core contra crate `sha2`.
    let sig_payload = bundle.signing_payload_bytes();
    let expected_sha256 = hex::encode(Sha256::digest(&sig_payload));
    let core_sha256 = hex::encode(arkhe_core::photonic::sha256_bytes(&sig_payload));
    assert_eq!(core_sha256, expected_sha256);

    let signature = signing_key.sign(&sig_payload);
    bundle.finality_receipt.signature_hex = hex::encode(signature.to_bytes());
    bundle
}

fn invoke_external_verifier(raw_json: &str, pinned_pubkey: Option<&str>) -> (i32, Value) {
    let script = repo_root().join("scripts/verify_photonic_receipt_v1_h5.py");
    assert!(
        script.is_file(),
        "verificador externo obrigatório ausente em {}",
        script.display()
    );

    let tmp_path = std::env::temp_dir().join(format!(
        "photonic_h5_bundle_{}_{}.json",
        std::process::id(),
        blake3::hash(raw_json.as_bytes()).to_hex()
    ));
    std::fs::write(&tmp_path, raw_json).expect("escrever bundle temporário");

    let mut cmd = Command::new("python3");
    cmd.arg(&script).arg(&tmp_path);
    if let Some(pk) = pinned_pubkey {
        cmd.arg("--public-key-hex").arg(pk);
    }

    let output = cmd
        .output()
        .expect("executar python3 scripts/verify_photonic_receipt_v1_h5.py");
    let _ = std::fs::remove_file(&tmp_path);

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "saída JSON inválida do verificador externo (exit={code}): {err}\nstdout={stdout}\nstderr={stderr}"
        )
    });
    (code, parsed)
}

#[test]
fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    // 1. Casos válidos para os três perfis canônicos (IETF 204, IETF 205 e OpticalLane).
    let profiles = [
        (
            PhotonicProfile::Ietf204,
            [0x11u8; 32],
            1550,
            7,
            "11111111111111111111111111111111",
        ),
        (
            PhotonicProfile::Ietf205,
            [0x22u8; 32],
            1532,
            12,
            "22222222222222222222222222222222",
        ),
        (
            PhotonicProfile::OpticalLane,
            [0x33u8; 32],
            1310,
            19,
            "33333333333333333333333333333333",
        ),
    ];

    for (profile, seed, wavelength_nm, policy_epoch, nonce) in profiles {
        let bundle =
            build_signed_photonic_h5_bundle(profile, seed, wavelength_nm, policy_epoch, nonce);
        let raw = serde_json::to_string(&bundle).expect("serializar bundle válido");
        let (code, verdict) = invoke_external_verifier(&raw, Some(&bundle.public_key_hex));
        assert_eq!(
            code, 0,
            "perfil {:?} deveria passar no verificador externo: {verdict}",
            profile
        );
        assert_eq!(verdict["status"], "PASS", "verdict={verdict}");
        assert_eq!(verdict["h5_root"], bundle.h5_root);
        assert_eq!(verdict["errors"], serde_json::json!([]));
    }

    // Bundle base para mutações adversariais fail-closed.
    let base = build_signed_photonic_h5_bundle(
        PhotonicProfile::Ietf204,
        [0x44u8; 32],
        1550,
        21,
        "44444444444444444444444444444444",
    );

    // 2. Adulteração de wavelength_nm.
    let mut tampered_wavelength = base.clone();
    tampered_wavelength.descriptor.wavelength_nm = 1551;
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_wavelength).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "wavelength_nm adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 3. Adulteração de policy_epoch.
    let mut tampered_epoch = base.clone();
    tampered_epoch.descriptor.policy_epoch = 22;
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_epoch).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "policy_epoch adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 4. Adulteração de nonce.
    let mut tampered_nonce = base.clone();
    tampered_nonce.descriptor.nonce = "55555555555555555555555555555555".to_string();
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_nonce).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "nonce adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 5. Adulteração de io_fingerprint.
    let mut tampered_io = base.clone();
    tampered_io.io_fingerprint.reconciled_digest_blake3 = "a".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_io).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "io_fingerprint adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 6. Adulteração de assinatura Ed25519 (flip de bit no último byte).
    let mut tampered_sig = base.clone();
    let mut sig_bytes = hex::decode(&tampered_sig.finality_receipt.signature_hex).unwrap();
    sig_bytes[63] ^= 0x01;
    tampered_sig.finality_receipt.signature_hex = hex::encode(sig_bytes);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_sig).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "assinatura Ed25519 adulterada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 7. Rejeição de digest zero (00..00).
    let mut zero_digest = base.clone();
    zero_digest.h5_root = "0".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&zero_digest).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "digest zero deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 8. Adulteração do encadeamento Ring 6.
    let mut tampered_ring6 = base.clone();
    tampered_ring6.ring6_chain[1].prev_hash_blake3 = "b".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_ring6).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "quebra de cadeia Ring 6 deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 9. Rejeição de campo desconhecido e chave JSON duplicada.
    let valid_raw = serde_json::to_string(&base).unwrap();
    let with_unknown = format!("{{\"unknown_field\":1,{}", &valid_raw[1..]);
    let (code, verdict) = invoke_external_verifier(&with_unknown, Some(&base.public_key_hex));
    assert_ne!(code, 0, "campo desconhecido deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    let with_duplicate = format!("{{\"h5_root\":\"{}\",{}", "c".repeat(64), &valid_raw[1..]);
    let (code, verdict) = invoke_external_verifier(&with_duplicate, Some(&base.public_key_hex));
    assert_ne!(code, 0, "chave JSON duplicada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");
}
