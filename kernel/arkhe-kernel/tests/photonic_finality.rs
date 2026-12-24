//! Testes de integração ponta a ponta para a finalidade fotônica `V1/H5` e seu
//! verificador externo independente (`scripts/verify_photonic_receipt_v1_h5.py`).

use arkhe_core::photonic::{
    GnmiEvidenceInput, IoFingerprintInput, PhotonicDescriptorV1, PhotonicH5BundleV1,
    PhotonicProfile,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("raiz do repositório deve existir acima de kernel/arkhe-kernel")
        .to_path_buf()
}

fn verifier_script_path() -> PathBuf {
    repo_root()
        .join("scripts")
        .join("verify_photonic_receipt_v1_h5.py")
}

fn build_signed_bundle(
    signing_key: &SigningKey,
    profile: PhotonicProfile,
    wavelength_nm: u32,
    nonce_byte: u8,
) -> PhotonicH5BundleV1 {
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let descriptor = PhotonicDescriptorV1 {
        candidate_act_digest: hex::encode(
            blake3::hash(format!("act:{}:{}", profile.as_str(), wavelength_nm).as_bytes())
                .as_bytes(),
        ),
        device_id: "transceiver-br-sp-01".to_owned(),
        lane_id: format!("lane-{}", profile.as_str()),
        wavelength_nm,
        grid_spacing_ghz: 50,
        optical_power_dbm_x100: -245,
        policy_epoch: 11,
        safety_plane_epoch: 5,
        nonce: hex::encode([nonce_byte; 16]),
    };
    let gnmi = GnmiEvidenceInput {
        subscription_path: "/components/component[name=OPT-1-1]/optical-channel/state".to_owned(),
        observed_wavelength_nm: wavelength_nm,
        bias_current_ma_x100: 4520,
        bias_drift_ppm: 24,
        osnr_db_x100: 2510,
        collected_at_unix: 1_766_500_000,
    };
    let io_input = IoFingerprintInput {
        input_frame_digest_blake3: hex::encode(blake3::hash(b"optical-input-frame-v1").as_bytes()),
        output_frame_digest_blake3: hex::encode(
            blake3::hash(b"optical-output-frame-v1").as_bytes(),
        ),
        lane_calibration_digest_blake3: hex::encode(
            blake3::hash(b"optical-lane-calibration-v1").as_bytes(),
        ),
    };
    let prev_ring6_link = hex::encode(blake3::hash(b"ring6-genesis-link-v1").as_bytes());

    PhotonicH5BundleV1::assemble_and_sign(
        profile,
        descriptor,
        gnmi,
        io_input,
        prev_ring6_link,
        1_766_500_005,
        public_key_hex,
        |msg| signing_key.sign(msg).to_bytes(),
    )
}

fn run_external_verifier(bundle_json: &str, public_key_hex: Option<&str>) -> (i32, Value) {
    let script = verifier_script_path();
    assert!(
        script.is_file(),
        "verificador externo ausente em {}",
        script.display()
    );

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio monotônico")
        .as_nanos();
    let tmp_path = std::env::temp_dir().join(format!(
        "arkhe_photonic_h5_bundle_{}_{}.json",
        std::process::id(),
        stamp
    ));
    std::fs::write(&tmp_path, bundle_json).expect("gravar bundle temporário H5");

    let mut cmd = Command::new("python3");
    cmd.arg(&script).arg(&tmp_path);
    if let Some(pk) = public_key_hex {
        cmd.arg("--public-key-hex").arg(pk);
    }

    let output = cmd.output().expect("executar verificador externo Python");
    let _ = std::fs::remove_file(&tmp_path);

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let verdict: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "saída do verificador não é JSON válido ({err}): stdout={stdout:?} stderr={stderr:?}"
        )
    });
    (code, verdict)
}

#[test]
fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    let signing_key = SigningKey::from_bytes(&[0x37u8; 32]);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    // 1. Casos válidos para os três perfis canônicos (IETF 204, IETF 205 e Optical-Lane).
    for (idx, (profile, wavelength_nm)) in [
        (PhotonicProfile::Ietf204, 1550),
        (PhotonicProfile::Ietf205, 1530),
        (PhotonicProfile::OpticalLane, 1310),
    ]
    .into_iter()
    .enumerate()
    {
        let bundle = build_signed_bundle(&signing_key, profile, wavelength_nm, (idx as u8) + 0x11);
        let bundle_json = serde_json::to_string_pretty(&bundle).expect("serializar bundle válido");

        let (code, verdict) = run_external_verifier(&bundle_json, Some(&pubkey_hex));
        assert_eq!(
            code, 0,
            "verificador deve aprovar bundle válido para {:?}: {verdict}",
            profile
        );
        assert_eq!(verdict["status"], "PASS");
        assert_eq!(verdict["h5_root"], bundle.h5_root);
        assert_eq!(
            verdict["receipt_digest_blake3"],
            bundle.finality_receipt.receipt_digest_blake3
        );
    }

    // 2. Adulterações obrigatórias: qualquer mutação deve resultar em exit != 0 e FAIL_CLOSED.
    let base_bundle = build_signed_bundle(&signing_key, PhotonicProfile::Ietf204, 1550, 0x2a);

    // 2a. Adulterar wavelength_nm
    let mut tampered_wavelength = base_bundle.clone();
    tampered_wavelength.descriptor.wavelength_nm = 1552;
    let (code, verdict) = run_external_verifier(
        &serde_json::to_string(&tampered_wavelength).unwrap(),
        Some(&pubkey_hex),
    );
    assert_ne!(code, 0, "adulteração de wavelength_nm deve falhar");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 2b. Adulterar policy_epoch
    let mut tampered_epoch = base_bundle.clone();
    tampered_epoch.descriptor.policy_epoch = 12;
    tampered_epoch.ring6_chain.policy_epoch = 12;
    let (code, verdict) = run_external_verifier(
        &serde_json::to_string(&tampered_epoch).unwrap(),
        Some(&pubkey_hex),
    );
    assert_ne!(code, 0, "adulteração de policy_epoch deve falhar");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 2c. Adulterar nonce
    let mut tampered_nonce = base_bundle.clone();
    tampered_nonce.descriptor.nonce = "9".repeat(32);
    let (code, verdict) = run_external_verifier(
        &serde_json::to_string(&tampered_nonce).unwrap(),
        Some(&pubkey_hex),
    );
    assert_ne!(code, 0, "adulteração de nonce deve falhar");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 2d. Adulterar io_fingerprint
    let mut tampered_io = base_bundle.clone();
    tampered_io.io_fingerprint.output_frame_digest_blake3 = "a".repeat(64);
    let (code, verdict) = run_external_verifier(
        &serde_json::to_string(&tampered_io).unwrap(),
        Some(&pubkey_hex),
    );
    assert_ne!(code, 0, "adulteração de io_fingerprint deve falhar");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 2e. Adulterar assinatura Ed25519 (flip de bit na assinatura)
    let mut tampered_sig = base_bundle.clone();
    let mut sig_bytes = hex::decode(&tampered_sig.finality_receipt.signature_ed25519_hex).unwrap();
    sig_bytes[0] ^= 0x01;
    tampered_sig.finality_receipt.signature_ed25519_hex = hex::encode(sig_bytes);
    let (code, verdict) = run_external_verifier(
        &serde_json::to_string(&tampered_sig).unwrap(),
        Some(&pubkey_hex),
    );
    assert_ne!(code, 0, "adulteração de assinatura Ed25519 deve falhar");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 2f. Chave pública externa divergente (rejeita re-assinatura por chave não confiável)
    let rogue_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let rogue_bundle = build_signed_bundle(&rogue_key, PhotonicProfile::Ietf204, 1550, 0x2b);
    let (code, verdict) = run_external_verifier(
        &serde_json::to_string(&rogue_bundle).unwrap(),
        Some(&pubkey_hex),
    );
    assert_ne!(
        code, 0,
        "bundle assinado por chave não confiável deve falhar"
    );
    assert_eq!(verdict["status"], "FAIL_CLOSED");
}
