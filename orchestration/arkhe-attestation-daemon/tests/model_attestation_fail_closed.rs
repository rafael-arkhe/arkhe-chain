//! Testes de integração negativos (e controle positivo) validando o contrato
//! `ModelAttestation` (`base_model_sha256`, `active_adapters` com verificação
//! Ed25519 e `memory_patch_guard_enabled`) e o parsing fail-closed da opção
//! `--expected-model-digest`.

use arkhe_attestation_daemon::{
    parse_expected_model_digest, ModelAttestation, ModelAttestationError, ModelAttestationPolicy,
    SignedModelAdapter, TeeDigest32,
};
use ed25519_dalek::SigningKey;

fn digest_byte(b: u8) -> TeeDigest32 {
    TeeDigest32::from([b; 32])
}

fn valid_model_attestation(
    base_model_sha256: TeeDigest32,
    signer: &SigningKey,
) -> ModelAttestation {
    let adapter = SignedModelAdapter::sign(
        base_model_sha256,
        "lora-safety-v1",
        digest_byte(0x7a),
        signer,
    )
    .expect("assinar adaptador válido");
    ModelAttestation {
        base_model_sha256,
        active_adapters: vec![adapter],
        memory_patch_guard_enabled: true,
    }
}

#[test]
fn contract_rejects_base_model_sha256_divergence_fail_closed() {
    let expected = digest_byte(0x11);
    let tampered = digest_byte(0x99);
    let signer = SigningKey::from_bytes(&[0x31u8; 32]);
    let policy =
        ModelAttestationPolicy::with_expected_model_digest(expected).expect("política válida");

    let att = valid_model_attestation(tampered, &signer);
    let err = att
        .verify(&policy)
        .expect_err("divergência de base_model_sha256 deve falhar fechado");
    assert!(
        matches!(
            err,
            ModelAttestationError::BaseModelDigestMismatch {
                ref expected,
                ref actual,
            } if expected == &"11".repeat(32) && actual == &"99".repeat(32)
        ),
        "esperado BaseModelDigestMismatch, obtido: {err:?}"
    );
    assert!(err.to_string().contains("FAIL_CLOSED"));
}

#[test]
fn contract_rejects_unsigned_and_forged_active_adapters_fail_closed() {
    let expected = digest_byte(0x22);
    let signer = SigningKey::from_bytes(&[0x41u8; 32]);
    let policy = ModelAttestationPolicy::with_expected_model_digest(expected)
        .expect("política válida")
        .with_trusted_adapter_signers(vec![hex::encode(signer.verifying_key().to_bytes())]);

    // 1. Adaptador não assinado (signature_hex vazio) -> fail-closed.
    let mut unsigned_att = valid_model_attestation(expected, &signer);
    unsigned_att.active_adapters[0].signature_hex = String::new();
    let err = unsigned_att
        .verify(&policy)
        .expect_err("adaptador não assinado deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MissingAdapterSignature { .. }),
        "esperado MissingAdapterSignature, obtido: {err:?}"
    );

    // 2. Assinatura Ed25519 corrompida/forjada -> fail-closed.
    let mut forged_att = valid_model_attestation(expected, &signer);
    let mut sig_bytes = hex::decode(&forged_att.active_adapters[0].signature_hex).expect("hex");
    sig_bytes[0] ^= 0xff;
    forged_att.active_adapters[0].signature_hex = hex::encode(sig_bytes);
    let err = forged_att
        .verify(&policy)
        .expect_err("assinatura Ed25519 forjada deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::InvalidAdapterSignature { .. }),
        "esperado InvalidAdapterSignature, obtido: {err:?}"
    );

    // 3. Adaptador assinado para outro modelo base (replay cross-model) -> fail-closed.
    let cross_model_adapter = SignedModelAdapter::sign(
        digest_byte(0xee),
        "lora-safety-v1",
        digest_byte(0x7a),
        &signer,
    )
    .expect("assinar adaptador para outro modelo");
    let cross_model_att = ModelAttestation {
        base_model_sha256: expected,
        active_adapters: vec![cross_model_adapter],
        memory_patch_guard_enabled: true,
    };
    let err = cross_model_att
        .verify(&policy)
        .expect_err("replay de adaptador entre modelos distintos deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::InvalidAdapterSignature { .. }),
        "esperado InvalidAdapterSignature em replay cross-model, obtido: {err:?}"
    );

    // 4. Signatário fora da lista confiável -> fail-closed.
    let untrusted_signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let untrusted_att = valid_model_attestation(expected, &untrusted_signer);
    let err = untrusted_att
        .verify(&policy)
        .expect_err("signatário não confiável deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::UntrustedAdapterSigner { .. }),
        "esperado UntrustedAdapterSigner, obtido: {err:?}"
    );
}

#[test]
fn contract_rejects_disabled_memory_patch_guard_and_missing_attestation_fail_closed() {
    let expected = digest_byte(0x33);
    let signer = SigningKey::from_bytes(&[0x61u8; 32]);
    let policy =
        ModelAttestationPolicy::with_expected_model_digest(expected).expect("política válida");

    // 1. memory_patch_guard_enabled == false -> fail-closed.
    let mut disabled_guard = valid_model_attestation(expected, &signer);
    disabled_guard.memory_patch_guard_enabled = false;
    let err = disabled_guard
        .verify(&policy)
        .expect_err("memory_patch_guard_enabled == false deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MemoryPatchGuardDisabled),
        "esperado MemoryPatchGuardDisabled, obtido: {err:?}"
    );

    // 2. Atestação ausente quando --expected-model-digest está configurado -> fail-closed.
    let err = policy
        .verify_optional(None)
        .expect_err("ModelAttestation ausente com digest esperado deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MissingAttestation),
        "esperado MissingAttestation, obtido: {err:?}"
    );

    // 3. Controle positivo: atestação íntegra passa.
    let valid = valid_model_attestation(expected, &signer);
    policy
        .verify_optional(Some(&valid))
        .expect("atestação válida deve ser aceita");
}

#[test]
fn expected_model_digest_option_parsing_is_fail_closed() {
    let valid_hex = "ab".repeat(32);
    let parsed = parse_expected_model_digest(&valid_hex).expect("digest válido");
    assert_eq!(parsed, digest_byte(0xab));

    let prefixed = format!("sha256:{}", "cd".repeat(32));
    assert_eq!(
        parse_expected_model_digest(&prefixed).expect("digest com prefixo sha256:"),
        digest_byte(0xcd)
    );

    for bad in ["", "   ", "0x1234", &"00".repeat(32), &"zz".repeat(32)] {
        let err = parse_expected_model_digest(bad)
            .expect_err(&format!("digest inválido '{bad}' deve falhar fechado"));
        assert!(
            matches!(err, ModelAttestationError::InvalidExpectedDigest(_)),
            "esperado InvalidExpectedDigest para '{bad}', obtido: {err:?}"
        );
    }
}
