//! Testes ponta a ponta de recibos AFiR ML-DSA-65 vinculados a `FormalInvariantProofRef`.
//!
//! Valida a fronteira de autoridade host-side:
//! - Emissão ML-DSA-65 vinculada ao `WorkerExecutionRecord` + `FormalInvariantProofRef`;
//! - Verificação offline bem-sucedida com chave confiável;
//! - Rejeição fail-closed para prova ausente, `params_digest` obsoleto, `abi_version`
//!   incompatível, `verdict_code != 0`, adulteração pós-assinatura (`BindingMismatch`)
//!   e chave não confiável (`UntrustedSigner`).

use arkhe_afir::{AfirSigner, AfirVerifier, InvariantReceiptError, VerificationError};
use arkhe_agi_invariant_plane::{AgiInvariantVerifier, AgiStateInput, VerifyCoreBackend};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_kernel_core::agi_params_digest::COMPILED_AGI_ABI_VERSION;
use arkhe_kernel_core::worker::WorkerExecutionRecord;
use arkhe_kernel_core::Digest32;

fn make_verified_worker_record() -> WorkerExecutionRecord {
    let verifier = VerifyCoreBackend::new();
    let proof = verifier
        .check_state(&AgiStateInput {
            safety_e6: 900_000,
            utility_e6: 800_000,
            capability_e6: 500_000,
        })
        .expect("estado AGI válido deve produzir FormalInvariantProofRef");

    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-world-model".into(),
        module_version: "0.1.0".into(),
        input_digest: Digest32::blake3(b"AKG:AFIR:TEST:IN:v1\0", b"scenario-1"),
        output_digest: Digest32::blake3(b"AKG:AFIR:TEST:OUT:v1\0", b"forecast-1"),
        evidence_refs: vec![],
        confidence_bps: Some(9_200),
        uncertainty_note: None,
        execution_id: "world-model:test-01".into(),
        formal_invariant_proof: Some(proof),
    }
}

#[test]
fn mldsa65_afir_receipt_binds_formal_invariant_proof_and_verifies_offline() {
    let keypair = MlDsa65KeyPair::generate();
    let trusted = vec![keypair.public.clone()];
    let signer = AfirSigner::new(keypair);
    let record = make_verified_worker_record();

    let bound = signer
        .issue_invariant_bound_receipt(
            "sess-inv-001",
            1,
            1_760_000_000,
            [0x11; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &record,
        )
        .expect("host deve emitir recibo AFiR ML-DSA-65 para prova formal válida");

    AfirVerifier::verify_invariant_bound_receipt(&bound, &trusted)
        .expect("verificação offline ML-DSA-65 + binding de prova formal deve passar");

    // Chave não confiável deve ser rejeitada.
    let rogue = MlDsa65KeyPair::generate();
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&bound, &[rogue.public]),
        Err(InvariantReceiptError::Verification(
            VerificationError::UntrustedSigner
        ))
    ));

    // Substituição da prova formal pós-assinatura deve falhar em BindingMismatch.
    let mut substituted = bound.clone();
    substituted.formal_invariant_proof.check_kind = "check_transition".into();
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&substituted, &trusted),
        Err(InvariantReceiptError::BindingMismatch)
    ));

    // Alteração do worker_record_digest pós-assinatura também deve falhar em BindingMismatch.
    let mut wrong_record = bound;
    wrong_record.worker_record_digest[0] ^= 0xFF;
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&wrong_record, &trusted),
        Err(InvariantReceiptError::BindingMismatch)
    ));
}

#[test]
fn host_afir_signer_rejects_missing_stale_abi_and_nonzero_invariant_proofs() {
    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let base = make_verified_worker_record();

    // 1. Prova ausente.
    let mut missing = base.clone();
    missing.formal_invariant_proof = None;
    assert!(matches!(
        signer.issue_invariant_bound_receipt("s", 1, 100, [1u8; 16], "cid", &missing),
        Err(InvariantReceiptError::MissingFormalInvariantProof)
    ));

    // 2. params_digest obsoleto.
    let mut stale = base.clone();
    stale.formal_invariant_proof.as_mut().unwrap().params_digest =
        Digest32::blake3(b"AKG:STALE:AFIR:v1\0", b"stale");
    assert!(matches!(
        signer.issue_invariant_bound_receipt("s", 2, 101, [2u8; 16], "cid", &stale),
        Err(InvariantReceiptError::StaleParamsDigest { .. })
    ));

    // 3. abi_version incompatível.
    let mut wrong_abi = base.clone();
    wrong_abi
        .formal_invariant_proof
        .as_mut()
        .unwrap()
        .abi_version = COMPILED_AGI_ABI_VERSION + 1;
    assert!(matches!(
        signer.issue_invariant_bound_receipt("s", 3, 102, [3u8; 16], "cid", &wrong_abi),
        Err(InvariantReceiptError::UnsupportedAbiVersion {
            expected: COMPILED_AGI_ABI_VERSION,
            actual,
        }) if actual == COMPILED_AGI_ABI_VERSION + 1
    ));

    // 4. verdict_code != 0.
    let mut nonzero = base;
    nonzero
        .formal_invariant_proof
        .as_mut()
        .unwrap()
        .verdict_code = 11;
    assert!(matches!(
        signer.issue_invariant_bound_receipt("s", 4, 103, [4u8; 16], "cid", &nonzero),
        Err(InvariantReceiptError::NonZeroVerdictCode { verdict_code: 11 })
    ));
}

#[test]
fn mldsa65_afir_receipt_binds_acal_evidence_and_rejects_unbound_confirmado_or_tampering() {
    use arkhe_afir::AcalEvidenceBinding;

    let keypair = MlDsa65KeyPair::generate();
    let trusted = vec![keypair.public.clone()];
    let signer = AfirSigner::new(keypair);
    let record = make_verified_worker_record();

    // 1. Rejeita CONFIRMADO em simulação em memória ou sem hardware_attestation_digest.
    let unbound_confirmado = AcalEvidenceBinding {
        acal_observation_digest: [0x22; 32],
        mmr_leaf_digest: [0x33; 32],
        tau_status: "CONFIRMADO".into(),
        provenance: "in_memory_simulation".into(),
        hardware_attestation_digest: None,
    };
    assert!(matches!(
        signer.issue_invariant_acal_bound_receipt(
            "sess-acal-001",
            1,
            1_760_000_000,
            [0x12; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &record,
            &unbound_confirmado,
        ),
        Err(InvariantReceiptError::InvalidAcalBinding(_))
    ));

    let hw_missing_digest = AcalEvidenceBinding {
        acal_observation_digest: [0x22; 32],
        mmr_leaf_digest: [0x33; 32],
        tau_status: "CONFIRMADO".into(),
        provenance: "hardware_attested".into(),
        hardware_attestation_digest: None,
    };
    assert!(matches!(
        signer.issue_invariant_acal_bound_receipt(
            "sess-acal-002",
            2,
            1_760_000_001,
            [0x13; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &record,
            &hw_missing_digest,
        ),
        Err(InvariantReceiptError::InvalidAcalBinding(_))
    ));

    // 2. Emite e verifica recibo ML-DSA-65 vinculado a ACAL hardware_attested + CONFIRMADO.
    let valid_binding = AcalEvidenceBinding {
        acal_observation_digest: [0x44; 32],
        mmr_leaf_digest: [0x55; 32],
        tau_status: "CONFIRMADO".into(),
        provenance: "hardware_attested".into(),
        hardware_attestation_digest: Some([0x66; 32]),
    };
    let bound = signer
        .issue_invariant_acal_bound_receipt(
            "sess-acal-003",
            3,
            1_760_000_002,
            [0x14; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &record,
            &valid_binding,
        )
        .expect("recibo AFiR ML-DSA-65 vinculado a ACAL válido deve ser emitido");

    AfirVerifier::verify_invariant_bound_receipt(&bound, &trusted)
        .expect("verificação offline de recibo AFiR vinculado a ACAL deve passar");

    // 3. Adulteração pós-assinatura em mmr_leaf_digest ou remoção de acal_binding falha com BindingMismatch.
    let mut tampered = bound.clone();
    tampered.acal_binding.as_mut().unwrap().mmr_leaf_digest[0] ^= 0xFF;
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&tampered, &trusted),
        Err(InvariantReceiptError::BindingMismatch)
    ));

    let mut stripped = bound;
    stripped.acal_binding = None;
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&stripped, &trusted),
        Err(InvariantReceiptError::BindingMismatch)
    ));
}
