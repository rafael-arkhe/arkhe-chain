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
    let mut wrong_record = bound.clone();
    wrong_record.worker_record_digest[0] ^= 0xFF;
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&wrong_record, &trusted),
        Err(InvariantReceiptError::BindingMismatch)
    ));

    // Campos desconhecidos no envelope InvariantBoundAfirReceipt devem falhar fechado (F0.1).
    let mut inv_json =
        serde_json::to_value(&bound).expect("InvariantBoundAfirReceipt deve serializar");
    inv_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("extra_unknown_field".into(), serde_json::json!(true));
    let inv_json_str = serde_json::to_string(&inv_json).expect("JSON válido");
    assert!(
        serde_json::from_str::<arkhe_afir::InvariantBoundAfirReceipt>(&inv_json_str).is_err(),
        "InvariantBoundAfirReceipt deve rejeitar campos desconhecidos na desserialização"
    );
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
fn rejects_tampered_acal_binding_in_afir_receipt() {
    use arkhe_afir::{AcalEvidenceBinding, AcalReceiptError};
    use arkhe_cognition_bridge::{AcalProvenance, AcalTauLabel};

    let keypair = MlDsa65KeyPair::generate();
    let trusted = vec![keypair.public.clone()];
    let signer = AfirSigner::new(keypair);
    let record = make_verified_worker_record();

    let quote_digest = [0x42u8; 32];
    let quote_hex = format!("sha256:{}", hex::encode(quote_digest));
    let binding = AcalEvidenceBinding {
        acal_digest: [0xA1; 32],
        tau_label: AcalTauLabel::Confirmado,
        provenance: AcalProvenance::HardwareAttested {
            attestation_digest: quote_hex,
        },
        mmr_leaf_hash: [0xB2; 32],
        tee_quote_digest: Some(quote_digest),
    };

    let bound = signer
        .issue_acal_bound_receipt(
            "sess-acal-001",
            1,
            1_760_000_100,
            [0x22; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &record,
            &binding,
        )
        .expect("recibo AFiR ML-DSA-65 com binding ACAL válido deve ser emitido");

    AfirVerifier::verify_acal_bound_receipt(&bound, &trusted)
        .expect("verificação offline ML-DSA-65 + binding ACAL deve passar");

    // 1. Alterar acal_digest pós-assinatura deve falhar fechado com BindingMismatch.
    let mut tampered_digest = bound.clone();
    tampered_digest.acal_binding.acal_digest[0] ^= 0xFF;
    assert!(matches!(
        AfirVerifier::verify_acal_bound_receipt(&tampered_digest, &trusted),
        Err(AcalReceiptError::BindingMismatch)
    ));

    // 2. Alterar tau_label pós-assinatura deve falhar fechado com BindingMismatch.
    let mut tampered_tau = bound.clone();
    tampered_tau.acal_binding.tau_label = AcalTauLabel::Derivado;
    assert!(matches!(
        AfirVerifier::verify_acal_bound_receipt(&tampered_tau, &trusted),
        Err(AcalReceiptError::BindingMismatch)
    ));

    // 3. Alterar mmr_leaf_hash pós-assinatura deve falhar fechado com BindingMismatch.
    let mut tampered_mmr = bound.clone();
    tampered_mmr.acal_binding.mmr_leaf_hash[31] ^= 0x01;
    assert!(matches!(
        AfirVerifier::verify_acal_bound_receipt(&tampered_mmr, &trusted),
        Err(AcalReceiptError::BindingMismatch)
    ));

    // 4. Confirmado sem tee_quote_digest ou com tee_quote_digest zerado falha fechado na emissão.
    let mut missing_quote = binding.clone();
    missing_quote.tee_quote_digest = None;
    assert!(matches!(
        signer.issue_acal_bound_receipt(
            "sess-acal-002",
            2,
            1_760_000_101,
            [0x23; 16],
            "cid",
            &record,
            &missing_quote,
        ),
        Err(AcalReceiptError::MissingOrZeroTeeQuoteDigest)
    ));

    let mut zero_quote = binding.clone();
    zero_quote.tee_quote_digest = Some([0u8; 32]);
    assert!(matches!(
        signer.issue_acal_bound_receipt(
            "sess-acal-003",
            3,
            1_760_000_102,
            [0x24; 16],
            "cid",
            &record,
            &zero_quote,
        ),
        Err(AcalReceiptError::MissingOrZeroTeeQuoteDigest)
    ));

    // 5. Confirmado com attestation_digest arbitrário (não-hex 32 bytes) falha fechado.
    let mut arbitrary_attestation = binding;
    arbitrary_attestation.provenance = AcalProvenance::HardwareAttested {
        attestation_digest: "arbitrary-unverified-string".into(),
    };
    assert!(matches!(
        signer.issue_acal_bound_receipt(
            "sess-acal-004",
            4,
            1_760_000_103,
            [0x25; 16],
            "cid",
            &record,
            &arbitrary_attestation,
        ),
        Err(AcalReceiptError::InvalidProvenanceTau(_))
    ));

    // 6. Campos desconhecidos em AcalBoundAfirReceipt ou AcalEvidenceBinding falham fechado (F0.1).
    let mut acal_root_json =
        serde_json::to_value(&bound).expect("AcalBoundAfirReceipt deve serializar");
    acal_root_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("unknown_root_field".into(), serde_json::json!("injected"));
    let acal_root_str = serde_json::to_string(&acal_root_json).expect("JSON válido");
    assert!(
        serde_json::from_str::<arkhe_afir::AcalBoundAfirReceipt>(&acal_root_str).is_err(),
        "AcalBoundAfirReceipt deve rejeitar campos desconhecidos na raiz"
    );

    let mut acal_binding_json =
        serde_json::to_value(&bound).expect("AcalBoundAfirReceipt deve serializar");
    acal_binding_json["acal_binding"]
        .as_object_mut()
        .expect("objeto acal_binding")
        .insert("unknown_binding_field".into(), serde_json::json!(1));
    let acal_binding_str = serde_json::to_string(&acal_binding_json).expect("JSON válido");
    assert!(
        serde_json::from_str::<arkhe_afir::AcalBoundAfirReceipt>(&acal_binding_str).is_err(),
        "AcalEvidenceBinding deve rejeitar campos desconhecidos"
    );
}

#[test]
fn mldsa65_afir_receipt_enforces_aaca_s2_s4_binding_and_rejects_formally_verified_without_proof() {
    use arkhe_afir::{
        AacaBoundAfirReceipt, AacaEpistemicState, AacaEvidenceBinding, AacaFormalProofRef,
        AacaReceiptError,
    };

    let keypair = MlDsa65KeyPair::generate();
    let trusted = vec![keypair.public.clone()];
    let signer = AfirSigner::new(keypair);
    let record = make_verified_worker_record();

    let artifact_hash = [0xC3u8; 32];
    let valid_proof = AacaFormalProofRef {
        property_id: "A3.logistic_convexity".into(),
        assumptions_digest: [0xD4u8; 32],
        artifact_hash,
        proof_digest: [0xE5u8; 32],
        contains_sorry: false,
    };
    let valid_binding = AacaEvidenceBinding {
        artifact_hash,
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(valid_proof.clone()),
    };

    // 1. Controle positivo: FORMALLY_VERIFIED com prova formal limpa e mesmo artifact_hash passa.
    let bound = signer
        .issue_aaca_bound_receipt(
            "sess-aaca-001",
            1,
            1_760_000_200,
            [0x31; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &record,
            &valid_binding,
        )
        .expect("recibo AFiR ML-DSA-65 com vínculo AACA S2/S4 válido deve ser emitido");

    AfirVerifier::verify_aaca_bound_receipt(&bound, &trusted)
        .expect("verificação offline ML-DSA-65 + binding AACA deve passar");

    // 2. FORMALLY_VERIFIED sem prova formal deve falhar fechado na emissão.
    let missing_proof = AacaEvidenceBinding {
        artifact_hash,
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: None,
    };
    assert!(matches!(
        signer.issue_aaca_bound_receipt(
            "sess-aaca-002",
            2,
            1_760_000_201,
            [0x32; 16],
            "cid",
            &record,
            &missing_proof,
        ),
        Err(AacaReceiptError::MissingFormalProofForFormallyVerified)
    ));

    // 3. Prova formal com artifact_hash divergente deve falhar fechado.
    let mut mismatched_proof = valid_proof.clone();
    mismatched_proof.artifact_hash = [0x99u8; 32];
    let mismatched_binding = AacaEvidenceBinding {
        artifact_hash,
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(mismatched_proof),
    };
    assert!(matches!(
        signer.issue_aaca_bound_receipt(
            "sess-aaca-003",
            3,
            1_760_000_202,
            [0x33; 16],
            "cid",
            &record,
            &mismatched_binding,
        ),
        Err(AacaReceiptError::FormalProofArtifactHashMismatch { .. })
    ));

    // 4. Prova formal contaminada por sorry deve falhar fechado.
    let mut sorry_proof = valid_proof.clone();
    sorry_proof.contains_sorry = true;
    let sorry_binding = AacaEvidenceBinding {
        artifact_hash,
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(sorry_proof),
    };
    assert!(matches!(
        signer.issue_aaca_bound_receipt(
            "sess-aaca-004",
            4,
            1_760_000_203,
            [0x34; 16],
            "cid",
            &record,
            &sorry_binding,
        ),
        Err(AacaReceiptError::TaintedFormalProofSorry { .. })
    ));

    // 5. Adulteração pós-assinatura do epistemic_state ou proof_digest falha em BindingMismatch.
    let mut tampered_state = bound.clone();
    tampered_state.aaca_binding.epistemic_state = AacaEpistemicState::ProductionContained;
    assert!(matches!(
        AfirVerifier::verify_aaca_bound_receipt(&tampered_state, &trusted),
        Err(AacaReceiptError::BindingMismatch)
    ));

    let mut tampered_proof = bound.clone();
    tampered_proof
        .aaca_binding
        .formal_proof
        .as_mut()
        .expect("formal_proof presente")
        .proof_digest[0] ^= 0xFF;
    assert!(matches!(
        AfirVerifier::verify_aaca_bound_receipt(&tampered_proof, &trusted),
        Err(AacaReceiptError::BindingMismatch)
    ));

    // 6. Semântica fechada F0.1: campos desconhecidos em qualquer nível de AacaBoundAfirReceipt falham fechado.
    let valid_json = serde_json::to_string(&bound).expect("AacaBoundAfirReceipt deve serializar");
    let roundtrip: AacaBoundAfirReceipt =
        serde_json::from_str(&valid_json).expect("JSON canônico válido deve desserializar");
    assert_eq!(roundtrip, bound);

    let mut unknown_root =
        serde_json::to_value(&bound).expect("AacaBoundAfirReceipt deve serializar");
    unknown_root
        .as_object_mut()
        .expect("objeto raiz")
        .insert("rogue_field".into(), serde_json::json!("x"));
    assert!(
        serde_json::from_str::<AacaBoundAfirReceipt>(
            &serde_json::to_string(&unknown_root).expect("JSON válido")
        )
        .is_err(),
        "AacaBoundAfirReceipt deve rejeitar campo desconhecido na raiz"
    );

    let mut unknown_receipt =
        serde_json::to_value(&bound).expect("AacaBoundAfirReceipt deve serializar");
    unknown_receipt["receipt"]
        .as_object_mut()
        .expect("objeto receipt")
        .insert("rogue_receipt_field".into(), serde_json::json!(1));
    assert!(
        serde_json::from_str::<AacaBoundAfirReceipt>(
            &serde_json::to_string(&unknown_receipt).expect("JSON válido")
        )
        .is_err(),
        "AfirReceipt deve rejeitar campo desconhecido"
    );

    let mut unknown_binding =
        serde_json::to_value(&bound).expect("AacaBoundAfirReceipt deve serializar");
    unknown_binding["aaca_binding"]
        .as_object_mut()
        .expect("objeto aaca_binding")
        .insert("rogue_binding_field".into(), serde_json::json!(true));
    assert!(
        serde_json::from_str::<AacaBoundAfirReceipt>(
            &serde_json::to_string(&unknown_binding).expect("JSON válido")
        )
        .is_err(),
        "AacaEvidenceBinding deve rejeitar campo desconhecido"
    );

    let mut unknown_proof =
        serde_json::to_value(&bound).expect("AacaBoundAfirReceipt deve serializar");
    unknown_proof["aaca_binding"]["formal_proof"]
        .as_object_mut()
        .expect("objeto formal_proof")
        .insert("rogue_proof_field".into(), serde_json::json!("injected"));
    assert!(
        serde_json::from_str::<AacaBoundAfirReceipt>(
            &serde_json::to_string(&unknown_proof).expect("JSON válido")
        )
        .is_err(),
        "AacaFormalProofRef deve rejeitar campo desconhecido"
    );

    // 7. Semântica fechada F0.2: property_id com espaços nas bordas falha fechado na emissão e na verificação.
    let mut padded_proof = valid_proof.clone();
    padded_proof.property_id = " AACA-I9 ".into();
    let padded_binding = AacaEvidenceBinding {
        artifact_hash,
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(padded_proof),
    };
    assert!(matches!(
        signer.issue_aaca_bound_receipt(
            "sess-aaca-005",
            5,
            1_760_000_204,
            [0x35; 16],
            "cid",
            &record,
            &padded_binding,
        ),
        Err(AacaReceiptError::NonCanonicalPropertyId { ref property_id }) if property_id == " AACA-I9 "
    ));

    let mut empty_proof = valid_proof;
    empty_proof.property_id = String::new();
    let empty_binding = AacaEvidenceBinding {
        artifact_hash,
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(empty_proof),
    };
    assert!(matches!(
        signer.issue_aaca_bound_receipt(
            "sess-aaca-006",
            6,
            1_760_000_205,
            [0x36; 16],
            "cid",
            &record,
            &empty_binding,
        ),
        Err(AacaReceiptError::EmptyPropertyId)
    ));

    let mut padded_bound = bound;
    padded_bound
        .aaca_binding
        .formal_proof
        .as_mut()
        .expect("formal_proof presente")
        .property_id = " AACA-I9 ".into();
    assert!(matches!(
        AfirVerifier::verify_aaca_bound_receipt(&padded_bound, &trusted),
        Err(AacaReceiptError::NonCanonicalPropertyId { ref property_id }) if property_id == " AACA-I9 "
    ));
}
