//! Vinculação criptográfica ML-DSA-65 de recibos AFiR sobre [`FormalInvariantProofRef`].
//!
//! Este módulo permanece estritamente no lado host (`arkhe-afir`), preservando a
//! separação de autoridade (`NoSigningAuthority`) dos crates de cognição: os workers
//! emitem apenas `FormalInvariantProofRef`, enquanto o host verifica os pinos
//! compilados (`COMPILED_AGI_PARAMS_DIGEST`, `COMPILED_AGI_ABI_VERSION`,
//! `verdict_code == 0`) e assina o recibo AFiR v2 via ML-DSA-65.

use crate::receipt::{AfirReceipt, ReceiptError};
use crate::signer::AfirSigner;
use crate::verifier::{AfirVerifier, VerificationError};
use arkhe_cognition_bridge::{AcalProvenance, AcalTauLabel};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_kernel_core::agi_params_digest::{COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST};
use arkhe_kernel_core::worker::{
    FormalInvariantProofRef, InvariantBackendId, WorkerExecutionRecord,
};
use arkhe_kernel_core::CanonicalEncode;
use serde::{Deserialize, Serialize};

/// Domínio canônico BLAKE3 que vincula `worker_record_digest` e `FormalInvariantProofRef`
/// ao `inference_root` assinado pelo recibo AFiR ML-DSA-65.
pub const AFIR_INVARIANT_ROOT_DOMAIN: &[u8] = b"AFIR:INVARIANT:ROOT:v1\0";

/// Erros fail-closed na emissão ou verificação de recibos AFiR vinculados a provas formais.
#[derive(thiserror::Error, Debug)]
pub enum InvariantReceiptError {
    #[error("FAIL_CLOSED: erro ao enquadrar recibo AFiR: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("FAIL_CLOSED: falha na verificação criptográfica AFiR: {0}")]
    Verification(#[from] VerificationError),
    #[error("FAIL_CLOSED: registro de execução sem FormalInvariantProofRef anexada")]
    MissingFormalInvariantProof,
    #[error(
        "FAIL_CLOSED: params_digest obsoleto na prova formal (esperado {expected}, obtido {actual})"
    )]
    StaleParamsDigest { expected: String, actual: String },
    #[error(
        "FAIL_CLOSED: abi_version incompatível na prova formal (esperado {expected}, obtido {actual})"
    )]
    UnsupportedAbiVersion { expected: u64, actual: u64 },
    #[error("FAIL_CLOSED: verdict_code diferente de zero na prova formal (código {verdict_code})")]
    NonZeroVerdictCode { verdict_code: u8 },
    #[error(
        "FAIL_CLOSED: inference_root do recibo AFiR não corresponde ao binding da prova formal"
    )]
    BindingMismatch,
}

/// Recibo AFiR v2 assinado via ML-DSA-65 e vinculado criptograficamente a uma
/// [`FormalInvariantProofRef`] e ao digest canônico do [`WorkerExecutionRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantBoundAfirReceipt {
    pub receipt: AfirReceipt,
    pub worker_record_digest: [u8; 32],
    pub formal_invariant_proof: FormalInvariantProofRef,
}

/// Valida fail-closed uma [`FormalInvariantProofRef`] contra os pinos compilados no host.
pub fn validate_formal_invariant_proof_pins(
    proof: &FormalInvariantProofRef,
) -> Result<(), InvariantReceiptError> {
    if proof.params_digest != COMPILED_AGI_PARAMS_DIGEST {
        return Err(InvariantReceiptError::StaleParamsDigest {
            expected: COMPILED_AGI_PARAMS_DIGEST.to_hex(),
            actual: proof.params_digest.to_hex(),
        });
    }
    if proof.abi_version != COMPILED_AGI_ABI_VERSION {
        return Err(InvariantReceiptError::UnsupportedAbiVersion {
            expected: COMPILED_AGI_ABI_VERSION,
            actual: proof.abi_version,
        });
    }
    if proof.verdict_code != 0 {
        return Err(InvariantReceiptError::NonZeroVerdictCode {
            verdict_code: proof.verdict_code,
        });
    }
    Ok(())
}

/// Calcula o `inference_root` canônico que vincula o digest do `WorkerExecutionRecord`
/// à `FormalInvariantProofRef` dentro do payload assinado pelo recibo AFiR.
pub fn compute_invariant_inference_root(
    worker_record_digest: &[u8; 32],
    proof: &FormalInvariantProofRef,
) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AFIR_INVARIANT_ROOT_DOMAIN);
    hasher.update(worker_record_digest);
    hasher.update(&proof.params_digest.0);
    hasher.update(&proof.abi_version.to_be_bytes());
    hasher.update(&[proof.verdict_code]);
    let backend_tag: u8 = match proof.backend_id {
        InvariantBackendId::VerifyCore => 1,
        InvariantBackendId::LeanFfi => 2,
        InvariantBackendId::DualParity => 3,
    };
    hasher.update(&[backend_tag]);
    hasher.update(&(proof.check_kind.len() as u32).to_be_bytes());
    hasher.update(proof.check_kind.as_bytes());
    Digest32(*hasher.finalize().as_bytes())
}

impl AfirSigner {
    /// Emite um recibo AFiR ML-DSA-65 vinculado ao [`WorkerExecutionRecord`] e à sua
    /// [`FormalInvariantProofRef`], falhando fechado se a prova estiver ausente ou fora dos pinos.
    pub fn issue_invariant_bound_receipt(
        &self,
        session_id: &str,
        sequence_number: u64,
        timestamp: u64,
        nonce: [u8; 16],
        model_weights_cid: &str,
        worker_record: &WorkerExecutionRecord,
    ) -> Result<InvariantBoundAfirReceipt, InvariantReceiptError> {
        let proof = worker_record
            .formal_invariant_proof
            .as_ref()
            .ok_or(InvariantReceiptError::MissingFormalInvariantProof)?;
        validate_formal_invariant_proof_pins(proof)?;

        let worker_record_digest = *blake3::hash(&worker_record.canonical_bytes()).as_bytes();
        let inference_root = compute_invariant_inference_root(&worker_record_digest, proof);
        let receipt = self.issue_receipt(
            session_id,
            sequence_number,
            timestamp,
            nonce,
            model_weights_cid,
            Digest32(worker_record.input_digest.0),
            Digest32(worker_record.output_digest.0),
            inference_root,
        )?;

        Ok(InvariantBoundAfirReceipt {
            receipt,
            worker_record_digest,
            formal_invariant_proof: proof.clone(),
        })
    }
}

impl AfirVerifier {
    /// Verifica offline a assinatura ML-DSA-65 do recibo AFiR, os pinos compilados da
    /// [`FormalInvariantProofRef`] e a correspondência exata do `inference_root`.
    pub fn verify_invariant_bound_receipt(
        bound: &InvariantBoundAfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), InvariantReceiptError> {
        Self::verify_offline(&bound.receipt, trusted_keys)?;
        validate_formal_invariant_proof_pins(&bound.formal_invariant_proof)?;
        let expected_root = compute_invariant_inference_root(
            &bound.worker_record_digest,
            &bound.formal_invariant_proof,
        );
        if bound.receipt.inference_root != expected_root {
            return Err(InvariantReceiptError::BindingMismatch);
        }
        Ok(())
    }
}

/// Domínio canônico BLAKE3 que vincula `worker_record_digest` e [`AcalEvidenceBinding`]
/// ao `inference_root` assinado pelo recibo AFiR ML-DSA-65.
pub const AFIR_ACAL_ROOT_DOMAIN: &[u8] = b"AFIR:ACAL:ROOT:v1\0";

/// Erros fail-closed na emissão ou verificação de recibos AFiR vinculados a evidências ACAL.
#[derive(thiserror::Error, Debug)]
pub enum AcalReceiptError {
    #[error("FAIL_CLOSED: erro ao enquadrar recibo AFiR: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("FAIL_CLOSED: falha na verificação criptográfica AFiR: {0}")]
    Verification(#[from] VerificationError),
    #[error("FAIL_CLOSED: acal_digest zerado no vínculo ACAL")]
    ZeroAcalDigest,
    #[error("FAIL_CLOSED: mmr_leaf_hash zerado no vínculo ACAL")]
    ZeroMmrLeafHash,
    #[error("FAIL_CLOSED: proveniência/τ ACAL inválida: {0}")]
    InvalidProvenanceTau(String),
    #[error("FAIL_CLOSED: tau_label CONFIRMADO exige tee_quote_digest de 32 bytes não-zero")]
    MissingOrZeroTeeQuoteDigest,
    #[error(
        "FAIL_CLOSED: tee_quote_digest não corresponde ao attestation_digest em AcalProvenance::HardwareAttested"
    )]
    AttestationQuoteMismatch,
    #[error("FAIL_CLOSED: inference_root do recibo AFiR não corresponde ao binding ACAL")]
    BindingMismatch,
}

/// Vínculo criptográfico entre uma execução ACAL, seu rótulo epistêmico `τ`,
/// sua proveniência, a folha canônica do `WormGraph` MMR e eventual quote TEE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcalEvidenceBinding {
    pub acal_digest: [u8; 32],
    pub tau_label: AcalTauLabel,
    pub provenance: AcalProvenance,
    pub mmr_leaf_hash: [u8; 32],
    pub tee_quote_digest: Option<[u8; 32]>,
}

/// Recibo AFiR v2 assinado via ML-DSA-65 e vinculado criptograficamente a um
/// [`AcalEvidenceBinding`] e ao digest canônico do [`WorkerExecutionRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcalBoundAfirReceipt {
    pub receipt: AfirReceipt,
    pub worker_record_digest: [u8; 32],
    pub acal_binding: AcalEvidenceBinding,
}

/// Valida fail-closed um [`AcalEvidenceBinding`] antes de emitir ou aceitar um recibo AFiR.
pub fn validate_acal_evidence_binding(
    binding: &AcalEvidenceBinding,
) -> Result<(), AcalReceiptError> {
    if binding.acal_digest == [0u8; 32] {
        return Err(AcalReceiptError::ZeroAcalDigest);
    }
    if binding.mmr_leaf_hash == [0u8; 32] {
        return Err(AcalReceiptError::ZeroMmrLeafHash);
    }
    binding
        .provenance
        .validate_tau(binding.tau_label)
        .map_err(|err| AcalReceiptError::InvalidProvenanceTau(err.to_string()))?;

    if let Some(quote_digest) = binding.tee_quote_digest {
        if quote_digest == [0u8; 32] {
            return Err(AcalReceiptError::MissingOrZeroTeeQuoteDigest);
        }
    }

    let attestation_ref = binding
        .provenance
        .attestation_ref()
        .map_err(|err| AcalReceiptError::InvalidProvenanceTau(err.to_string()))?;

    if binding.tau_label == AcalTauLabel::Confirmado {
        let Some(quote_digest) = binding.tee_quote_digest else {
            return Err(AcalReceiptError::MissingOrZeroTeeQuoteDigest);
        };
        let Some(att_ref) = attestation_ref else {
            return Err(AcalReceiptError::InvalidProvenanceTau(
                "CONFIRMADO exige proveniência hardware_attested".into(),
            ));
        };
        if att_ref.digest != quote_digest {
            return Err(AcalReceiptError::AttestationQuoteMismatch);
        }
    } else if let (Some(att_ref), Some(quote_digest)) = (attestation_ref, binding.tee_quote_digest)
    {
        if att_ref.digest != quote_digest {
            return Err(AcalReceiptError::AttestationQuoteMismatch);
        }
    }

    Ok(())
}

/// Calcula o `inference_root` canônico (domínio `AFIR:ACAL:ROOT:v1\0`) que vincula
/// `worker_record_digest` e [`AcalEvidenceBinding`] no payload assinado por ML-DSA-65.
pub fn compute_acal_inference_root(
    worker_record_digest: &[u8; 32],
    binding: &AcalEvidenceBinding,
) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AFIR_ACAL_ROOT_DOMAIN);
    hasher.update(worker_record_digest);
    hasher.update(&binding.acal_digest);

    let tau_tag: u8 = match binding.tau_label {
        AcalTauLabel::Confirmado => 1,
        AcalTauLabel::Reportado => 2,
        AcalTauLabel::Derivado => 3,
        AcalTauLabel::Hipotese => 4,
        AcalTauLabel::NaoEncontrado => 5,
        AcalTauLabel::Indeterminado => 6,
    };
    hasher.update(&[tau_tag]);

    match &binding.provenance {
        AcalProvenance::InMemorySimulation => {
            hasher.update(&[1u8]);
        }
        AcalProvenance::HardwareAttested { attestation_digest } => {
            hasher.update(&[2u8]);
            hasher.update(&(attestation_digest.len() as u32).to_be_bytes());
            hasher.update(attestation_digest.as_bytes());
        }
        AcalProvenance::RuntimeHttpObserved => {
            hasher.update(&[3u8]);
        }
    }

    hasher.update(&binding.mmr_leaf_hash);
    match &binding.tee_quote_digest {
        Some(quote_digest) => {
            hasher.update(&[1u8]);
            hasher.update(quote_digest);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }

    Digest32(*hasher.finalize().as_bytes())
}

impl AfirSigner {
    /// Emite um recibo AFiR ML-DSA-65 vinculado ao [`WorkerExecutionRecord`] e ao
    /// [`AcalEvidenceBinding`], falhando fechado se o binding violar disciplina `τ` ou TEE.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_acal_bound_receipt(
        &self,
        session_id: &str,
        sequence_number: u64,
        timestamp: u64,
        nonce: [u8; 16],
        model_weights_cid: &str,
        worker_record: &WorkerExecutionRecord,
        acal_binding: &AcalEvidenceBinding,
    ) -> Result<AcalBoundAfirReceipt, AcalReceiptError> {
        validate_acal_evidence_binding(acal_binding)?;

        let worker_record_digest = *blake3::hash(&worker_record.canonical_bytes()).as_bytes();
        let inference_root = compute_acal_inference_root(&worker_record_digest, acal_binding);
        let receipt = self.issue_receipt(
            session_id,
            sequence_number,
            timestamp,
            nonce,
            model_weights_cid,
            Digest32(worker_record.input_digest.0),
            Digest32(worker_record.output_digest.0),
            inference_root,
        )?;

        Ok(AcalBoundAfirReceipt {
            receipt,
            worker_record_digest,
            acal_binding: acal_binding.clone(),
        })
    }
}

impl AfirVerifier {
    /// Verifica offline a assinatura ML-DSA-65 do recibo AFiR, a validade fail-closed do
    /// [`AcalEvidenceBinding`] e a correspondência exata do `inference_root`.
    pub fn verify_acal_bound_receipt(
        bound: &AcalBoundAfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), AcalReceiptError> {
        Self::verify_offline(&bound.receipt, trusted_keys)?;
        validate_acal_evidence_binding(&bound.acal_binding)?;
        let expected_root =
            compute_acal_inference_root(&bound.worker_record_digest, &bound.acal_binding);
        if bound.receipt.inference_root != expected_root {
            return Err(AcalReceiptError::BindingMismatch);
        }
        Ok(())
    }
}

/// Domínio canônico BLAKE3 que vincula `worker_record_digest`, `artifact_hash`,
/// `formal_proof` (Seam S2) e `epistemic_state` derivado (Seam S4 / `AACA-I9`)
/// ao `inference_root` assinado pelo recibo AFiR ML-DSA-65.
pub const AFIR_AACA_ROOT_DOMAIN: &[u8] = b"AFIR:AACA:ROOT:v1\0";

/// Estado epistêmico derivado exclusivamente de artefatos verificados (Seam S4 / `AACA-I9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AacaEpistemicState {
    Hypothesis,
    EmpiricallyTested,
    CalibratedUnderShift,
    FormallyVerified,
    ProductionContained,
}

impl AacaEpistemicState {
    /// Retorna `true` quando o estado epistêmico exige prova formal verificada (Seam S2/S4).
    #[must_use]
    pub const fn requires_formal_proof(self) -> bool {
        matches!(self, Self::FormallyVerified | Self::ProductionContained)
    }
}

/// Referência canônica de prova formal verificada (Seam S2) vinculada a `artifact_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AacaFormalProofRef {
    pub property_id: String,
    pub assumptions_digest: [u8; 32],
    pub artifact_hash: [u8; 32],
    pub proof_digest: [u8; 32],
    pub contains_sorry: bool,
}

/// Vínculo criptográfico AACA (Seam S2 + Seam S4 / `AACA-I9`) entre o artefato
/// avaliado, o estado epistêmico derivado e a prova formal correspondente.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AacaEvidenceBinding {
    pub artifact_hash: [u8; 32],
    pub epistemic_state: AacaEpistemicState,
    pub formal_proof: Option<AacaFormalProofRef>,
}

/// Recibo AFiR v2 assinado via ML-DSA-65 e vinculado criptograficamente a um
/// [`AacaEvidenceBinding`] e ao digest canônico do [`WorkerExecutionRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AacaBoundAfirReceipt {
    pub receipt: AfirReceipt,
    pub worker_record_digest: [u8; 32],
    pub aaca_binding: AacaEvidenceBinding,
}

/// Erros fail-closed na emissão ou verificação de recibos AFiR vinculados a evidências AACA.
#[derive(thiserror::Error, Debug)]
pub enum AacaReceiptError {
    #[error("FAIL_CLOSED: erro ao enquadrar recibo AFiR: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("FAIL_CLOSED: falha na verificação criptográfica AFiR: {0}")]
    Verification(#[from] VerificationError),
    #[error("FAIL_CLOSED: artifact_hash zerado no vínculo AACA")]
    ZeroArtifactHash,
    #[error("FAIL_CLOSED: property_id vazio na prova formal AACA (Seam S2)")]
    EmptyPropertyId,
    #[error(
        "FAIL_CLOSED: property_id não-canônico na prova formal AACA (Seam S2): espaços nas bordas em '{property_id}'"
    )]
    NonCanonicalPropertyId { property_id: String },
    #[error("FAIL_CLOSED: assumptions_digest zerado na prova formal AACA (Seam S2)")]
    ZeroAssumptionsDigest,
    #[error("FAIL_CLOSED: proof_digest zerado na prova formal AACA (Seam S2)")]
    ZeroProofDigest,
    #[error(
        "FAIL_CLOSED: estado epistêmico FORMALLY_VERIFIED/PRODUCTION_CONTAINED exige formal_proof verificado (Seam S4 / AACA-I9)"
    )]
    MissingFormalProofForFormallyVerified,
    #[error(
        "FAIL_CLOSED: artifact_hash da prova formal diverge do artifact_hash do vínculo AACA (esperado {expected}, obtido {actual})"
    )]
    FormalProofArtifactHashMismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: prova formal '{property_id}' contaminada por sorry (Seam S2 / AACA-I9)")]
    TaintedFormalProofSorry { property_id: String },
    #[error("FAIL_CLOSED: inference_root do recibo AFiR não corresponde ao binding AACA")]
    BindingMismatch,
}

/// Valida fail-closed um [`AacaEvidenceBinding`] antes de emitir ou aceitar um recibo AFiR.
pub fn validate_aaca_evidence_binding(
    binding: &AacaEvidenceBinding,
) -> Result<(), AacaReceiptError> {
    if binding.artifact_hash == [0u8; 32] {
        return Err(AacaReceiptError::ZeroArtifactHash);
    }

    match &binding.formal_proof {
        Some(proof) => {
            if proof.property_id.is_empty() {
                return Err(AacaReceiptError::EmptyPropertyId);
            }
            if proof.property_id != proof.property_id.trim() {
                return Err(AacaReceiptError::NonCanonicalPropertyId {
                    property_id: proof.property_id.clone(),
                });
            }
            if proof.assumptions_digest == [0u8; 32] {
                return Err(AacaReceiptError::ZeroAssumptionsDigest);
            }
            if proof.proof_digest == [0u8; 32] {
                return Err(AacaReceiptError::ZeroProofDigest);
            }
            if proof.contains_sorry {
                return Err(AacaReceiptError::TaintedFormalProofSorry {
                    property_id: proof.property_id.clone(),
                });
            }
            if proof.artifact_hash != binding.artifact_hash {
                return Err(AacaReceiptError::FormalProofArtifactHashMismatch {
                    expected: hex::encode(binding.artifact_hash),
                    actual: hex::encode(proof.artifact_hash),
                });
            }
        }
        None if binding.epistemic_state.requires_formal_proof() => {
            return Err(AacaReceiptError::MissingFormalProofForFormallyVerified);
        }
        None => {}
    }

    Ok(())
}

/// Calcula o `inference_root` canônico (domínio `AFIR:AACA:ROOT:v1\0`) que vincula
/// `worker_record_digest` e [`AacaEvidenceBinding`] no payload assinado por ML-DSA-65.
pub fn compute_aaca_inference_root(
    worker_record_digest: &[u8; 32],
    binding: &AacaEvidenceBinding,
) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AFIR_AACA_ROOT_DOMAIN);
    hasher.update(worker_record_digest);
    hasher.update(&binding.artifact_hash);

    let state_tag: u8 = match binding.epistemic_state {
        AacaEpistemicState::Hypothesis => 1,
        AacaEpistemicState::EmpiricallyTested => 2,
        AacaEpistemicState::CalibratedUnderShift => 3,
        AacaEpistemicState::FormallyVerified => 4,
        AacaEpistemicState::ProductionContained => 5,
    };
    hasher.update(&[state_tag]);

    match &binding.formal_proof {
        Some(proof) => {
            hasher.update(&[1u8]);
            hasher.update(&(proof.property_id.len() as u32).to_be_bytes());
            hasher.update(proof.property_id.as_bytes());
            hasher.update(&proof.assumptions_digest);
            hasher.update(&proof.artifact_hash);
            hasher.update(&proof.proof_digest);
            hasher.update(&[u8::from(proof.contains_sorry)]);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }

    Digest32(*hasher.finalize().as_bytes())
}

impl AfirSigner {
    /// Emite um recibo AFiR ML-DSA-65 vinculado ao [`WorkerExecutionRecord`] e ao
    /// [`AacaEvidenceBinding`], falhando fechado se violar Seam S2 ou Seam S4 (`AACA-I9`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_aaca_bound_receipt(
        &self,
        session_id: &str,
        sequence_number: u64,
        timestamp: u64,
        nonce: [u8; 16],
        model_weights_cid: &str,
        worker_record: &WorkerExecutionRecord,
        aaca_binding: &AacaEvidenceBinding,
    ) -> Result<AacaBoundAfirReceipt, AacaReceiptError> {
        validate_aaca_evidence_binding(aaca_binding)?;

        let worker_record_digest = *blake3::hash(&worker_record.canonical_bytes()).as_bytes();
        let inference_root = compute_aaca_inference_root(&worker_record_digest, aaca_binding);
        let receipt = self.issue_receipt(
            session_id,
            sequence_number,
            timestamp,
            nonce,
            model_weights_cid,
            Digest32(worker_record.input_digest.0),
            Digest32(worker_record.output_digest.0),
            inference_root,
        )?;

        Ok(AacaBoundAfirReceipt {
            receipt,
            worker_record_digest,
            aaca_binding: aaca_binding.clone(),
        })
    }
}

impl AfirVerifier {
    /// Verifica offline a assinatura ML-DSA-65 do recibo AFiR, a validade fail-closed do
    /// [`AacaEvidenceBinding`] e a correspondência exata do `inference_root`.
    pub fn verify_aaca_bound_receipt(
        bound: &AacaBoundAfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), AacaReceiptError> {
        Self::verify_offline(&bound.receipt, trusted_keys)?;
        validate_aaca_evidence_binding(&bound.aaca_binding)?;
        let expected_root =
            compute_aaca_inference_root(&bound.worker_record_digest, &bound.aaca_binding);
        if bound.receipt.inference_root != expected_root {
            return Err(AacaReceiptError::BindingMismatch);
        }
        Ok(())
    }
}
