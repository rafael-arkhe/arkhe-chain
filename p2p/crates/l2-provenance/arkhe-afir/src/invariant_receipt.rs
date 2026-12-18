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

/// Domínio canônico BLAKE3 para o resumo estrutural de [`AcalEvidenceBinding`].
pub const AFIR_ACAL_BINDING_DOMAIN: &[u8] = b"AFIR:ACAL:BINDING:v1\0";

/// Domínio canônico BLAKE3 v2 que vincula `worker_record_digest`, `FormalInvariantProofRef`
/// e [`AcalEvidenceBinding`] ao `inference_root` assinado pelo recibo AFiR ML-DSA-65.
pub const AFIR_INVARIANT_ACAL_ROOT_DOMAIN: &[u8] = b"AFIR:INVARIANT:ACAL:ROOT:v2\0";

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
    #[error("FAIL_CLOSED: vínculo de evidência ACAL inválido: {0}")]
    InvalidAcalBinding(String),
}

/// Vínculo criptográfico de uma execução ACAL (ablação/calibração, rótulo `τ`,
/// proveniência e folha canônica MMR) a um recibo AFiR ML-DSA-65.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalEvidenceBinding {
    /// Digest canônico BLAKE3 (32 bytes) da observação/ablação ACAL.
    pub acal_observation_digest: [u8; 32],
    /// Digest canônico (32 bytes) da folha `KIND_ACAL_OBSERVATION` no WormGraph MMR.
    pub mmr_leaf_digest: [u8; 32],
    /// Rótulo epistemológico `τ` (`CONFIRMADO`, `DERIVADO`, `HIPÓTESE`, `REPORTADO`, `NÃO ENCONTRADO`).
    pub tau_status: String,
    /// Proveniência declarada (`in_memory_simulation` ou `hardware_attested`).
    pub provenance: String,
    /// Digest de atestação TEE/hardware (32 bytes não-zero; obrigatório para `hardware_attested` e `CONFIRMADO`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_attestation_digest: Option<[u8; 32]>,
}

impl AcalEvidenceBinding {
    /// Valida fail-closed os digests e a disciplina epistemológica `τ` deste vínculo ACAL.
    pub fn validate(&self) -> Result<(), InvariantReceiptError> {
        if self.acal_observation_digest == [0u8; 32] {
            return Err(InvariantReceiptError::InvalidAcalBinding(
                "acal_observation_digest não pode ser zero".into(),
            ));
        }
        if self.mmr_leaf_digest == [0u8; 32] {
            return Err(InvariantReceiptError::InvalidAcalBinding(
                "mmr_leaf_digest não pode ser zero".into(),
            ));
        }
        let valid_tau = matches!(
            self.tau_status.as_str(),
            "CONFIRMADO" | "REPORTADO" | "DERIVADO" | "HIPÓTESE" | "NÃO ENCONTRADO"
        );
        if !valid_tau {
            return Err(InvariantReceiptError::InvalidAcalBinding(format!(
                "tau_status ACAL desconhecido: '{}'",
                self.tau_status
            )));
        }
        match self.provenance.as_str() {
            "in_memory_simulation" => {
                if !matches!(self.tau_status.as_str(), "DERIVADO" | "HIPÓTESE") {
                    return Err(InvariantReceiptError::InvalidAcalBinding(format!(
                        "proveniência in_memory_simulation não permite tau_status '{}'",
                        self.tau_status
                    )));
                }
            }
            "hardware_attested" => match self.hardware_attestation_digest {
                Some(digest) if digest != [0u8; 32] => {}
                _ => {
                    return Err(InvariantReceiptError::InvalidAcalBinding(
                        "proveniência hardware_attested exige hardware_attestation_digest não-zero"
                            .into(),
                    ));
                }
            },
            other => {
                return Err(InvariantReceiptError::InvalidAcalBinding(format!(
                    "proveniência ACAL desconhecida: '{other}'"
                )));
            }
        }
        Ok(())
    }

    /// Calcula o digest canônico BLAKE3 separado por domínio deste vínculo ACAL.
    pub fn digest(&self) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(AFIR_ACAL_BINDING_DOMAIN);
        hasher.update(&self.acal_observation_digest);
        hasher.update(&self.mmr_leaf_digest);
        hasher.update(&(self.tau_status.len() as u32).to_be_bytes());
        hasher.update(self.tau_status.as_bytes());
        hasher.update(&(self.provenance.len() as u32).to_be_bytes());
        hasher.update(self.provenance.as_bytes());
        match self.hardware_attestation_digest {
            Some(hw) => {
                hasher.update(&[1]);
                hasher.update(&hw);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        Digest32(*hasher.finalize().as_bytes())
    }
}

/// Recibo AFiR v2 assinado via ML-DSA-65 e vinculado criptograficamente a uma
/// [`FormalInvariantProofRef`], ao digest canônico do [`WorkerExecutionRecord`]
/// e, opcionalmente, a um [`AcalEvidenceBinding`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantBoundAfirReceipt {
    pub receipt: AfirReceipt,
    pub worker_record_digest: [u8; 32],
    pub formal_invariant_proof: FormalInvariantProofRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_binding: Option<AcalEvidenceBinding>,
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

/// Calcula o `inference_root` canônico v2 que vincula `worker_record_digest`,
/// [`FormalInvariantProofRef`] e [`AcalEvidenceBinding`] sob o domínio
/// [`AFIR_INVARIANT_ACAL_ROOT_DOMAIN`].
pub fn compute_invariant_acal_inference_root(
    worker_record_digest: &[u8; 32],
    proof: &FormalInvariantProofRef,
    acal_binding: &AcalEvidenceBinding,
) -> Digest32 {
    let base_root = compute_invariant_inference_root(worker_record_digest, proof);
    let acal_digest = acal_binding.digest();
    let mut hasher = blake3::Hasher::new();
    hasher.update(AFIR_INVARIANT_ACAL_ROOT_DOMAIN);
    hasher.update(&base_root.0);
    hasher.update(&acal_digest.0);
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
            acal_binding: None,
        })
    }

    /// Emite um recibo AFiR ML-DSA-65 vinculado ao [`WorkerExecutionRecord`], à sua
    /// [`FormalInvariantProofRef`] e ao [`AcalEvidenceBinding`] (ablação/calibração,
    /// rótulo `τ`, proveniência e folha canônica MMR), falhando fechado se qualquer
    /// invariante ou disciplina `τ` for violada.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_invariant_acal_bound_receipt(
        &self,
        session_id: &str,
        sequence_number: u64,
        timestamp: u64,
        nonce: [u8; 16],
        model_weights_cid: &str,
        worker_record: &WorkerExecutionRecord,
        acal_binding: &AcalEvidenceBinding,
    ) -> Result<InvariantBoundAfirReceipt, InvariantReceiptError> {
        let proof = worker_record
            .formal_invariant_proof
            .as_ref()
            .ok_or(InvariantReceiptError::MissingFormalInvariantProof)?;
        validate_formal_invariant_proof_pins(proof)?;
        acal_binding.validate()?;

        let worker_record_digest = *blake3::hash(&worker_record.canonical_bytes()).as_bytes();
        let inference_root =
            compute_invariant_acal_inference_root(&worker_record_digest, proof, acal_binding);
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
            acal_binding: Some(acal_binding.clone()),
        })
    }
}

impl AfirVerifier {
    /// Verifica offline a assinatura ML-DSA-65 do recibo AFiR, os pinos compilados da
    /// [`FormalInvariantProofRef`], o [`AcalEvidenceBinding`] (quando presente) e a
    /// correspondência exata do `inference_root`.
    pub fn verify_invariant_bound_receipt(
        bound: &InvariantBoundAfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), InvariantReceiptError> {
        Self::verify_offline(&bound.receipt, trusted_keys)?;
        validate_formal_invariant_proof_pins(&bound.formal_invariant_proof)?;
        let expected_root = match bound.acal_binding.as_ref() {
            Some(acal) => {
                acal.validate()?;
                compute_invariant_acal_inference_root(
                    &bound.worker_record_digest,
                    &bound.formal_invariant_proof,
                    acal,
                )
            }
            None => compute_invariant_inference_root(
                &bound.worker_record_digest,
                &bound.formal_invariant_proof,
            ),
        };
        if bound.receipt.inference_root != expected_root {
            return Err(InvariantReceiptError::BindingMismatch);
        }
        Ok(())
    }
}
