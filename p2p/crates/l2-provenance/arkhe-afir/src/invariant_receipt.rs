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
