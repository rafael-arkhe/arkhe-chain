//! Verificação criptográfica offline pura para recibos governados, contestações,
//! correções, resoluções e checkpoints de MMR.
//!
//! Este módulo não acessa banco SQLite operacional nem estado mutável do runtime.

use crate::governed_execution::{
    ContestationRecord, CorrectionRecord, ExecutionReceipt, MmrCheckpoint, ReceiptOutcome,
    ResolutionOutcome, ResolutionRecord,
};
use arkhe_governance::policy_bundle::TrustStore;
use arkhe_verify_core::rbb::mmr::{self, Proof};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineVerifyError {
    InvalidCheckpointSchema(String),
    UnknownCheckpointKey(String),
    InvalidCheckpointSignature,
    InvalidReceiptSchema(String),
    UnknownReceiptKey(String),
    InvalidReceiptSignature,
    InvalidContestationSchema(String),
    UnknownContesterKey(String),
    InvalidContestationSignature,
    ContestationBindingMismatch(&'static str),
    InvalidCorrectionSchema(String),
    UnknownCorrectorKey(String),
    InvalidCorrectionSignature,
    CorrectionBindingMismatch(&'static str),
    InvalidResolutionSchema(String),
    UnknownResolverKey(String),
    InvalidResolutionSignature,
    ResolutionBindingMismatch(&'static str),
    ConflictingAuthority(&'static str),
    CausalOrderViolation,
    ReceiptNotInMmr,
    ContestationNotInMmr,
    CorrectionNotInMmr,
    ResolutionNotInMmr,
    ActivationNotInMmr,
    ActivationDigestMismatch,
}

/// Independent offline verification of a receipt, its MMR inclusion proof,
/// optional activation event proof, and signed MMR checkpoint. Requires zero
/// access to the operational SQLite database or kernel runtime.
pub fn verify_offline_bundle(
    receipt: &ExecutionReceipt,
    receipt_proof: &Proof,
    activation_proof: Option<([u8; 32], &Proof)>,
    checkpoint: &MmrCheckpoint,
    receipt_trust: &TrustStore,
    checkpoint_trust: &TrustStore,
) -> Result<(), OfflineVerifyError> {
    let root = checkpoint.verify(checkpoint_trust)?;
    receipt.verify(receipt_trust)?;

    let receipt_leaf = receipt.leaf_hash();
    mmr::verify(&receipt_leaf, receipt_proof, checkpoint.leaf_count, &root)
        .map_err(|_| OfflineVerifyError::ReceiptNotInMmr)?;

    if let Some((act_leaf, act_proof)) = activation_proof {
        let expected = format!("blake3:{}", hex::encode(act_leaf));
        if receipt.activation_event_digest.as_deref() != Some(expected.as_str()) {
            return Err(OfflineVerifyError::ActivationDigestMismatch);
        }
        mmr::verify(&act_leaf, act_proof, checkpoint.leaf_count, &root)
            .map_err(|_| OfflineVerifyError::ActivationNotInMmr)?;
    }

    Ok(())
}

/// Independent offline verification proving that both the untouched original
/// [`ExecutionReceipt`] and the appended [`ContestationRecord`] are validly
/// signed, bound across `(receipt_digest, policy_digest, activation_event_digest)`,
/// and included in the same posterior [`MmrCheckpoint`].
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_contestation_bundle(
    original_receipt: &ExecutionReceipt,
    original_receipt_proof: &Proof,
    contestation: &ContestationRecord,
    contestation_proof: &Proof,
    checkpoint: &MmrCheckpoint,
    receipt_trust: &TrustStore,
    contester_trust: &TrustStore,
    checkpoint_trust: &TrustStore,
) -> Result<(), OfflineVerifyError> {
    let root = checkpoint.verify(checkpoint_trust)?;
    original_receipt.verify(receipt_trust)?;
    contestation.verify(contester_trust)?;

    let receipt_leaf = original_receipt.leaf_hash();
    let expected_receipt_digest = format!("blake3:{}", hex::encode(receipt_leaf));
    if contestation.receipt_digest != expected_receipt_digest {
        return Err(OfflineVerifyError::ContestationBindingMismatch(
            "receipt_digest",
        ));
    }
    if original_receipt.active_candidate_digest.as_deref()
        != Some(contestation.policy_digest.as_str())
    {
        return Err(OfflineVerifyError::ContestationBindingMismatch(
            "policy_digest",
        ));
    }
    if original_receipt.activation_event_digest.as_deref()
        != Some(contestation.activation_event_digest.as_str())
    {
        return Err(OfflineVerifyError::ContestationBindingMismatch(
            "activation_event_digest",
        ));
    }

    mmr::verify(
        &receipt_leaf,
        original_receipt_proof,
        checkpoint.leaf_count,
        &root,
    )
    .map_err(|_| OfflineVerifyError::ReceiptNotInMmr)?;

    let contestation_leaf = contestation.leaf_hash();
    mmr::verify(
        &contestation_leaf,
        contestation_proof,
        checkpoint.leaf_count,
        &root,
    )
    .map_err(|_| OfflineVerifyError::ContestationNotInMmr)?;

    Ok(())
}

/// Independent offline verification for C2: proves that the untouched original
/// receipt, the active [`ContestationRecord`], and the resulting `ContestedBlocked`
/// refusal receipt are all validly signed, cross-linked by exact digests, and
/// included in the same posterior [`MmrCheckpoint`].
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_contestation_block_bundle(
    original_receipt: &ExecutionReceipt,
    original_receipt_proof: &Proof,
    contestation: &ContestationRecord,
    contestation_proof: &Proof,
    blocked_receipt: &ExecutionReceipt,
    blocked_receipt_proof: &Proof,
    checkpoint: &MmrCheckpoint,
    receipt_trust: &TrustStore,
    contester_trust: &TrustStore,
    checkpoint_trust: &TrustStore,
) -> Result<(), OfflineVerifyError> {
    verify_offline_contestation_bundle(
        original_receipt,
        original_receipt_proof,
        contestation,
        contestation_proof,
        checkpoint,
        receipt_trust,
        contester_trust,
        checkpoint_trust,
    )?;

    let root = checkpoint.verify(checkpoint_trust)?;
    blocked_receipt.verify(receipt_trust)?;

    match &blocked_receipt.outcome {
        ReceiptOutcome::ContestedBlocked {
            contested_receipt_digest,
            contestation_digest,
            ..
        } => {
            if *contested_receipt_digest != original_receipt.leaf_digest_str() {
                return Err(OfflineVerifyError::ContestationBindingMismatch(
                    "contested_receipt_digest",
                ));
            }
            if *contestation_digest != contestation.leaf_digest_str() {
                return Err(OfflineVerifyError::ContestationBindingMismatch(
                    "contestation_digest",
                ));
            }
        }
        _ => {
            return Err(OfflineVerifyError::ContestationBindingMismatch(
                "expected ContestedBlocked receipt outcome",
            ));
        }
    }

    let blocked_leaf = blocked_receipt.leaf_hash();
    mmr::verify(
        &blocked_leaf,
        blocked_receipt_proof,
        checkpoint.leaf_count,
        &root,
    )
    .map_err(|_| OfflineVerifyError::ReceiptNotInMmr)?;

    Ok(())
}

/// Independent offline verification for C3/C4: validates signatures,
/// supersession chain bindings (`ExecutionReceipt -> ContestationRecord -> CorrectionRecord`),
/// and MMR inclusion proofs of all three records against the same posterior
/// [`MmrCheckpoint`], with zero access to operational storage.
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_correction_bundle(
    original_receipt: &ExecutionReceipt,
    original_receipt_proof: &Proof,
    contestation: &ContestationRecord,
    contestation_proof: &Proof,
    correction: &CorrectionRecord,
    correction_proof: &Proof,
    checkpoint: &MmrCheckpoint,
    receipt_trust: &TrustStore,
    contester_trust: &TrustStore,
    corrector_trust: &TrustStore,
    checkpoint_trust: &TrustStore,
) -> Result<(), OfflineVerifyError> {
    verify_offline_contestation_bundle(
        original_receipt,
        original_receipt_proof,
        contestation,
        contestation_proof,
        checkpoint,
        receipt_trust,
        contester_trust,
        checkpoint_trust,
    )?;

    let root = checkpoint.verify(checkpoint_trust)?;
    correction.verify(corrector_trust)?;

    if correction.contestation_digest != contestation.leaf_digest_str() {
        return Err(OfflineVerifyError::CorrectionBindingMismatch(
            "contestation_digest",
        ));
    }
    if correction.superseded_receipt_digest != original_receipt.leaf_digest_str() {
        return Err(OfflineVerifyError::CorrectionBindingMismatch(
            "superseded_receipt_digest",
        ));
    }
    if original_receipt.active_candidate_digest.as_deref()
        != Some(correction.policy_digest.as_str())
    {
        return Err(OfflineVerifyError::CorrectionBindingMismatch(
            "policy_digest",
        ));
    }

    let correction_leaf = correction.leaf_hash();
    mmr::verify(
        &correction_leaf,
        correction_proof,
        checkpoint.leaf_count,
        &root,
    )
    .map_err(|_| OfflineVerifyError::CorrectionNotInMmr)?;

    Ok(())
}

/// Independent offline verification for C5/C6: validates signatures, chained
/// digests, **strict causal MMR leaf-index ordering**
/// (`receipt < contestation [< correction] < resolution`), and MMR inclusion
/// proofs of the dispute lifecycle against the same authenticated
/// [`MmrCheckpoint`], with zero access to operational storage.
///
/// Scope note (OVB): this bundle proves the lifecycle and resolution of the
/// specific dispute presented; proving global absence of *other* active
/// contestations on a target requires additional evidence covering the active
/// contestation set at that checkpoint.
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_resolution_bundle(
    original_receipt: &ExecutionReceipt,
    original_receipt_proof: &Proof,
    contestation: &ContestationRecord,
    contestation_proof: &Proof,
    correction: Option<(&CorrectionRecord, &Proof)>,
    resolution: &ResolutionRecord,
    resolution_proof: &Proof,
    checkpoint: &MmrCheckpoint,
    receipt_trust: &TrustStore,
    contester_trust: &TrustStore,
    corrector_trust: &TrustStore,
    resolver_trust: &TrustStore,
    checkpoint_trust: &TrustStore,
) -> Result<(), OfflineVerifyError> {
    let root = checkpoint.verify(checkpoint_trust)?;

    if original_receipt_proof.leaf_index >= contestation_proof.leaf_index {
        return Err(OfflineVerifyError::CausalOrderViolation);
    }

    match (resolution.outcome, correction) {
        (ResolutionOutcome::ResolvedWithSupersession, None) => {
            return Err(OfflineVerifyError::ResolutionBindingMismatch(
                "correction_required_for_supersession",
            ));
        }
        (_, Some((corr, corr_proof))) => {
            if contestation_proof.leaf_index >= corr_proof.leaf_index
                || corr_proof.leaf_index >= resolution_proof.leaf_index
            {
                return Err(OfflineVerifyError::CausalOrderViolation);
            }
            verify_offline_correction_bundle(
                original_receipt,
                original_receipt_proof,
                contestation,
                contestation_proof,
                corr,
                corr_proof,
                checkpoint,
                receipt_trust,
                contester_trust,
                corrector_trust,
                checkpoint_trust,
            )?;
            if resolution.correction_digest.as_deref() != Some(corr.leaf_digest_str().as_str()) {
                return Err(OfflineVerifyError::ResolutionBindingMismatch(
                    "correction_digest",
                ));
            }
        }
        (_, None) => {
            if resolution.correction_digest.is_some() {
                return Err(OfflineVerifyError::ResolutionBindingMismatch(
                    "missing_correction_evidence",
                ));
            }
            if contestation_proof.leaf_index >= resolution_proof.leaf_index {
                return Err(OfflineVerifyError::CausalOrderViolation);
            }
            verify_offline_contestation_bundle(
                original_receipt,
                original_receipt_proof,
                contestation,
                contestation_proof,
                checkpoint,
                receipt_trust,
                contester_trust,
                checkpoint_trust,
            )?;
        }
    }

    resolution.verify(resolver_trust)?;

    // Enforce effective authority separation offline (both key_id and raw Ed25519 key bytes).
    let resolver_pub = resolver_trust
        .get(&resolution.resolver_key_id)
        .ok_or_else(|| OfflineVerifyError::UnknownResolverKey(resolution.resolver_key_id.clone()))?
        .to_bytes();
    if resolution.resolver_key_id == contestation.contester_key_id {
        return Err(OfflineVerifyError::ConflictingAuthority(
            "resolver_key_id_matches_contester",
        ));
    }
    if let Some(contester_key) = contester_trust.get(&contestation.contester_key_id) {
        if contester_key.to_bytes() == resolver_pub {
            return Err(OfflineVerifyError::ConflictingAuthority(
                "resolver_pubkey_matches_contester",
            ));
        }
    }
    if let Some((corr, _)) = correction {
        if resolution.resolver_key_id == corr.corrector_key_id {
            return Err(OfflineVerifyError::ConflictingAuthority(
                "resolver_key_id_matches_corrector",
            ));
        }
        if let Some(corrector_key) = corrector_trust.get(&corr.corrector_key_id) {
            if corrector_key.to_bytes() == resolver_pub {
                return Err(OfflineVerifyError::ConflictingAuthority(
                    "resolver_pubkey_matches_corrector",
                ));
            }
        }
    }

    if resolution.contestation_digest != contestation.leaf_digest_str() {
        return Err(OfflineVerifyError::ResolutionBindingMismatch(
            "contestation_digest",
        ));
    }
    if resolution.receipt_digest != original_receipt.leaf_digest_str() {
        return Err(OfflineVerifyError::ResolutionBindingMismatch(
            "receipt_digest",
        ));
    }
    if original_receipt.active_candidate_digest.as_deref()
        != Some(resolution.policy_digest.as_str())
    {
        return Err(OfflineVerifyError::ResolutionBindingMismatch(
            "policy_digest",
        ));
    }

    let resolution_leaf = resolution.leaf_hash();
    mmr::verify(
        &resolution_leaf,
        resolution_proof,
        checkpoint.leaf_count,
        &root,
    )
    .map_err(|_| OfflineVerifyError::ResolutionNotInMmr)?;

    Ok(())
}

/// Parse a `blake3:<64hex>` string into 32 raw bytes.
pub fn parse_blake3_digest(value: &str) -> Option<[u8; 32]> {
    let hex_str = value.strip_prefix("blake3:")?;
    decode_hash32(hex_str)
}

pub(crate) fn decode_hash32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

pub(crate) fn decode_sig64(hex_str: &str) -> Option<[u8; 64]> {
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}
