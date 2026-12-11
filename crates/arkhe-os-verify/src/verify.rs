use crate::gates::{gate_hash, gate_inclusion, gate_sanitization, gate_signature};
use arkhe_os_core::types::GateResult;

pub struct VerificationEvidence<'a> {
    pub artifact: &'a [u8],
    pub expected_blake3: &'a [u8; 32],
    pub verifying_key: &'a [u8; 32],
    pub signature: &'a [u8; 64],
    pub leaf_index: u64,
    pub siblings: &'a [[u8; 32]],
    pub root: &'a [u8; 32],
}

/// Artifact bytes alone are not a verification. Signature and inclusion stay closed.
pub fn verify_4_gates(data: &[u8]) -> GateResult {
    if let GateResult::Fail(err) = gate_sanitization(data) {
        return GateResult::Fail(err);
    }
    GateResult::Fail("Assinatura Ed25519 e prova de inclusão são obrigatórias".into())
}

pub fn verify_with_evidence(evidence: VerificationEvidence<'_>) -> GateResult {
    if let GateResult::Fail(err) = gate_sanitization(evidence.artifact) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_hash(evidence.artifact, evidence.expected_blake3) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_signature(
        evidence.artifact,
        evidence.verifying_key,
        evidence.signature,
    ) {
        return GateResult::Fail(err);
    }
    gate_inclusion(
        evidence.artifact,
        evidence.leaf_index,
        evidence.siblings,
        evidence.root,
    )
}
