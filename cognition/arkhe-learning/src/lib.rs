#![forbid(unsafe_code)]

pub mod dream_rsi;
pub mod shadow_eval;

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceReader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub evaluation_ref: Digest32,
    pub rollback_ref: Digest32,
}

pub(crate) fn proposal_digest(p: &Proposal) -> Digest32 {
    let mut b = Vec::with_capacity(128);
    b.extend_from_slice(&p.baseline_ref.0);
    b.extend_from_slice(&p.candidate_ref.0);
    b.extend_from_slice(&p.evaluation_ref.0);
    b.extend_from_slice(&p.rollback_ref.0);
    Digest32::blake3(b"AKG:LEARNING:PROPOSAL:v0\0", &b)
}

fn validate_proposal_structure(p: &Proposal) -> Result<(), &'static str> {
    if p.baseline_ref == Digest32::ZERO {
        return Err("baseline_ref must be non-zero");
    }
    if p.candidate_ref == Digest32::ZERO {
        return Err("candidate_ref must be non-zero");
    }
    if p.evaluation_ref == Digest32::ZERO {
        return Err("evaluation_ref must be non-zero");
    }
    if p.rollback_ref == Digest32::ZERO {
        return Err("rollback_ref must be non-zero");
    }
    if p.baseline_ref == p.candidate_ref {
        return Err("candidate_ref must differ from baseline_ref");
    }
    Ok(())
}

/// Validates a `Proposal` against an immutable `EvidenceReader` snapshot, requiring
/// both `evaluation_ref` and `rollback_ref` to be present in the snapshot before emitting
/// a `WorkerExecutionRecord` for `ContainmentGate` review.
pub fn try_propose(
    p: Proposal,
    evidence: &EvidenceReader,
) -> Result<WorkerExecutionRecord, &'static str> {
    validate_proposal_structure(&p)?;
    if evidence.get(p.evaluation_ref).is_none() {
        return Err("evaluation_ref missing from EvidenceReader snapshot");
    }
    if evidence.get(p.rollback_ref).is_none() {
        return Err("rollback_ref missing from EvidenceReader snapshot");
    }
    Ok(propose(p))
}

/// Emits a `WorkerExecutionRecord` proposal for containment review.
/// Rejects malformed proposals (zero digests or identical baseline/candidate) fail-closed.
pub fn propose(p: Proposal) -> WorkerExecutionRecord {
    if let Err(reason) = validate_proposal_structure(&p) {
        let mut preimage = proposal_digest(&p).0.to_vec();
        preimage.extend_from_slice(reason.as_bytes());
        let out = Digest32::blake3(b"AKG:LEARNING:PROPOSAL-REJECTED:v1\0", &preimage);
        return WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-learning".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest: p.baseline_ref,
            output_digest: out,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: Some(format!("rejected malformed proposal: {reason}")),
            execution_id: format!("learn:{}", out.to_hex()),
        };
    }

    let out = proposal_digest(&p);
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: p.baseline_ref,
        output_digest: out,
        evidence_refs: vec![p.evaluation_ref, p.rollback_ref],
        confidence_bps: None,
        uncertainty_note: Some("proposal only; requires containment review and shadow run".into()),
        execution_id: format!("learn:{}", out.to_hex()),
    }
}
