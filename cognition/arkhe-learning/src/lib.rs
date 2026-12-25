#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};

pub mod causal_meta;
pub mod dream_rsi;

pub use causal_meta::{
    detect_negative_transfer, evaluate_meta_learning_ood_gates, CausalMechanismSignature,
    CausalTaskEmbedding, DistributionDistance, EvidenceItem, MetaLearningGateConfig,
    MetaLearningGateError, MetaLearningGateOutcome, NegativeTransferCause, NegativeTransferReport,
    OodAdaptationRequest, TrainingTaskDistribution, EXPERT_CAUSAL_EVIDENCE_PAYLOAD_DOMAIN,
    EXPERT_CAUSAL_EVIDENCE_RECORD_DOMAIN, EXPERT_CAUSAL_JUDGMENT_KIND,
    META_LEARNING_GATE_OUTCOME_DOMAIN, NEGATIVE_TRANSFER_REPORT_DOMAIN,
};

pub use dream_rsi::{
    compute_grpo_group_advantages, evaluate_causal_dream_rsi_ablation, evaluate_phi_c_boundary,
    validate_causal_dream_rsi_gates, validate_rl_policy_verification_gate, BftAdmissionGateInput,
    Camada0ConstitutionAnchor, CausalDreamRsiAblationReport, CausalDreamRsiConfig,
    CausalDreamRsiError, CausalDreamRsiLoop, CausalDreamRsiStepOutcome,
    ConstitutionalTransitionCheck, DeterministicCausalDreamRsiLoop, DreamRsiConstitutionalVerdict,
    ExactMatchRlvrVerifier, GroupRolloutBatch, GrpoUpdateConfig, GrpoUpdateEvidence,
    NonPredatoryCheckResult, NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict,
    RegimeSummaryStats, RlPolicyVerificationGateInput, RlPolicyVerificationMode,
    RlvrAlgorithmCardBinding, RlvrEpistemicState, RlvrRolloutGroup, RlvrVerificationResult,
    RlvrVerifier, RlvrVerifierAblationReport, RolloutSample, SmtCertificationGateInput,
    VerifiableRewardEnvironment, CANONICAL_CAUSAL_DREAM_RSI_SEEDS, CAUSAL_DREAM_RSI_TAU_DERIVADO,
    GAP1_LOWER, GAP1_UPPER, MIN_CAUSAL_DREAM_RSI_SEEDS, REJECTED_NON_PREDATORY_VIOLATION,
    REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub evaluation_ref: Digest32,
    pub rollback_ref: Digest32,
}

/// Constrói o registro canônico de proposta apenas para caminhos internos
/// validados por evidência sombra e rollback em `dream_rsi`.
pub(crate) fn build_proposal_record(p: Proposal) -> WorkerExecutionRecord {
    let mut b = p.baseline_ref.0.to_vec();
    b.extend_from_slice(&p.candidate_ref.0);
    b.extend_from_slice(&p.evaluation_ref.0);
    b.extend_from_slice(&p.rollback_ref.0);
    let out = Digest32::blake3(b"AKG:LEARNING:PROPOSAL:v0\0", &b);
    let malformed = p.baseline_ref == Digest32::ZERO
        || p.candidate_ref == Digest32::ZERO
        || p.evaluation_ref == Digest32::ZERO
        || p.rollback_ref == Digest32::ZERO
        || p.baseline_ref == p.candidate_ref;
    if malformed {
        return WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-learning".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest: p.baseline_ref,
            output_digest: out,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: Some("rejected malformed proposal: zero or identical digests".into()),
            execution_id: format!("learn:rejected:{}", out.to_hex()),
            formal_invariant_proof: None,
        };
    }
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
        formal_invariant_proof: None,
    }
}
