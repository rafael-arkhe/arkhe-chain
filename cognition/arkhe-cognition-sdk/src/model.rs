//! Provider-neutral model interface and pure deterministic consensus aggregator.
//!
//! This module carries no signing, persistence, network, or authorization capability.
//! `aggregate_consensus` produces only a `ReviewDecision` recommendation;
//! execution authority remains exclusively in `ContainmentGate`.
#![forbid(unsafe_code)]

use arkhe_core::review::{ReviewDecision, ReviewReason, ReviewVerdict};
use arkhe_core::Digest32;
use std::collections::BTreeMap;

/// Explicit weight/snapshot identity for a model provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WeightPin {
    /// Local weights bound by a verified 32-byte digest (e.g., Ollama / GGUF).
    LocalDigest(Digest32),
    /// External API snapshot with no local weight attestation.
    RemoteSnapshot {
        provider: String,
        model_snapshot: String,
        policy_class: String,
    },
}

impl WeightPin {
    pub fn weights_attested(&self) -> bool {
        matches!(self, Self::LocalDigest(_))
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Self::RemoteSnapshot { .. })
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::LocalDigest(d) => *d != Digest32::ZERO,
            Self::RemoteSnapshot {
                provider,
                model_snapshot,
                policy_class,
            } => non_empty_trimmed(provider)
                && non_empty_trimmed(model_snapshot)
                && non_empty_trimmed(policy_class),
        }
    }
}

/// Provider-neutral inference request without keys or host handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRequest {
    pub intent_digest: Digest32,
    pub context_snapshot_digest: Digest32,
    pub system_digest: Digest32,
    pub prompt_bytes: Vec<u8>,
    pub output_schema_json: Vec<u8>,
    pub temperature_bps: u16,
    pub max_output_tokens: u32,
    pub timeout_ms: u64,
}

/// Raw provider output returned by a `ModelProvider` before host admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelProposal {
    pub provider_id: String,
    pub model_family: String,
    pub pin: WeightPin,
    pub raw_output_bytes: Vec<u8>,
    pub raw_output_digest: Digest32,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub latency_ms: u64,
    pub finish_reason: String,
}

/// Typed provider failure. Never carries credentials or retries blindly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    InvalidRequest(String),
    Unavailable(String),
    InvalidResponse(String),
    PinMismatch(String),
}

/// Common, authority-free interface for local and remote inference providers.
pub trait ModelProvider: Send + Sync {
    fn id(&self) -> &str;
    fn family(&self) -> &str;
    fn pin(&self) -> &WeightPin;
    fn propose(&self, req: &ModelRequest) -> Result<ModelProposal, ProviderError>;
}

/// Canonical, comparable consensus fields (no floats, no free-text parsing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalSignal {
    pub provider_id: String,
    pub model_family: String,
    pub pin: WeightPin,
    pub intent_digest: Digest32,
    pub proposal_digest: Digest32,
    pub supports_proposal: bool,
    pub confidence_bps: Option<u16>,
    pub schema_valid: bool,
    pub finish_reason: String,
    pub refutation_digest: Option<Digest32>,
}

/// Deterministic policy governing multi-model consensus aggregation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusPolicy {
    pub policy_digest: Digest32,
    /// Must be explicitly enabled by governance; defaults to `false`.
    pub automation_approved: bool,
    /// Whether `RemoteSnapshot` votes may contribute to `AutoAccept`.
    /// Defaults to `false` (remote snapshots can escalate/refute, never self-approve).
    pub allow_remote_auto_accept: bool,
    pub min_distinct_families: usize,
    pub min_confidence_bps: u16,
    pub policy_exception: bool,
    pub irreversible: bool,
    pub high_impact: bool,
}

impl ConsensusPolicy {
    pub fn conservative(policy_digest: Digest32) -> Self {
        Self {
            policy_digest,
            automation_approved: false,
            allow_remote_auto_accept: false,
            min_distinct_families: 2,
            min_confidence_bps: 8000,
            policy_exception: false,
            irreversible: false,
            high_impact: false,
        }
    }

    pub fn validate(&self) -> bool {
        self.policy_digest != Digest32::ZERO
            && self.min_distinct_families >= 1
            && self.min_confidence_bps <= 10000
    }
}

fn non_empty_trimmed(s: &str) -> bool {
    !s.is_empty() && s.trim() == s
}

fn push_unique(reasons: &mut Vec<ReviewReason>, reason: ReviewReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FamilySummary {
    supports_proposal: bool,
    proposal_digest: Digest32,
    confidence_bps: Option<u16>,
    is_remote: bool,
}

/// Pure deterministic consensus aggregator:
/// - no I/O, no clock, no randomness, no floats;
/// - deduplicates by `model_family` (prevents echo-chamber Sybil votes);
/// - treats `RemoteSnapshot` asymmetrically (can trigger disagreement/escalation,
///   cannot satisfy `AutoAccept` unless explicitly allowed by policy);
/// - emits `arkhe_core::review::ReviewDecision` for `ContainmentGate::authorize_routed_admitted`.
pub fn aggregate_consensus(
    expected_intent: Digest32,
    proposals: &[ProposalSignal],
    policy: &ConsensusPolicy,
) -> ReviewDecision {
    let mut reasons = Vec::new();
    let review = |verdict: ReviewVerdict, reasons: Vec<ReviewReason>| ReviewDecision {
        verdict,
        reasons,
        review_policy_digest: policy.policy_digest,
    };

    if !policy.validate() || proposals.is_empty() || expected_intent == Digest32::ZERO {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
        return review(ReviewVerdict::ReviewRequired, reasons);
    }

    if policy.policy_exception {
        push_unique(&mut reasons, ReviewReason::PolicyException);
    }
    if policy.irreversible {
        push_unique(&mut reasons, ReviewReason::Irreversible);
    }
    if policy.high_impact {
        push_unique(&mut reasons, ReviewReason::HighImpact);
    }

    let mut by_family: BTreeMap<&str, FamilySummary> = BTreeMap::new();
    let mut family_conflict = false;

    for p in proposals {
        if !non_empty_trimmed(&p.provider_id)
            || !non_empty_trimmed(&p.model_family)
            || !p.pin.is_valid()
            || p.intent_digest != expected_intent
            || p.proposal_digest == Digest32::ZERO
            || !p.schema_valid
            || p.finish_reason != "stop"
        {
            push_unique(&mut reasons, ReviewReason::UnknownAmbiguity);
            continue;
        }

        if p.refutation_digest.is_some() {
            push_unique(&mut reasons, ReviewReason::Disagreement);
        }

        match p.confidence_bps {
            Some(bps) if bps <= 10000 && bps >= policy.min_confidence_bps => {}
            Some(bps) if bps <= 10000 => push_unique(&mut reasons, ReviewReason::LowConfidence),
            _ => push_unique(&mut reasons, ReviewReason::UnknownConfidence),
        }

        let summary = FamilySummary {
            supports_proposal: p.supports_proposal,
            proposal_digest: p.proposal_digest,
            confidence_bps: p.confidence_bps,
            is_remote: p.pin.is_remote(),
        };

        if let Some(existing) = by_family.get_mut(p.model_family.as_str()) {
            if existing.supports_proposal != summary.supports_proposal
                || existing.proposal_digest != summary.proposal_digest
            {
                family_conflict = true;
                push_unique(&mut reasons, ReviewReason::Disagreement);
            } else {
                // Keep the strictest view inside the same family (anti-echo).
                existing.is_remote |= summary.is_remote;
                existing.confidence_bps = match (existing.confidence_bps, summary.confidence_bps) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    _ => None,
                };
            }
        } else {
            by_family.insert(p.model_family.as_str(), summary);
        }
    }

    if by_family.is_empty() {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
        return review(ReviewVerdict::ReviewRequired, reasons);
    }

    let first = *by_family.values().next().expect("non-empty map");
    let all_agree = !family_conflict
        && by_family.values().all(|f| {
            f.supports_proposal == first.supports_proposal
                && f.proposal_digest == first.proposal_digest
        });
    if !all_agree {
        push_unique(&mut reasons, ReviewReason::Disagreement);
    }

    let any_remote = by_family.values().any(|f| f.is_remote);
    if any_remote && !policy.allow_remote_auto_accept {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
    }

    if by_family.len() < policy.min_distinct_families {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
    }

    if !reasons.is_empty() {
        return review(ReviewVerdict::ReviewRequired, reasons);
    }

    if !first.supports_proposal {
        push_unique(&mut reasons, ReviewReason::ModelRejects);
        return review(ReviewVerdict::AutoReject, reasons);
    }

    if !policy.automation_approved {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
        return review(ReviewVerdict::ReviewRequired, reasons);
    }

    review(ReviewVerdict::AutoAccept, reasons)
}

/// Separates evaluators optimized inside a generation loop from independent held-out judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluatorRole {
    /// Used during generation/filtering/optimization; never satisfies the held-out quorum.
    InLoop,
    /// Frozen, held-out evaluator with no gradient or selection feedback from the loop.
    HeldOut,
}

/// Structured judgment from one evaluator/oracle, including degeneration signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleVerdict {
    pub oracle_id: String,
    /// Distinct inductive-bias family (e.g., "enformer-conv", "kmer-stat", "deterministic-replay").
    pub inductive_bias_family: String,
    pub role: EvaluatorRole,
    pub supports_candidate: bool,
    /// Optional scalar score in basis points (0..=10000). High score never overrides disagreement.
    pub score_bps: Option<u16>,
    /// Explicit collapse/degeneration check (e.g., repetitive 12-mer where likelihood rises).
    /// `None` fails closed in strict dual-oracle evaluation.
    pub degeneration_detected: Option<bool>,
    pub evidence_digest: Digest32,
}

/// Pure dual-held-out-oracle guard (adapted from Genome-JEPA's `guards4.py` pattern):
/// - `InLoop` oracles never satisfy quorum;
/// - requires at least two `HeldOut` oracles from distinct `inductive_bias_family`;
/// - any disagreement between held-out families or any degeneration flag (`Some(true)` or `None`)
///   forces `ReviewRequired`, even when scalar scores/likelihoods are maximal;
/// - never grants execution authority by itself (feeds `ContainmentGate::authorize_routed_admitted`).
pub fn evaluate_dual_oracles(
    oracles: &[OracleVerdict],
    policy: &ConsensusPolicy,
) -> ReviewDecision {
    let mut reasons = Vec::new();
    let review = |verdict: ReviewVerdict, reasons: Vec<ReviewReason>| ReviewDecision {
        verdict,
        reasons,
        review_policy_digest: policy.policy_digest,
    };

    if !policy.validate() || oracles.is_empty() {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
        return review(ReviewVerdict::ReviewRequired, reasons);
    }
    if policy.policy_exception {
        push_unique(&mut reasons, ReviewReason::PolicyException);
    }
    if policy.irreversible {
        push_unique(&mut reasons, ReviewReason::Irreversible);
    }
    if policy.high_impact {
        push_unique(&mut reasons, ReviewReason::HighImpact);
    }

    let mut held_out_by_family: BTreeMap<&str, bool> = BTreeMap::new();
    let mut conflict = false;

    for o in oracles {
        if !non_empty_trimmed(&o.oracle_id)
            || !non_empty_trimmed(&o.inductive_bias_family)
            || o.evidence_digest == Digest32::ZERO
        {
            push_unique(&mut reasons, ReviewReason::UnknownAmbiguity);
            continue;
        }
        match o.degeneration_detected {
            Some(false) => {}
            Some(true) => push_unique(&mut reasons, ReviewReason::Disagreement),
            None => push_unique(&mut reasons, ReviewReason::UnknownAmbiguity),
        }
        if o.score_bps.is_some_and(|bps| bps > 10000) {
            push_unique(&mut reasons, ReviewReason::UnknownConfidence);
        }
        if o.role == EvaluatorRole::InLoop {
            // In-loop evaluators cannot satisfy quorum, only surface risk.
            continue;
        }
        if let Some(prev) = held_out_by_family.get(o.inductive_bias_family.as_str()) {
            if *prev != o.supports_candidate {
                conflict = true;
                push_unique(&mut reasons, ReviewReason::Disagreement);
            }
        } else {
            held_out_by_family.insert(o.inductive_bias_family.as_str(), o.supports_candidate);
        }
    }

    let required = policy.min_distinct_families.max(2);
    if held_out_by_family.len() < required {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
        return review(ReviewVerdict::ReviewRequired, reasons);
    }

    let first = *held_out_by_family.values().next().expect("non-empty map");
    if conflict || held_out_by_family.values().any(|s| *s != first) {
        push_unique(&mut reasons, ReviewReason::Disagreement);
    }

    if !reasons.is_empty() {
        return review(ReviewVerdict::ReviewRequired, reasons);
    }
    if !first {
        push_unique(&mut reasons, ReviewReason::ModelRejects);
        return review(ReviewVerdict::AutoReject, reasons);
    }
    if !policy.automation_approved {
        push_unique(&mut reasons, ReviewReason::UncalibratedPolicy);
        return review(ReviewVerdict::ReviewRequired, reasons);
    }
    review(ReviewVerdict::AutoAccept, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(tag: &[u8]) -> Digest32 {
        Digest32::blake3(b"AKG:MODEL:TEST:v1\0", tag)
    }

    fn local_signal(provider: &str, family: &str, support: bool, prop: &[u8]) -> ProposalSignal {
        ProposalSignal {
            provider_id: provider.into(),
            model_family: family.into(),
            pin: WeightPin::LocalDigest(digest(family.as_bytes())),
            intent_digest: digest(b"intent"),
            proposal_digest: digest(prop),
            supports_proposal: support,
            confidence_bps: Some(9000),
            schema_valid: true,
            finish_reason: "stop".into(),
            refutation_digest: None,
        }
    }

    fn approved_policy() -> ConsensusPolicy {
        ConsensusPolicy {
            policy_digest: digest(b"policy"),
            automation_approved: true,
            allow_remote_auto_accept: false,
            min_distinct_families: 2,
            min_confidence_bps: 8000,
            policy_exception: false,
            irreversible: false,
            high_impact: false,
        }
    }

    #[test]
    fn distinct_local_families_auto_accept_when_approved() {
        let out = aggregate_consensus(
            digest(b"intent"),
            &[
                local_signal("ollama-a", "family-a", true, b"p1"),
                local_signal("ollama-b", "family-b", true, b"p1"),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::AutoAccept);
        assert!(out.reasons.is_empty());
    }

    #[test]
    fn same_family_aliases_do_not_satisfy_quorum() {
        let out = aggregate_consensus(
            digest(b"intent"),
            &[
                local_signal("provider-1", "shared-family", true, b"p1"),
                local_signal("provider-2", "shared-family", true, b"p1"),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::ReviewRequired);
        assert!(out.reasons.contains(&ReviewReason::UncalibratedPolicy));
    }

    #[test]
    fn remote_snapshot_escalates_even_when_families_agree() {
        let mut remote = local_signal("gemini-api", "gemini", true, b"p1");
        remote.pin = WeightPin::RemoteSnapshot {
            provider: "google".into(),
            model_snapshot: "gemini-2.5-pro".into(),
            policy_class: "approved-egress".into(),
        };
        let out = aggregate_consensus(
            digest(b"intent"),
            &[local_signal("ollama", "llama", true, b"p1"), remote],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::ReviewRequired);
        assert!(out.reasons.contains(&ReviewReason::UncalibratedPolicy));
    }

    #[test]
    fn disagreement_forces_review_required() {
        let out = aggregate_consensus(
            digest(b"intent"),
            &[
                local_signal("p-a", "family-a", true, b"p1"),
                local_signal("p-b", "family-b", false, b"p1"),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::ReviewRequired);
        assert!(out.reasons.contains(&ReviewReason::Disagreement));
    }

    #[test]
    fn unanimous_rejection_returns_auto_reject() {
        let out = aggregate_consensus(
            digest(b"intent"),
            &[
                local_signal("p-a", "family-a", false, b"p1"),
                local_signal("p-b", "family-b", false, b"p1"),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::AutoReject);
        assert_eq!(out.reasons, vec![ReviewReason::ModelRejects]);
    }

    #[test]
    fn truncated_or_invalid_schema_fails_closed() {
        let mut bad = local_signal("p-b", "family-b", true, b"p1");
        bad.finish_reason = "length".into();
        let out = aggregate_consensus(
            digest(b"intent"),
            &[local_signal("p-a", "family-a", true, b"p1"), bad],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::ReviewRequired);
        assert!(out.reasons.contains(&ReviewReason::UnknownAmbiguity));
    }

    fn oracle(id: &str, bias: &str, role: EvaluatorRole, support: bool, degen: Option<bool>) -> OracleVerdict {
        OracleVerdict {
            oracle_id: id.into(),
            inductive_bias_family: bias.into(),
            role,
            supports_candidate: support,
            score_bps: Some(10000),
            degeneration_detected: degen,
            evidence_digest: digest(id.as_bytes()),
        }
    }

    #[test]
    fn dual_held_out_oracles_agree_allows_when_policy_approved() {
        let out = evaluate_dual_oracles(
            &[
                oracle("reward", "in-loop-reward", EvaluatorRole::InLoop, true, Some(false)),
                oracle("oracle-1", "bias-a", EvaluatorRole::HeldOut, true, Some(false)),
                oracle("oracle-2", "bias-b", EvaluatorRole::HeldOut, true, Some(false)),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::AutoAccept);
        assert!(out.reasons.is_empty());
    }

    #[test]
    fn in_loop_plus_single_held_out_never_satisfies_quorum() {
        let out = evaluate_dual_oracles(
            &[
                oracle("reward", "bias-a", EvaluatorRole::InLoop, true, Some(false)),
                oracle("oracle-1", "bias-b", EvaluatorRole::HeldOut, true, Some(false)),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::ReviewRequired);
        assert!(out.reasons.contains(&ReviewReason::UncalibratedPolicy));
    }

    #[test]
    fn discordant_held_out_oracles_override_maximal_score() {
        // Mirrors Genome-JEPA 12-mer reward hacking: in-loop + oracle1 love it, oracle2 disagrees.
        let out = evaluate_dual_oracles(
            &[
                oracle("reward", "in-loop-reward", EvaluatorRole::InLoop, true, Some(false)),
                oracle("oracle-1", "bias-a", EvaluatorRole::HeldOut, true, Some(false)),
                oracle("oracle-2", "bias-b", EvaluatorRole::HeldOut, false, Some(false)),
            ],
            &approved_policy(),
        );
        assert_eq!(out.verdict, ReviewVerdict::ReviewRequired);
        assert!(out.reasons.contains(&ReviewReason::Disagreement));
    }

    #[test]
    fn degeneration_flag_or_unknown_fails_closed() {
        let flagged = evaluate_dual_oracles(
            &[
                oracle("oracle-1", "bias-a", EvaluatorRole::HeldOut, true, Some(true)),
                oracle("oracle-2", "bias-b", EvaluatorRole::HeldOut, true, Some(false)),
            ],
            &approved_policy(),
        );
        assert_eq!(flagged.verdict, ReviewVerdict::ReviewRequired);
        assert!(flagged.reasons.contains(&ReviewReason::Disagreement));

        let unknown = evaluate_dual_oracles(
            &[
                oracle("oracle-1", "bias-a", EvaluatorRole::HeldOut, true, None),
                oracle("oracle-2", "bias-b", EvaluatorRole::HeldOut, true, Some(false)),
            ],
            &approved_policy(),
        );
        assert_eq!(unknown.verdict, ReviewVerdict::ReviewRequired);
        assert!(unknown.reasons.contains(&ReviewReason::UnknownAmbiguity));
    }
}
