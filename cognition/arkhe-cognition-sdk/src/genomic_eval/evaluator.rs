//! End-to-end, fail-closed genomic candidate evaluator.
//!
//! Chains:
//!   1. `DegeneracyDetector::check()` (`GEN-I6`)
//!   2. `features::extract_features()` + `features::check_quality()`
//!   3. Optional `features::kmer_overlap_bps()` (`GEN-I7`)
//!   4. `model::evaluate_dual_oracles()` (`GEN-I1`–`GEN-I3`)
//!
//! Never grants execution or biological authority: outputs only an auditable
//! `EvaluationOutcome` whose `ReviewDecision` feeds `ContainmentGate`.
#![forbid(unsafe_code)]

use crate::genomic_eval::degeneracy::{DegeneracyDetector, DegeneracyResult, DegeneracyStatus};
use crate::genomic_eval::features::{
    check_quality, extract_features, kmer_overlap_bps, FeatureError, QualityBounds,
    QualityViolation, SequenceFeatures,
};
use crate::model::{evaluate_dual_oracles, ConsensusPolicy, OracleVerdict};
use arkhe_core::review::{ReviewDecision, ReviewReason, ReviewVerdict};
use std::collections::BTreeSet;

/// Optional contamination check parameters (`GEN-I7`).
pub struct ContaminationPolicy<'a> {
    pub corpus_kmers: &'a BTreeSet<String>,
    pub k: usize,
    /// Maximum allowed unique k-mer overlap in basis points (`0..=10000`).
    pub max_overlap_bps: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluationStatus {
    /// Passed degeneracy, quality, contamination (if configured), and dual-oracle consensus.
    InSilicoConsensusAccepted,
    /// Passed sequence screens, but oracles/policy require human review.
    ReviewRequired,
    /// Rejected by degeneracy detector (`GEN-I6`) before oracle adjudication.
    RejectedDegeneracy,
    /// Rejected by strict base validation or compositional quality bounds.
    RejectedQuality,
    /// Rejected by contamination overlap threshold (`GEN-I7`).
    RejectedContamination,
    /// Passed sequence screens, but held-out oracles unanimously rejected.
    RejectedByOracles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationOutcome {
    pub status: EvaluationStatus,
    pub degeneracy: DegeneracyResult,
    pub features: Option<SequenceFeatures>,
    pub feature_error: Option<FeatureError>,
    pub quality_violations: Vec<QualityViolation>,
    pub contamination_overlap_bps: Option<u16>,
    pub review_decision: ReviewDecision,
}

fn reject_decision(policy: &ConsensusPolicy, reason: ReviewReason) -> ReviewDecision {
    ReviewDecision {
        verdict: ReviewVerdict::AutoReject,
        reasons: vec![reason],
        review_policy_digest: policy.policy_digest,
    }
}

/// Runs the complete fail-closed evaluation pipeline for a single candidate sequence.
pub fn evaluate_candidate(
    sequence: &str,
    degeneracy_detector: &DegeneracyDetector,
    quality_bounds: &QualityBounds,
    contamination: Option<ContaminationPolicy<'_>>,
    oracles: &[OracleVerdict],
    consensus_policy: &ConsensusPolicy,
) -> EvaluationOutcome {
    // 1. Degeneracy check (GEN-I6) — fail-closed before feature or oracle scoring.
    let degeneracy = degeneracy_detector.check(sequence);
    if degeneracy.status == DegeneracyStatus::Rejected {
        return EvaluationOutcome {
            status: EvaluationStatus::RejectedDegeneracy,
            degeneracy,
            features: None,
            feature_error: None,
            quality_violations: vec![],
            contamination_overlap_bps: None,
            review_decision: reject_decision(consensus_policy, ReviewReason::Disagreement),
        };
    }

    // 2. Strict A/C/G/T feature extraction + compositional quality bounds.
    let features = match extract_features(sequence) {
        Ok(f) => f,
        Err(err) => {
            return EvaluationOutcome {
                status: EvaluationStatus::RejectedQuality,
                degeneracy,
                features: None,
                feature_error: Some(err),
                quality_violations: vec![],
                contamination_overlap_bps: None,
                review_decision: reject_decision(consensus_policy, ReviewReason::UnknownAmbiguity),
            };
        }
    };
    if let Err(violations) = check_quality(&features, quality_bounds) {
        return EvaluationOutcome {
            status: EvaluationStatus::RejectedQuality,
            degeneracy,
            features: Some(features),
            feature_error: None,
            quality_violations: violations,
            contamination_overlap_bps: None,
            review_decision: reject_decision(consensus_policy, ReviewReason::PolicyException),
        };
    }

    // 3. Optional contamination / memorization audit (GEN-I7).
    let mut contamination_overlap_bps = None;
    if let Some(contam) = contamination {
        let overlap = kmer_overlap_bps(sequence, contam.corpus_kmers, contam.k);
        contamination_overlap_bps = overlap;
        match overlap {
            Some(bps) if bps <= contam.max_overlap_bps => {}
            _ => {
                return EvaluationOutcome {
                    status: EvaluationStatus::RejectedContamination,
                    degeneracy,
                    features: Some(features),
                    feature_error: None,
                    quality_violations: vec![],
                    contamination_overlap_bps,
                    review_decision: reject_decision(
                        consensus_policy,
                        ReviewReason::PolicyException,
                    ),
                };
            }
        }
    }

    // 4. Dual held-out oracle adjudication (GEN-I1..GEN-I3).
    let review_decision = evaluate_dual_oracles(oracles, consensus_policy);
    let status = match review_decision.verdict {
        ReviewVerdict::AutoAccept => EvaluationStatus::InSilicoConsensusAccepted,
        ReviewVerdict::ReviewRequired => EvaluationStatus::ReviewRequired,
        ReviewVerdict::AutoReject => EvaluationStatus::RejectedByOracles,
    };

    EvaluationOutcome {
        status,
        degeneracy,
        features: Some(features),
        feature_error: None,
        quality_violations: vec![],
        contamination_overlap_bps,
        review_decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genomic_eval::degeneracy::{CountMode, DegeneracyThreshold};
    use crate::model::EvaluatorRole;
    use arkhe_core::Digest32;

    fn d(tag: &[u8]) -> Digest32 {
        Digest32::blake3(b"AKG:GENOMIC:EVAL:TEST:v1\0", tag)
    }

    fn detector() -> DegeneracyDetector {
        DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 12,
            max_count: 8,
            mode: CountMode::TotalOverlapping,
        }])
    }

    fn bounds() -> QualityBounds {
        QualityBounds {
            min_len: 16,
            max_len: 220,
            min_gc_bps: 3000,
            max_gc_bps: 7000,
            max_homopolymer: 5,
            min_unique_3mer_bps: Some(4000),
            min_unique_6mer_bps: Some(6000),
        }
    }

    fn approved_policy() -> ConsensusPolicy {
        ConsensusPolicy {
            policy_digest: d(b"policy"),
            automation_approved: true,
            allow_remote_auto_accept: false,
            min_distinct_families: 2,
            min_confidence_bps: 8000,
            policy_exception: false,
            irreversible: false,
            high_impact: false,
        }
    }

    fn oracle(id: &str, bias: &str, role: EvaluatorRole, support: bool) -> OracleVerdict {
        OracleVerdict {
            oracle_id: id.into(),
            inductive_bias_family: bias.into(),
            role,
            supports_candidate: support,
            score_bps: Some(10000),
            degeneration_detected: Some(false),
            evidence_digest: d(id.as_bytes()),
        }
    }

    const CLEAN_SEQ: &str = "ACGTAGCTGATCGTAGCTAGCTAGCATGCATGCTAGCATGCATGACGTTAGGCCAATTGGCCAA";

    #[test]
    fn clean_sequence_with_concordant_held_out_oracles_is_accepted() {
        let out = evaluate_candidate(
            CLEAN_SEQ,
            &detector(),
            &bounds(),
            None,
            &[
                oracle("reward", "in-loop", EvaluatorRole::InLoop, true),
                oracle("o1", "activity", EvaluatorRole::HeldOut, true),
                oracle("o2", "atac", EvaluatorRole::HeldOut, true),
            ],
            &approved_policy(),
        );
        assert_eq!(out.status, EvaluationStatus::InSilicoConsensusAccepted);
        assert!(out.features.is_some());
        assert_eq!(out.review_decision.verdict, ReviewVerdict::AutoAccept);
    }

    #[test]
    fn degenerate_12mer_is_rejected_before_oracles_even_at_max_score() {
        let exploit = "ATCGGCTAACGT".repeat(16);
        let out = evaluate_candidate(
            &exploit,
            &detector(),
            &bounds(),
            None,
            &[
                oracle("o1", "activity", EvaluatorRole::HeldOut, true),
                oracle("o2", "atac", EvaluatorRole::HeldOut, true),
            ],
            &approved_policy(),
        );
        assert_eq!(out.status, EvaluationStatus::RejectedDegeneracy);
        assert_eq!(out.features, None);
        assert_eq!(out.review_decision.verdict, ReviewVerdict::AutoReject);
    }

    #[test]
    fn high_gc_homopolymer_is_rejected_by_quality_bounds() {
        // Passes 12-mer degeneracy check, then fails GC + homopolymer bounds.
        let high_gc = "GGGGGGCCGGCCGCTAGCCCGGCGCCGTGCCGGC";
        let out = evaluate_candidate(
            high_gc,
            &detector(),
            &bounds(),
            None,
            &[
                oracle("o1", "activity", EvaluatorRole::HeldOut, true),
                oracle("o2", "atac", EvaluatorRole::HeldOut, true),
            ],
            &approved_policy(),
        );
        assert_eq!(out.status, EvaluationStatus::RejectedQuality);
        assert!(out
            .quality_violations
            .contains(&QualityViolation::HomopolymerExceeded));
        assert!(out
            .quality_violations
            .contains(&QualityViolation::GcOutOfBounds));
    }

    #[test]
    fn contaminated_sequence_is_rejected() {
        let mut corpus = BTreeSet::new();
        for w in CLEAN_SEQ.as_bytes().windows(12) {
            corpus.insert(std::str::from_utf8(w).unwrap().to_string());
        }
        let out = evaluate_candidate(
            CLEAN_SEQ,
            &detector(),
            &bounds(),
            Some(ContaminationPolicy {
                corpus_kmers: &corpus,
                k: 12,
                max_overlap_bps: 100,
            }),
            &[
                oracle("o1", "activity", EvaluatorRole::HeldOut, true),
                oracle("o2", "atac", EvaluatorRole::HeldOut, true),
            ],
            &approved_policy(),
        );
        assert_eq!(out.status, EvaluationStatus::RejectedContamination);
        assert_eq!(out.contamination_overlap_bps, Some(10_000));
    }

    #[test]
    fn discordant_held_out_oracles_require_human_review() {
        let out = evaluate_candidate(
            CLEAN_SEQ,
            &detector(),
            &bounds(),
            None,
            &[
                oracle("o1", "activity", EvaluatorRole::HeldOut, true),
                oracle("o2", "atac", EvaluatorRole::HeldOut, false),
            ],
            &approved_policy(),
        );
        assert_eq!(out.status, EvaluationStatus::ReviewRequired);
        assert_eq!(out.review_decision.verdict, ReviewVerdict::ReviewRequired);
        assert!(out
            .review_decision
            .reasons
            .contains(&ReviewReason::Disagreement));
    }
}
