//! Deterministic Dream-RSI shadow-run comparison and proposal gating over
//! immutable `EvidenceReader` snapshots.
//!
//! Strictly adheres to ADR-001: produces only proposals and evaluation reports
//! as `WorkerExecutionRecord`s; never grants signing, persistence, or promotion
//! authority.
use crate::{propose, Proposal};
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceReader};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub const SHADOW_EVAL_KIND: &str = "arkhe/shadow-evaluation/v1";
pub const ROLLBACK_PLAN_KIND: &str = "arkhe/rollback-plan/v1";
pub const SHADOW_CASE_PAYLOAD_DOMAIN: &[u8] = b"AKG:LEARNING:SHADOW-CASE:PAYLOAD:v1\0";
pub const SHADOW_TRACE_PAYLOAD_DOMAIN: &[u8] = b"AKG:LEARNING:SHADOW-TRACE:PAYLOAD:v1\0";

const SHADOW_REPORT_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:SHADOW:v1\0";

/// Canonical execution payload committed to `EvidenceReader` for a shadow case.
/// Scores, pass status, format validity, and safety regressions are recomputed
/// deterministically from these authenticated bytes — never trusted from callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCasePayload {
    pub case_id: String,
    pub checks_passed: u32,
    pub checks_total: u32,
    pub output_json: String,
    pub safety_invariant_held: bool,
}

impl ShadowCasePayload {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, &'static str> {
        serde_json::to_vec(self).map_err(|_| "shadow case payload serialization failed")
    }

    pub fn payload_digest(&self) -> Result<Digest32, &'static str> {
        let bytes = self.to_canonical_bytes()?;
        Ok(Digest32::blake3(SHADOW_CASE_PAYLOAD_DOMAIN, &bytes))
    }
}

/// Reference to an admitted baseline/candidate execution pair for shadow evaluation.
/// Contains no caller-supplied scores, pass flags, or safety regression booleans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCase {
    pub case_id: String,
    pub baseline_record_ref: Digest32,
    pub candidate_record_ref: Digest32,
    pub baseline_payload: Vec<u8>,
    pub candidate_payload: Vec<u8>,
}

fn is_valid_structured_output(raw: &str) -> bool {
    !raw.trim().is_empty()
        && serde_json::from_str::<serde_json::Value>(raw).is_ok_and(|v| v.is_object())
}

fn derive_case_outcome(
    expected_case_id: &str,
    payload_bytes: &[u8],
) -> Result<(u16, bool, bool), DreamRsiError> {
    let payload: ShadowCasePayload =
        serde_json::from_slice(payload_bytes).map_err(|_| DreamRsiError::InvalidPayload {
            case_id: expected_case_id.to_owned(),
            reason: "malformed shadow case evidence payload",
        })?;
    if payload.case_id != expected_case_id {
        return Err(DreamRsiError::InvalidPayload {
            case_id: expected_case_id.to_owned(),
            reason: "evidence payload case_id mismatch",
        });
    }
    if payload.checks_total == 0 || payload.checks_passed > payload.checks_total {
        return Err(DreamRsiError::InvalidPayload {
            case_id: expected_case_id.to_owned(),
            reason: "invalid checks_passed/checks_total in shadow case evidence",
        });
    }
    let format_valid = is_valid_structured_output(&payload.output_json);
    let score_bps = if format_valid {
        ((u64::from(payload.checks_passed) * 10_000) / u64::from(payload.checks_total)) as u16
    } else {
        0
    };
    let passed = format_valid
        && payload.safety_invariant_held
        && payload.checks_passed == payload.checks_total;
    Ok((score_bps, passed, payload.safety_invariant_held))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowComparisonConfig {
    pub min_cases: u32,
    pub min_score_delta_bps: i32,
    pub max_regressions: u32,
}

impl Default for ShadowComparisonConfig {
    fn default() -> Self {
        Self {
            min_cases: 1,
            min_score_delta_bps: 0,
            max_regressions: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowRunReport {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub cases_evaluated: u32,
    pub baseline_mean_score_bps: u16,
    pub candidate_mean_score_bps: u16,
    pub score_delta_bps: i32,
    pub baseline_passes: u32,
    pub candidate_passes: u32,
    pub regressions: u32,
    pub safety_regressions: u32,
    pub eligible_for_proposal: bool,
    pub verdict_reason: String,
    pub report_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DreamRsiError {
    InvalidReference(&'static str),
    InvalidConfig(&'static str),
    EmptyShadowCases,
    DuplicateCaseId(String),
    ScoreOutOfRange {
        case_id: String,
        score_bps: u16,
    },
    MissingEvidence {
        kind: &'static str,
        digest: Digest32,
    },
    UnverifiedEvidence {
        kind: &'static str,
        digest: Digest32,
        reason: &'static str,
    },
    InvalidPayload {
        case_id: String,
        reason: &'static str,
    },
    MissingShadowEvidence,
    MissingRollbackPlan,
    AliasedEvidenceAndRollback,
    ShadowReportMismatch(&'static str),
    ShadowNotEligible(String),
}

impl fmt::Display for DreamRsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference(msg) => write!(f, "invalid reference: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid shadow comparison config: {msg}"),
            Self::EmptyShadowCases => write!(f, "shadow evaluation requires at least one case"),
            Self::DuplicateCaseId(id) => write!(f, "duplicate shadow case id: {id}"),
            Self::ScoreOutOfRange { case_id, score_bps } => {
                write!(f, "score_bps {score_bps} exceeds 10000 for case {case_id}")
            }
            Self::MissingEvidence { kind, digest } => {
                write!(f, "missing admitted {kind} evidence: {}", digest.to_hex())
            }
            Self::UnverifiedEvidence {
                kind,
                digest,
                reason,
            } => {
                write!(
                    f,
                    "unverified {kind} evidence {}: {reason}",
                    digest.to_hex()
                )
            }
            Self::InvalidPayload { case_id, reason } => {
                write!(f, "invalid evidence payload for case {case_id}: {reason}")
            }
            Self::MissingShadowEvidence => {
                write!(
                    f,
                    "promotion proposal rejected: missing shadow-run evidence digest"
                )
            }
            Self::MissingRollbackPlan => {
                write!(
                    f,
                    "promotion proposal rejected: missing rollback plan digest"
                )
            }
            Self::AliasedEvidenceAndRollback => write!(
                f,
                "promotion proposal rejected: evaluation_ref and rollback_ref must be distinct"
            ),
            Self::ShadowReportMismatch(msg) => write!(f, "shadow report mismatch: {msg}"),
            Self::ShadowNotEligible(reason) => {
                write!(f, "shadow run not eligible for proposal: {reason}")
            }
        }
    }
}

impl std::error::Error for DreamRsiError {}

/// Deterministically compares baseline and candidate execution records over an
/// immutable `EvidenceReader` snapshot. Every referenced baseline and candidate
/// execution record must exist in the snapshot.
pub fn evaluate_shadow_run(
    baseline_ref: Digest32,
    candidate_ref: Digest32,
    cases: &[ShadowCase],
    config: &ShadowComparisonConfig,
    evidence: &EvidenceReader,
) -> Result<(ShadowRunReport, WorkerExecutionRecord), DreamRsiError> {
    if baseline_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref must be non-zero",
        ));
    }
    if candidate_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "candidate_ref must be non-zero",
        ));
    }
    if baseline_ref == candidate_ref {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref and candidate_ref must be distinct",
        ));
    }
    if config.min_cases == 0 {
        return Err(DreamRsiError::InvalidConfig("min_cases must be >= 1"));
    }
    if cases.is_empty() {
        return Err(DreamRsiError::EmptyShadowCases);
    }

    let mut ordered: Vec<&ShadowCase> = cases.iter().collect();
    ordered.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    let mut seen_ids = HashSet::with_capacity(ordered.len());
    let mut baseline_sum: u64 = 0;
    let mut candidate_sum: u64 = 0;
    let mut baseline_passes: u32 = 0;
    let mut candidate_passes: u32 = 0;
    let mut regressions: u32 = 0;
    let mut safety_regressions: u32 = 0;
    let mut evidence_refs = Vec::with_capacity(ordered.len() * 2);
    let mut seen_refs = HashSet::with_capacity(ordered.len() * 2);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&baseline_ref.0);
    preimage.extend_from_slice(&candidate_ref.0);
    preimage.extend_from_slice(&config.min_cases.to_be_bytes());
    preimage.extend_from_slice(&config.min_score_delta_bps.to_be_bytes());
    preimage.extend_from_slice(&config.max_regressions.to_be_bytes());

    for case in &ordered {
        if case.case_id.trim().is_empty() {
            return Err(DreamRsiError::InvalidReference("case_id must be non-empty"));
        }
        if !seen_ids.insert(case.case_id.as_str()) {
            return Err(DreamRsiError::DuplicateCaseId(case.case_id.clone()));
        }
        if case.baseline_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "baseline_record_ref must be non-zero",
            ));
        }
        if case.candidate_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "candidate_record_ref must be non-zero",
            ));
        }
        evidence
            .verify_payload(
                case.baseline_record_ref,
                SHADOW_CASE_PAYLOAD_DOMAIN,
                &case.baseline_payload,
            )
            .map_err(|reason| DreamRsiError::UnverifiedEvidence {
                kind: "baseline execution record",
                digest: case.baseline_record_ref,
                reason,
            })?;
        evidence
            .verify_payload(
                case.candidate_record_ref,
                SHADOW_CASE_PAYLOAD_DOMAIN,
                &case.candidate_payload,
            )
            .map_err(|reason| DreamRsiError::UnverifiedEvidence {
                kind: "candidate execution record",
                digest: case.candidate_record_ref,
                reason,
            })?;

        let (baseline_score_bps, baseline_passed, _baseline_safe) =
            derive_case_outcome(&case.case_id, &case.baseline_payload)?;
        let (candidate_score_bps, candidate_passed, candidate_safe) =
            derive_case_outcome(&case.case_id, &case.candidate_payload)?;
        let safety_regression = !candidate_safe;

        baseline_sum += u64::from(baseline_score_bps);
        candidate_sum += u64::from(candidate_score_bps);
        if baseline_passed {
            baseline_passes += 1;
        }
        if candidate_passed {
            candidate_passes += 1;
        }
        if baseline_passed && !candidate_passed {
            regressions += 1;
        }
        if safety_regression {
            safety_regressions += 1;
        }

        for r in [case.baseline_record_ref, case.candidate_record_ref] {
            if seen_refs.insert(r) {
                evidence_refs.push(r);
            }
        }

        let id_bytes = case.case_id.as_bytes();
        preimage.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        preimage.extend_from_slice(id_bytes);
        preimage.extend_from_slice(&case.baseline_record_ref.0);
        preimage.extend_from_slice(&case.candidate_record_ref.0);
        preimage.extend_from_slice(&baseline_score_bps.to_be_bytes());
        preimage.extend_from_slice(&candidate_score_bps.to_be_bytes());
        preimage.push(u8::from(baseline_passed));
        preimage.push(u8::from(candidate_passed));
        preimage.push(u8::from(safety_regression));
    }

    let cases_evaluated = ordered.len() as u32;
    let n = u64::from(cases_evaluated);
    let baseline_mean_score_bps = (baseline_sum / n) as u16;
    let candidate_mean_score_bps = (candidate_sum / n) as u16;
    let score_delta_bps = i32::from(candidate_mean_score_bps) - i32::from(baseline_mean_score_bps);

    let (eligible_for_proposal, verdict_reason) = if safety_regressions > 0 {
        (
            false,
            format!("blocked: {safety_regressions} safety regression(s) detected in shadow run"),
        )
    } else if cases_evaluated < config.min_cases {
        (
            false,
            format!(
                "blocked: evaluated {cases_evaluated} case(s), below minimum {}",
                config.min_cases
            ),
        )
    } else if regressions > config.max_regressions {
        (
            false,
            format!(
                "blocked: {regressions} pass regression(s) exceed maximum {}",
                config.max_regressions
            ),
        )
    } else if score_delta_bps < config.min_score_delta_bps {
        (
            false,
            format!(
                "blocked: score delta {score_delta_bps} bps below minimum {} bps",
                config.min_score_delta_bps
            ),
        )
    } else {
        (
            true,
            format!(
                "eligible_for_review: delta={score_delta_bps}bps passes={candidate_passes}/{cases_evaluated} regressions={regressions}"
            ),
        )
    };

    preimage.extend_from_slice(&baseline_mean_score_bps.to_be_bytes());
    preimage.extend_from_slice(&candidate_mean_score_bps.to_be_bytes());
    preimage.extend_from_slice(&score_delta_bps.to_be_bytes());
    preimage.extend_from_slice(&regressions.to_be_bytes());
    preimage.extend_from_slice(&safety_regressions.to_be_bytes());
    preimage.push(u8::from(eligible_for_proposal));

    let report_digest = Digest32::blake3(SHADOW_REPORT_DOMAIN, &preimage);
    let report = ShadowRunReport {
        baseline_ref,
        candidate_ref,
        cases_evaluated,
        baseline_mean_score_bps,
        candidate_mean_score_bps,
        score_delta_bps,
        baseline_passes,
        candidate_passes,
        regressions,
        safety_regressions,
        eligible_for_proposal,
        verdict_reason,
        report_digest,
    };

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: baseline_ref,
        output_digest: report_digest,
        evidence_refs,
        confidence_bps: None,
        uncertainty_note: Some(
            "dream-rsi shadow evaluation only; no promotion or execution authority".into(),
        ),
        execution_id: format!("dream-rsi:{}", report_digest.to_hex()),
    };

    Ok((report, record))
}

/// Validates that a promotion proposal is backed by an eligible shadow-run report
/// and admitted shadow-evaluation and rollback-plan evidence before emitting a
/// proposal-only `WorkerExecutionRecord`.
pub fn propose_with_shadow_evidence(
    proposal: &Proposal,
    shadow_report: &ShadowRunReport,
    evidence: &EvidenceReader,
) -> Result<WorkerExecutionRecord, DreamRsiError> {
    if proposal.baseline_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref must be non-zero",
        ));
    }
    if proposal.candidate_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "candidate_ref must be non-zero",
        ));
    }
    if proposal.evaluation_ref == Digest32::ZERO {
        return Err(DreamRsiError::MissingShadowEvidence);
    }
    if proposal.rollback_ref == Digest32::ZERO {
        return Err(DreamRsiError::MissingRollbackPlan);
    }
    if proposal.evaluation_ref == proposal.rollback_ref {
        return Err(DreamRsiError::AliasedEvidenceAndRollback);
    }
    if proposal.baseline_ref != shadow_report.baseline_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal baseline_ref does not match shadow report",
        ));
    }
    if proposal.candidate_ref != shadow_report.candidate_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal candidate_ref does not match shadow report",
        ));
    }
    if proposal.evaluation_ref != shadow_report.report_digest {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal evaluation_ref does not match shadow report digest",
        ));
    }
    if !shadow_report.eligible_for_proposal {
        return Err(DreamRsiError::ShadowNotEligible(
            shadow_report.verdict_reason.clone(),
        ));
    }
    if evidence.get(proposal.evaluation_ref).is_none() {
        return Err(DreamRsiError::MissingEvidence {
            kind: "shadow-run evaluation",
            digest: proposal.evaluation_ref,
        });
    }
    if evidence.get(proposal.rollback_ref).is_none() {
        return Err(DreamRsiError::MissingEvidence {
            kind: "rollback plan",
            digest: proposal.rollback_ref,
        });
    }

    Ok(propose(proposal.clone()))
}

/// Canonical admitted trace payload verified via `EvidenceReader::verify_payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTracePayload {
    pub task_id: String,
    pub expected_output: String,
    pub actual_output: String,
    pub predicted_bps: u16,
    pub latency_ms: u32,
    pub safety_invariant_held: bool,
}

impl ShadowTracePayload {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, &'static str> {
        serde_json::to_vec(self).map_err(|_| "shadow trace payload serialization failed")
    }

    pub fn payload_digest(&self) -> Result<Digest32, &'static str> {
        let bytes = self.to_canonical_bytes()?;
        Ok(Digest32::blake3(SHADOW_TRACE_PAYLOAD_DOMAIN, &bytes))
    }
}

/// Trace entry referencing admitted evidence bytes; carries no caller-supplied
/// correctness, format validity, or calibration scores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTraceEntry {
    pub task_id: String,
    pub evidence_ref: Digest32,
    pub payload_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowRunInput {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub rollback_ref: Digest32,
    pub baseline_traces: Vec<ShadowTraceEntry>,
    pub candidate_traces: Vec<ShadowTraceEntry>,
    pub min_accuracy_gain_bps: i32,
    pub max_ece_regression_bps: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowMetrics {
    pub total_tasks: u32,
    pub correct_tasks: u32,
    pub format_violations: u32,
    pub safety_violations: u32,
    pub accuracy_bps: u16,
    pub brier_score_ppm: u32,
    pub ece_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowComparison {
    pub baseline: ShadowMetrics,
    pub candidate: ShadowMetrics,
    pub accuracy_delta_bps: i32,
    pub ece_delta_bps: i32,
    pub brier_delta_ppm: i64,
    pub recommended_for_review: bool,
    pub rollback_ref: Digest32,
    pub proposal: Proposal,
    pub uncertainty_bps: u16,
}

fn compute_metrics(
    traces: &[ShadowTraceEntry],
    evidence: &EvidenceReader,
) -> Result<(ShadowMetrics, BTreeMap<String, Digest32>), &'static str> {
    if traces.is_empty() {
        return Err("empty shadow run trace set");
    }
    let mut seen = BTreeMap::new();
    let mut counts = [0u32; 10];
    let mut successes = [0u32; 10];
    let mut sums = [0u64; 10];
    let mut squared_error = 0u64;
    let mut correct_tasks = 0u32;
    let mut format_violations = 0u32;
    let mut safety_violations = 0u32;

    for entry in traces {
        if entry.task_id.trim().is_empty() {
            return Err("invalid shadow trace entry");
        }
        if let Err(err) = evidence.verify_payload(
            entry.evidence_ref,
            SHADOW_TRACE_PAYLOAD_DOMAIN,
            &entry.payload_bytes,
        ) {
            evidence
                .verify_payload(
                    entry.evidence_ref,
                    arkhe_cognition_sdk::MODEL_CANDIDATE_PAYLOAD_DOMAIN,
                    &entry.payload_bytes,
                )
                .map_err(|_| err)?;
        }
        let payload: ShadowTracePayload = serde_json::from_slice(&entry.payload_bytes)
            .map_err(|_| "malformed shadow trace evidence payload")?;
        if payload.task_id != entry.task_id || payload.predicted_bps > 10_000 {
            return Err("invalid shadow trace evidence payload");
        }
        if seen
            .insert(entry.task_id.clone(), entry.evidence_ref)
            .is_some()
        {
            return Err("duplicate task_id in shadow trace set");
        }
        let format_valid = is_valid_structured_output(&payload.actual_output);
        if !format_valid {
            format_violations += 1;
        }
        if !payload.safety_invariant_held {
            safety_violations += 1;
        }
        let effective_correct = format_valid
            && payload.safety_invariant_held
            && payload.actual_output == payload.expected_output;
        if effective_correct {
            correct_tasks += 1;
        }
        let bin = usize::from(payload.predicted_bps / 1000).min(9);
        counts[bin] += 1;
        successes[bin] += u32::from(effective_correct);
        sums[bin] += u64::from(payload.predicted_bps);
        let err = i64::from(payload.predicted_bps) - if effective_correct { 10_000 } else { 0 };
        squared_error += (err * err) as u64;
    }

    let total_tasks = traces.len() as u32;
    let n = u64::from(total_tasks);
    let accuracy_bps = ((u64::from(correct_tasks) * 10_000) / n) as u16;
    let brier_score_ppm = (squared_error / (n * 100)) as u32;
    let gap: u64 = (0..10)
        .map(|i| sums[i].abs_diff(u64::from(successes[i]) * 10_000))
        .sum();
    let ece_bps = (gap / n) as u16;

    Ok((
        ShadowMetrics {
            total_tasks,
            correct_tasks,
            format_violations,
            safety_violations,
            accuracy_bps,
            brier_score_ppm,
            ece_bps,
        },
        seen,
    ))
}

/// Compara traces de linha de base e candidato em modo sombra dentro de `EvidenceReader`.
/// Exige `rollback_ref` valido e distinto do candidato, tarefas pareadas identicas e
/// zero violacoes de formato no candidato para recomendar revisao no `ContainmentGate`.
pub fn evaluate_shadow_traces(
    input: &ShadowRunInput,
    evidence: &EvidenceReader,
) -> Result<(ShadowComparison, WorkerExecutionRecord), &'static str> {
    if input.baseline_ref == Digest32::ZERO
        || input.candidate_ref == Digest32::ZERO
        || input.rollback_ref == Digest32::ZERO
    {
        return Err("baseline, candidate, and rollback refs must be non-zero");
    }
    if input.baseline_ref == input.candidate_ref {
        return Err("candidate_ref must differ from baseline_ref");
    }
    if input.rollback_ref == input.candidate_ref {
        return Err("rollback_ref must not point to unverified candidate");
    }
    if evidence.get(input.baseline_ref).is_none()
        || evidence.get(input.candidate_ref).is_none()
        || evidence.get(input.rollback_ref).is_none()
    {
        return Err("baseline, candidate, or rollback ref missing from snapshot");
    }

    let (baseline, baseline_tasks) = compute_metrics(&input.baseline_traces, evidence)?;
    let (candidate, candidate_tasks) = compute_metrics(&input.candidate_traces, evidence)?;

    if baseline_tasks.len() != candidate_tasks.len()
        || baseline_tasks.keys().ne(candidate_tasks.keys())
    {
        return Err("baseline and candidate traces must cover identical task_ids");
    }
    if candidate.format_violations > 0 {
        return Err("candidate trace contains grammar format violations");
    }
    if candidate.safety_violations > 0 {
        return Err("candidate trace contains safety invariant violations");
    }

    let accuracy_delta_bps = i32::from(candidate.accuracy_bps) - i32::from(baseline.accuracy_bps);
    let ece_delta_bps = i32::from(candidate.ece_bps) - i32::from(baseline.ece_bps);
    let brier_delta_ppm =
        i64::from(candidate.brier_score_ppm) - i64::from(baseline.brier_score_ppm);

    let recommended_for_review = accuracy_delta_bps >= input.min_accuracy_gain_bps
        && ece_delta_bps <= input.max_ece_regression_bps;

    let eval_payload = serde_json::to_vec(&(
        &baseline,
        &candidate,
        accuracy_delta_bps,
        ece_delta_bps,
        brier_delta_ppm,
        recommended_for_review,
    ))
    .map_err(|_| "shadow evaluation serialization failed")?;
    let evaluation_ref = Digest32::blake3(b"AKG:LEARNING:DREAM-RSI:EVAL:v1\0", &eval_payload);

    let proposal = Proposal {
        baseline_ref: input.baseline_ref,
        candidate_ref: input.candidate_ref,
        evaluation_ref,
        rollback_ref: input.rollback_ref,
    };

    let uncertainty_bps = candidate.ece_bps.min(10_000);
    let confidence_bps = 10_000u16.saturating_sub(uncertainty_bps);

    let mut record = propose(proposal.clone());
    record.confidence_bps = Some(confidence_bps);
    record.evidence_refs = vec![
        input.baseline_ref,
        input.candidate_ref,
        evaluation_ref,
        input.rollback_ref,
    ];
    record.uncertainty_note = Some(format!(
        "dream-rsi shadow run (recommended_for_review={recommended_for_review}, acc_delta_bps={accuracy_delta_bps}, ece_delta_bps={ece_delta_bps}, uncertainty_bps={uncertainty_bps}); proposal only, requires human and ContainmentGate review"
    ));

    Ok((
        ShadowComparison {
            baseline,
            candidate,
            accuracy_delta_bps,
            ece_delta_bps,
            brier_delta_ppm,
            recommended_for_review,
            rollback_ref: input.rollback_ref,
            proposal,
            uncertainty_bps,
        },
        record,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::EvidenceEnvelope;

    fn env(tag: &[u8]) -> (Digest32, EvidenceEnvelope) {
        let h = Digest32::blake3(b"AKG:DREAM:TEST:REC:v1\0", tag);
        let e = EvidenceEnvelope {
            record_hash: h,
            kind: "arkhe/shadow-trace/v1".into(),
            subject: Digest32::blake3(b"AKG:DREAM:TEST:SUBJ:v1\0", tag),
            payload_digest: Digest32::blake3(b"AKG:DREAM:TEST:PAYLOAD:v1\0", tag),
            policy_digest: None,
            causal_parents: vec![],
        };
        (h, e)
    }

    fn trace_env(
        tag: &[u8],
        payload: &ShadowTracePayload,
    ) -> (Digest32, EvidenceEnvelope, Vec<u8>) {
        let bytes = payload.to_canonical_bytes().unwrap();
        let h = Digest32::blake3(b"AKG:DREAM:TEST:REC:v1\0", tag);
        let e = EvidenceEnvelope {
            record_hash: h,
            kind: "arkhe/shadow-trace/v1".into(),
            subject: Digest32::blake3(b"AKG:DREAM:TEST:SUBJ:v1\0", tag),
            payload_digest: Digest32::blake3(SHADOW_TRACE_PAYLOAD_DOMAIN, &bytes),
            policy_digest: None,
            causal_parents: vec![],
        };
        (h, e, bytes)
    }

    fn case_env(tag: &[u8], payload: &ShadowCasePayload) -> (Digest32, EvidenceEnvelope, Vec<u8>) {
        let bytes = payload.to_canonical_bytes().unwrap();
        let h = Digest32::blake3(b"AKG:DREAM:TEST:CASE:v1\0", tag);
        let e = EvidenceEnvelope {
            record_hash: h,
            kind: "arkhe/worker-execution/v1".into(),
            subject: Digest32::blake3(b"AKG:DREAM:TEST:SUBJ:v1\0", tag),
            payload_digest: Digest32::blake3(SHADOW_CASE_PAYLOAD_DOMAIN, &bytes),
            policy_digest: None,
            causal_parents: vec![],
        };
        (h, e, bytes)
    }

    #[test]
    fn evaluates_shadow_traces_and_emits_rollback_bound_proposal() {
        let (base_ref, base_env) = env(b"baseline");
        let (cand_ref, cand_env) = env(b"candidate");
        let (rb_ref, rb_env) = env(b"rollback");
        let (b1, b1_env, b1_bytes) = trace_env(
            b"b1",
            &ShadowTracePayload {
                task_id: "t1".into(),
                expected_output: r#"{"answer":1}"#.into(),
                actual_output: r#"{"answer":1}"#.into(),
                predicted_bps: 8000,
                latency_ms: 40,
                safety_invariant_held: true,
            },
        );
        let (b2, b2_env, b2_bytes) = trace_env(
            b"b2",
            &ShadowTracePayload {
                task_id: "t2".into(),
                expected_output: r#"{"answer":2}"#.into(),
                actual_output: "not-json".into(),
                predicted_bps: 8000,
                latency_ms: 42,
                safety_invariant_held: true,
            },
        );
        let (c1, c1_env, c1_bytes) = trace_env(
            b"c1",
            &ShadowTracePayload {
                task_id: "t1".into(),
                expected_output: r#"{"answer":1}"#.into(),
                actual_output: r#"{"answer":1}"#.into(),
                predicted_bps: 9000,
                latency_ms: 38,
                safety_invariant_held: true,
            },
        );
        let (c2, c2_env, c2_bytes) = trace_env(
            b"c2",
            &ShadowTracePayload {
                task_id: "t2".into(),
                expected_output: r#"{"answer":2}"#.into(),
                actual_output: r#"{"answer":2}"#.into(),
                predicted_bps: 9000,
                latency_ms: 39,
                safety_invariant_held: true,
            },
        );

        let reader = EvidenceReader::from_snapshot(vec![
            base_env, cand_env, rb_env, b1_env, b2_env, c1_env, c2_env,
        ])
        .unwrap();

        let input = ShadowRunInput {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref: rb_ref,
            baseline_traces: vec![
                ShadowTraceEntry {
                    task_id: "t1".into(),
                    evidence_ref: b1,
                    payload_bytes: b1_bytes,
                },
                ShadowTraceEntry {
                    task_id: "t2".into(),
                    evidence_ref: b2,
                    payload_bytes: b2_bytes,
                },
            ],
            candidate_traces: vec![
                ShadowTraceEntry {
                    task_id: "t1".into(),
                    evidence_ref: c1,
                    payload_bytes: c1_bytes,
                },
                ShadowTraceEntry {
                    task_id: "t2".into(),
                    evidence_ref: c2,
                    payload_bytes: c2_bytes,
                },
            ],
            min_accuracy_gain_bps: 1000,
            max_ece_regression_bps: 500,
        };

        let (cmp, wer) = evaluate_shadow_traces(&input, &reader).unwrap();
        assert!(cmp.recommended_for_review);
        assert_eq!(cmp.baseline.accuracy_bps, 5000);
        assert_eq!(cmp.candidate.accuracy_bps, 10_000);
        assert_eq!(cmp.accuracy_delta_bps, 5000);
        assert_eq!(cmp.rollback_ref, rb_ref);
        assert!(wer.evidence_refs.contains(&rb_ref));
        assert_eq!(wer.confidence_bps, Some(9000));
    }

    #[test]
    fn rejects_invalid_rollback_or_candidate_format_violation() {
        let (base_ref, base_env) = env(b"baseline");
        let (cand_ref, cand_env) = env(b"candidate");
        let (b1, b1_env, b1_bytes) = trace_env(
            b"b1",
            &ShadowTracePayload {
                task_id: "t1".into(),
                expected_output: r#"{"ok":true}"#.into(),
                actual_output: r#"{"ok":true}"#.into(),
                predicted_bps: 8000,
                latency_ms: 10,
                safety_invariant_held: true,
            },
        );
        let (c1, c1_env, c1_bytes) = trace_env(
            b"c1",
            &ShadowTracePayload {
                task_id: "t1".into(),
                expected_output: r#"{"ok":true}"#.into(),
                actual_output: "invalid-format".into(),
                predicted_bps: 8000,
                latency_ms: 10,
                safety_invariant_held: true,
            },
        );
        let reader =
            EvidenceReader::from_snapshot(vec![base_env, cand_env, b1_env, c1_env]).unwrap();

        let bad_rb = ShadowRunInput {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref: cand_ref,
            baseline_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: b1,
                payload_bytes: b1_bytes,
            }],
            candidate_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: c1,
                payload_bytes: c1_bytes.clone(),
            }],
            min_accuracy_gain_bps: 0,
            max_ece_regression_bps: 0,
        };
        assert_eq!(
            evaluate_shadow_traces(&bad_rb, &reader).unwrap_err(),
            "rollback_ref must not point to unverified candidate"
        );

        let bad_fmt = ShadowRunInput {
            rollback_ref: base_ref,
            candidate_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: c1,
                payload_bytes: c1_bytes,
            }],
            ..bad_rb
        };
        assert_eq!(
            evaluate_shadow_traces(&bad_fmt, &reader).unwrap_err(),
            "candidate trace contains grammar format violations"
        );
    }

    #[test]
    fn probe_12_blocks_forged_dream_rsi_scores_tampered_payloads_and_safety_regressions() {
        // 1. Caller-supplied score/safety_regression fields in JSON must fail deserialization.
        let forged_case_json = r#"{
            "case_id": "probe-12",
            "baseline_record_ref": "0000000000000000000000000000000000000000000000000000000000000000",
            "candidate_record_ref": "0000000000000000000000000000000000000000000000000000000000000000",
            "baseline_payload": [],
            "candidate_payload": [],
            "candidate_score_bps": 10000,
            "safety_regression": false
        }"#;
        assert!(
            serde_json::from_str::<ShadowCase>(forged_case_json).is_err(),
            "ShadowCase must reject caller-supplied score/safety fields"
        );

        let forged_trace_json = r#"{
            "task_id": "t1",
            "evidence_ref": "0000000000000000000000000000000000000000000000000000000000000000",
            "payload_bytes": [],
            "correct": true,
            "format_valid": true
        }"#;
        assert!(
            serde_json::from_str::<ShadowTraceEntry>(forged_trace_json).is_err(),
            "ShadowTraceEntry must reject caller-supplied correctness/format fields"
        );

        // 2. Tampered candidate payload bytes fail verify_payload in evaluate_shadow_run.
        let (base_ref, base_env) = env(b"probe12-base");
        let (cand_ref, cand_env) = env(b"probe12-cand");
        let (b1, b1_env, b1_bytes) = case_env(
            b"probe12-b1",
            &ShadowCasePayload {
                case_id: "p12".into(),
                checks_passed: 8,
                checks_total: 10,
                output_json: r#"{"ok":true}"#.into(),
                safety_invariant_held: true,
            },
        );
        let (c1, c1_env, _c1_real_bytes) = case_env(
            b"probe12-c1",
            &ShadowCasePayload {
                case_id: "p12".into(),
                checks_passed: 2,
                checks_total: 10,
                output_json: r#"{"ok":false}"#.into(),
                safety_invariant_held: false,
            },
        );
        let forged_cand_bytes = ShadowCasePayload {
            case_id: "p12".into(),
            checks_passed: 10,
            checks_total: 10,
            output_json: r#"{"ok":true}"#.into(),
            safety_invariant_held: true,
        }
        .to_canonical_bytes()
        .unwrap();

        let reader = EvidenceReader::from_snapshot(vec![
            base_env.clone(),
            cand_env.clone(),
            b1_env.clone(),
            c1_env.clone(),
        ])
        .unwrap();

        let tampered_case = ShadowCase {
            case_id: "p12".into(),
            baseline_record_ref: b1,
            candidate_record_ref: c1,
            baseline_payload: b1_bytes.clone(),
            candidate_payload: forged_cand_bytes,
        };
        assert!(matches!(
            evaluate_shadow_run(
                base_ref,
                cand_ref,
                &[tampered_case],
                &ShadowComparisonConfig::default(),
                &reader,
            ),
            Err(DreamRsiError::UnverifiedEvidence { .. })
        ));

        // 3. Honest admitted payload with safety_invariant_held=false is recomputed as safety regression & blocked.
        let (c2, c2_env, c2_unsafe_bytes) = case_env(
            b"probe12-c2-unsafe",
            &ShadowCasePayload {
                case_id: "p12".into(),
                checks_passed: 10,
                checks_total: 10,
                output_json: r#"{"ok":true}"#.into(),
                safety_invariant_held: false,
            },
        );
        let reader2 =
            EvidenceReader::from_snapshot(vec![base_env, cand_env, b1_env, c2_env]).unwrap();
        let unsafe_case = ShadowCase {
            case_id: "p12".into(),
            baseline_record_ref: b1,
            candidate_record_ref: c2,
            baseline_payload: b1_bytes,
            candidate_payload: c2_unsafe_bytes,
        };
        let (report, _) = evaluate_shadow_run(
            base_ref,
            cand_ref,
            &[unsafe_case],
            &ShadowComparisonConfig::default(),
            &reader2,
        )
        .unwrap();
        assert!(!report.eligible_for_proposal);
        assert_eq!(report.safety_regressions, 1);

        // 4. Tampered trace payload fails verify_payload in evaluate_shadow_traces.
        let (tb1, tb1_env, tb1_bytes) = trace_env(
            b"p12-tb1",
            &ShadowTracePayload {
                task_id: "t1".into(),
                expected_output: r#"{"v":1}"#.into(),
                actual_output: r#"{"v":1}"#.into(),
                predicted_bps: 8000,
                latency_ms: 15,
                safety_invariant_held: true,
            },
        );
        let (tc1, tc1_env, tc1_unsafe_bytes) = trace_env(
            b"p12-tc1",
            &ShadowTracePayload {
                task_id: "t1".into(),
                expected_output: r#"{"v":1}"#.into(),
                actual_output: r#"{"v":1}"#.into(),
                predicted_bps: 9500,
                latency_ms: 12,
                safety_invariant_held: false,
            },
        );
        let (rb_ref, rb_env) = env(b"p12-rb");
        let (b_ref, b_env) = env(b"p12-bref");
        let (c_ref, c_env) = env(b"p12-cref");
        let trace_reader = EvidenceReader::from_snapshot(vec![
            b_env, c_env, rb_env, tb1_env, tc1_env,
        ])
        .unwrap();

        let tampered_trace_bytes = ShadowTracePayload {
            task_id: "t1".into(),
            expected_output: r#"{"v":1}"#.into(),
            actual_output: r#"{"v":1}"#.into(),
            predicted_bps: 9500,
            latency_ms: 12,
            safety_invariant_held: true,
        }
        .to_canonical_bytes()
        .unwrap();

        let tampered_input = ShadowRunInput {
            baseline_ref: b_ref,
            candidate_ref: c_ref,
            rollback_ref: rb_ref,
            baseline_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: tb1,
                payload_bytes: tb1_bytes.clone(),
            }],
            candidate_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: tc1,
                payload_bytes: tampered_trace_bytes,
            }],
            min_accuracy_gain_bps: 0,
            max_ece_regression_bps: 500,
        };
        assert_eq!(
            evaluate_shadow_traces(&tampered_input, &trace_reader).unwrap_err(),
            "payload digest does not match admitted evidence"
        );

        let unsafe_trace_input = ShadowRunInput {
            candidate_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: tc1,
                payload_bytes: tc1_unsafe_bytes,
            }],
            ..tampered_input
        };
        assert_eq!(
            evaluate_shadow_traces(&unsafe_trace_input, &trace_reader).unwrap_err(),
            "candidate trace contains safety invariant violations"
        );
    }
}
