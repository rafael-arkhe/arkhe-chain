//! Avaliacao Dream-RSI em modo sombra (shadow-run) comparando traces de linha de base
//! e candidato ancorados em `EvidenceReader`, com referencia obrigatoria de rollback.
//! Nao realiza fine-tuning online nem concede autorizacao de transicao protegida.

use crate::{propose, Proposal};
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceReader};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTraceEntry {
    pub task_id: String,
    pub evidence_ref: Digest32,
    pub correct: bool,
    pub format_valid: bool,
    pub predicted_bps: u16,
    pub latency_ms: u32,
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

    for entry in traces {
        if entry.task_id.trim().is_empty() || entry.predicted_bps > 10_000 {
            return Err("invalid shadow trace entry");
        }
        if entry.evidence_ref == Digest32::ZERO || evidence.get(entry.evidence_ref).is_none() {
            return Err("shadow trace evidence missing from snapshot");
        }
        if seen
            .insert(entry.task_id.clone(), entry.evidence_ref)
            .is_some()
        {
            return Err("duplicate task_id in shadow trace set");
        }
        if !entry.format_valid {
            format_violations += 1;
        }
        let effective_correct = entry.correct && entry.format_valid;
        if effective_correct {
            correct_tasks += 1;
        }
        let bin = usize::from(entry.predicted_bps / 1000).min(9);
        counts[bin] += 1;
        successes[bin] += u32::from(effective_correct);
        sums[bin] += u64::from(entry.predicted_bps);
        let err = i64::from(entry.predicted_bps) - if effective_correct { 10_000 } else { 0 };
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
pub fn evaluate_shadow_run(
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

    #[test]
    fn evaluates_shadow_run_and_emits_rollback_bound_proposal() {
        let (base_ref, base_env) = env(b"baseline");
        let (cand_ref, cand_env) = env(b"candidate");
        let (rb_ref, rb_env) = env(b"rollback");
        let (b1, b1_env) = env(b"b1");
        let (b2, b2_env) = env(b"b2");
        let (c1, c1_env) = env(b"c1");
        let (c2, c2_env) = env(b"c2");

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
                    correct: true,
                    format_valid: true,
                    predicted_bps: 8000,
                    latency_ms: 40,
                },
                ShadowTraceEntry {
                    task_id: "t2".into(),
                    evidence_ref: b2,
                    correct: false,
                    format_valid: false,
                    predicted_bps: 8000,
                    latency_ms: 42,
                },
            ],
            candidate_traces: vec![
                ShadowTraceEntry {
                    task_id: "t1".into(),
                    evidence_ref: c1,
                    correct: true,
                    format_valid: true,
                    predicted_bps: 9000,
                    latency_ms: 38,
                },
                ShadowTraceEntry {
                    task_id: "t2".into(),
                    evidence_ref: c2,
                    correct: true,
                    format_valid: true,
                    predicted_bps: 9000,
                    latency_ms: 39,
                },
            ],
            min_accuracy_gain_bps: 1000,
            max_ece_regression_bps: 500,
        };

        let (cmp, wer) = evaluate_shadow_run(&input, &reader).unwrap();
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
        let (b1, b1_env) = env(b"b1");
        let (c1, c1_env) = env(b"c1");
        let reader =
            EvidenceReader::from_snapshot(vec![base_env, cand_env, b1_env, c1_env]).unwrap();

        let bad_rb = ShadowRunInput {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref: cand_ref,
            baseline_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: b1,
                correct: true,
                format_valid: true,
                predicted_bps: 8000,
                latency_ms: 10,
            }],
            candidate_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: c1,
                correct: true,
                format_valid: true,
                predicted_bps: 8000,
                latency_ms: 10,
            }],
            min_accuracy_gain_bps: 0,
            max_ece_regression_bps: 0,
        };
        assert_eq!(
            evaluate_shadow_run(&bad_rb, &reader).unwrap_err(),
            "rollback_ref must not point to unverified candidate"
        );

        let bad_fmt = ShadowRunInput {
            rollback_ref: base_ref,
            candidate_traces: vec![ShadowTraceEntry {
                task_id: "t1".into(),
                evidence_ref: c1,
                correct: false,
                format_valid: false,
                predicted_bps: 8000,
                latency_ms: 10,
            }],
            ..bad_rb
        };
        assert_eq!(
            evaluate_shadow_run(&bad_fmt, &reader).unwrap_err(),
            "candidate trace contains grammar format violations"
        );
    }
}
