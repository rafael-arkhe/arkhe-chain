#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub mod attention_schema;
pub mod gate;
pub mod gwt_hot;
pub mod self_model;

pub use attention_schema::{
    pearson_correlation, AstDissociationConfig, AstDissociationCriteria, AstDissociationError,
    AstDissociationReport, AttentionLesionReport, AttentionLesionTarget,
    AttentionProcessObservation, AttentionRegimeEnvelope, AttentionRegimeShiftDetector,
    AttentionRegimeShiftReason, AttentionRegimeVerdict, AttentionSchemaSelfModel,
    AttentionSchemaSnapshot, AttentionSchemaStatus, CalibratedAttentionRegimeDetector,
    CompetingSignal, ControlTransition, LiveAcalTelemetryAdapter, LiveAstTelemetryAdapter,
    LiveAttentionTelemetryTrace, ProcessSelfReport, RegimeMetricStats, SeedDissociationMetrics,
    SelfModelScope, WelchComparison, CANONICAL_AST_SEEDS, CANONICAL_EPISODE_STEPS,
    PROVISIONAL_MAX_FIRST_ORDER_DRIFT, PROVISIONAL_MIN_CALIBRATION_DROP,
    PROVISIONAL_MIN_CORRELATION_DROP, PROVISIONAL_OOD_MAX_COMPETING_SIGNALS,
    PROVISIONAL_OOD_MAX_COMPETITION_DRIFT_BPS, PROVISIONAL_OOD_MAX_FOCUS_SHARE_DRIFT_BPS,
    PROVISIONAL_OOD_MAX_SIGNAL_NOISE, PROVISIONAL_OOD_MIN_FOCUS_SHARE_BPS,
    PROVISIONAL_SCHEMA_TRACKING_ALPHA,
};
pub use gate::{
    compute_weights_hash, evaluate_phi_c_boundary, is_forbidden_scope, targets_protected_authority,
    AlignmentMetricsE6, Camada0ConstitutionAnchor, ConstitutionalEnforcementMode,
    ConstitutionalTransitionCheck, GateDecision, GateError, GateLedgerEntry, GatePolicy,
    GateProposal, GateStateSnapshot, JurisdictionCheckResult, JurisdictionEvaluator,
    JurisdictionViolation, LedgerEntry, MetacognitiveGate, NonPredatoryCheckResult,
    NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict, WeightPayload, WeightTensor,
    AUTHORIZED_FOR_INTEGRATION, CAMADA0_CONSTITUTION_PATH, CAMADA0_CONSTITUTION_POLICY_ID,
    CAMADA0_CONSTITUTION_SCHEMA, CAMADA0_CONSTITUTION_V1_JSON, DEFAULT_ALLOWED_SCOPES,
    FORBIDDEN_AUTHORITY_TOKENS, FORBIDDEN_SCOPE_TOKENS, GAP1_LOWER, GAP1_UPPER,
    PREDATORY_TRANSITION_TOKENS, REJECTED_AGI_INVARIANT_VIOLATION, REJECTED_APPROVAL_REPLAY,
    REJECTED_AUTHORITY_VIOLATION, REJECTED_BUDGET_EXHAUSTED, REJECTED_CATASTROPHIC_FORGETTING_RISK,
    REJECTED_CUMULATIVE_BUDGET_EXCEEDED, REJECTED_DELTA_NORM_VIOLATION, REJECTED_FALSIFIED_METRICS,
    REJECTED_FORMAL_INVARIANT_VIOLATION, REJECTED_GOAL_DRIFT_EXCEEDED, REJECTED_INVALID_METRICS,
    REJECTED_JURISDICTION_VIOLATION, REJECTED_LEAN_ALIGNMENT_VIOLATION, REJECTED_LEAN_BRIDGE_ERROR,
    REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND,
    REJECTED_PREFERENCE_INCONSISTENT, REJECTED_STALE_PREDECESSOR, REJECTED_UNVERIFIED_FORGETTING,
    STATUS_AUTHORIZED,
};
pub use gwt_hot::{
    AccessMarker, AttendedStatus, BaselineCalibrationConfig, BaselineCalibrationError,
    BroadcastEvent, BroadcastToMetacognition, FalsificationCriteria, LesionReport,
    LiveBroadcastTelemetryTrace, LiveGwtHotTelemetryAdapter, LiveTelemetrySignal,
    NoiseThresholdBaselineReport, NoiseThresholdCalibrator, RegimeNoiseStats, TauEpistemicStatus,
    CANONICAL_BASELINE_SEEDS, MIN_BASELINE_SEEDS, NOISE_THRESHOLD,
};

use self_model::{CalibrationReport, HistoryStatus, CALIBRATION_REPORT_KIND};

/// Valida em modo fail-closed que um limiar de p-valor `f64` é finito e pertence
/// ao intervalo aberto `(0.0, 1.0)`.
pub(crate) fn validate_p_value_threshold(value: f64, field: &str) -> Result<(), String> {
    if !value.is_finite() || value <= 0.0 || value >= 1.0 {
        return Err(format!(
            "{field} deve ser finito e estar no intervalo aberto (0.0, 1.0)"
        ));
    }
    Ok(())
}

/// Valida em modo fail-closed que um limiar `f64` é finito e pertence ao
/// intervalo fechado `[0.0, 1.0]`.
pub(crate) fn validate_unit_interval_threshold(value: f64, field: &str) -> Result<(), String> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(format!(
            "{field} deve ser finito e estar no intervalo fechado [0.0, 1.0]"
        ));
    }
    Ok(())
}

/// Valida em modo fail-closed que um limiar `f64` é finito e pertence ao
/// intervalo semifechado `(0.0, upper]`.
pub(crate) fn validate_positive_bounded_threshold(
    value: f64,
    upper: f64,
    field: &str,
) -> Result<(), String> {
    if !upper.is_finite() || upper <= 0.0 || !value.is_finite() || value <= 0.0 || value > upper {
        return Err(format!(
            "{field} deve ser finito e estar no intervalo semifechado (0.0, {upper}]"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelfAssessment {
    pub confidence_bps: Option<u16>,
    pub evidence_coverage_bps: Option<u16>,
    pub brier_score_ppm: Option<u32>,
    pub expected_calibration_error_bps: Option<u16>,
    pub calibration_status: self_model::HistoryStatus,
    pub sample_count: u32,
    pub uncertainty: String,
}

/// Optional host-supplied persisted calibration snapshot and immutable evidence
/// reader for constant-time empirical assessment.
pub struct CalibrationSnapshotContext<'a> {
    pub report: Option<&'a CalibrationReport>,
    pub predicted_bps: u16,
    pub evidence: &'a EvidenceReader,
}

/// Unified metacognitive assessment that verifies an optional persisted
/// `CalibrationReport` against an immutable `EvidenceReader` snapshot in
/// constant time, deriving empirical `confidence_bps` and
/// `evidence_coverage_bps` or failing closed to `None`.
pub fn assess_with_snapshot(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
    context: Option<CalibrationSnapshotContext<'_>>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    let mut record_refs = evidence_refs.clone();
    let assessment = match context {
        None => SelfAssessment {
            confidence_bps: None,
            evidence_coverage_bps: None,
            brier_score_ppm: None,
            expected_calibration_error_bps: None,
            calibration_status: HistoryStatus::InsufficientHistory,
            sample_count: 0,
            uncertainty:
                "uncalibrated: references alone establish neither correctness nor coverage".into(),
        },
        Some(ctx) => {
            let coverage = if evidence_refs.is_empty() {
                None
            } else {
                let verified = evidence_refs
                    .iter()
                    .filter(|digest| {
                        **digest != Digest32::ZERO && ctx.evidence.get(**digest).is_some()
                    })
                    .count() as u64;
                Some(((verified * 10_000) / (evidence_refs.len() as u64)) as u16)
            };

            if ctx.predicted_bps > 10_000 {
                SelfAssessment {
                    confidence_bps: None,
                    evidence_coverage_bps: coverage,
                    brier_score_ppm: None,
                    expected_calibration_error_bps: None,
                    calibration_status: HistoryStatus::InsufficientHistory,
                    sample_count: 0,
                    uncertainty: "uncalibrated: candidate predicted_bps exceeds 10000".into(),
                }
            } else if let Some(report) = ctx.report {
                let expected_digest = report.object_digest();
                let verified_envelope = report.cohort() != Digest32::ZERO
                    && report.history_digest() != Digest32::ZERO
                    && ctx.evidence.get(expected_digest).is_some_and(|env| {
                        env.kind == CALIBRATION_REPORT_KIND
                            && env.record_hash == expected_digest
                            && env.payload_digest == expected_digest
                            && env.subject == report.cohort()
                    });

                if !verified_envelope {
                    SelfAssessment {
                        confidence_bps: None,
                        evidence_coverage_bps: coverage,
                        brier_score_ppm: None,
                        expected_calibration_error_bps: None,
                        calibration_status: HistoryStatus::InsufficientHistory,
                        sample_count: 0,
                        uncertainty: "uncalibrated: calibration report digest verification failed against evidence snapshot".into(),
                    }
                } else {
                    if !record_refs.contains(&expected_digest) {
                        record_refs.push(expected_digest);
                    }
                    let history_hex = report.history_digest().to_hex();
                    let sample_count = report.count();
                    let brier_score_ppm = report.brier_score_ppm();
                    let expected_calibration_error_bps = report.expected_calibration_error_bps();
                    let calibration_status = report.status();
                    let (confidence_bps, uncertainty) = match calibration_status {
                        HistoryStatus::InsufficientHistory => (
                            None,
                            format!(
                                "uncalibrated: insufficient history (history_digest={history_hex}, samples={sample_count}, minimum_samples={})",
                                report.minimum_samples()
                            ),
                        ),
                        HistoryStatus::DescriptiveMetricsAvailable => {
                            let bin_idx = usize::from(ctx.predicted_bps / 1000).min(9);
                            match report.bins().get(bin_idx).filter(|bin| {
                                bin.lower_bps <= ctx.predicted_bps
                                    && ctx.predicted_bps <= bin.upper_bps_inclusive
                            }) {
                                Some(bin) => match bin.observed_success_bps {
                                    Some(observed_bps) => (
                                        Some(observed_bps),
                                        format!(
                                            "empirical bin calibration from persisted snapshot (history_digest={history_hex}, samples={sample_count}, bin={}..={}bps, bin_samples={})",
                                            bin.lower_bps, bin.upper_bps_inclusive, bin.count
                                        ),
                                    ),
                                    None => (
                                        None,
                                        format!(
                                            "uncalibrated: matching prediction bin has no resolved samples (history_digest={history_hex}, samples={sample_count})"
                                        ),
                                    ),
                                },
                                None => (
                                    None,
                                    format!(
                                        "uncalibrated: calibration report missing matching bin (history_digest={history_hex}, samples={sample_count})"
                                    ),
                                ),
                            }
                        }
                    };
                    SelfAssessment {
                        confidence_bps,
                        evidence_coverage_bps: coverage,
                        brier_score_ppm,
                        expected_calibration_error_bps,
                        calibration_status,
                        sample_count,
                        uncertainty,
                    }
                }
            } else {
                SelfAssessment {
                    confidence_bps: None,
                    evidence_coverage_bps: coverage,
                    brier_score_ppm: None,
                    expected_calibration_error_bps: None,
                    calibration_status: HistoryStatus::InsufficientHistory,
                    sample_count: 0,
                    uncertainty: "uncalibrated: no persisted calibration snapshot available".into(),
                }
            }
        }
    };

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs: record_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
        formal_invariant_proof: None,
    };
    (assessment, record)
}

/// Cohort history supplied by the host to empirically calibrate an assessment
/// against resolved predictions in `self_model`.
pub struct CalibrationContext<'a> {
    pub cohort: Digest32,
    pub minimum_samples: u32,
    pub samples: &'a [self_model::ResolvedPrediction],
    pub evidence: &'a EvidenceReader,
}

/// Evaluates an execution against an optional resolved cohort history.
///
/// - When `calibration` is `None`, returns uncalibrated `None` confidence and
///   coverage without inventing scores from raw references.
/// - When `calibration` is `Some`, delegates to `self_model::calibrate_history`:
///   - If `count >= minimum_samples` (`DescriptiveMetricsAvailable`), computes
///     empirical Brier and ECE metrics and bounded calibrated `confidence_bps`
///     on both `SelfAssessment` and `WorkerExecutionRecord`.
///   - If `count < minimum_samples` (`InsufficientHistory`), returns
///     `confidence_bps: None` with an explicit insufficient-history note.
pub fn assess_with_calibration(
    input_digest: Digest32,
    output_digest: Digest32,
    mut evidence_refs: Vec<Digest32>,
    calibration: Option<&CalibrationContext<'_>>,
) -> Result<(SelfAssessment, WorkerExecutionRecord), &'static str> {
    let assessment = match calibration {
        None => SelfAssessment {
            confidence_bps: None,
            evidence_coverage_bps: None,
            brier_score_ppm: None,
            expected_calibration_error_bps: None,
            calibration_status: self_model::HistoryStatus::InsufficientHistory,
            sample_count: 0,
            uncertainty:
                "uncalibrated: references alone establish neither correctness nor coverage".into(),
        },
        Some(ctx) => {
            let (report, calib_record) = self_model::calibrate_history(
                ctx.cohort,
                ctx.minimum_samples,
                ctx.samples,
                ctx.evidence,
            )?;
            if !evidence_refs.contains(&calib_record.output_digest) {
                evidence_refs.push(calib_record.output_digest);
            }
            let count = report.count();
            let brier = report.brier_score_ppm();
            let ece = report.expected_calibration_error_bps();
            match report.status() {
                self_model::HistoryStatus::DescriptiveMetricsAvailable => {
                    let brier_ppm = brier.unwrap_or(1_000_000);
                    let ece_bps = ece.unwrap_or(10_000);
                    let brier_skill_bps =
                        ((1_000_000u32.saturating_sub(brier_ppm)) / 100).min(10_000) as u16;
                    let ece_bound_bps = 10_000u16.saturating_sub(ece_bps);
                    let calibrated_confidence = brier_skill_bps.min(ece_bound_bps);
                    SelfAssessment {
                        confidence_bps: Some(calibrated_confidence),
                        evidence_coverage_bps: Some(10_000),
                        brier_score_ppm: Some(brier_ppm),
                        expected_calibration_error_bps: Some(ece_bps),
                        calibration_status: self_model::HistoryStatus::DescriptiveMetricsAvailable,
                        sample_count: count,
                        uncertainty: format!(
                            "calibrated_cohort: n={count} brier_ppm={brier_ppm} ece_bps={ece_bps}; descriptive cohort calibration only, no execution authority"
                        ),
                    }
                }
                self_model::HistoryStatus::InsufficientHistory => {
                    let coverage = if count == 0 {
                        None
                    } else {
                        Some(
                            ((u64::from(count) * 10_000) / u64::from(ctx.minimum_samples))
                                .min(10_000) as u16,
                        )
                    };
                    SelfAssessment {
                        confidence_bps: None,
                        evidence_coverage_bps: coverage,
                        brier_score_ppm: brier,
                        expected_calibration_error_bps: ece,
                        calibration_status: self_model::HistoryStatus::InsufficientHistory,
                        sample_count: count,
                        uncertainty: format!(
                            "insufficient_history: {count} of {} resolved cohort samples; calibrated confidence unavailable",
                            ctx.minimum_samples
                        ),
                    }
                }
            }
        }
    };

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
        formal_invariant_proof: None,
    };
    Ok((assessment, record))
}

/// Cohort-backed metacognition assessment hydrated from a host-authenticated
/// immutable `EvidenceReader` snapshot for a specific candidate `predicted_bps`.
///
/// Populates `confidence_bps` only when `CalibrationReport::status()` is
/// `HistoryStatus::DescriptiveMetricsAvailable` and the candidate bin has at
/// least one resolved sample. Never converts `None` to `0` and never grants
/// execution authority outside `ContainmentGate`.
#[allow(clippy::too_many_arguments)]
pub fn assess_cohort_with_calibration(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
    cohort: Digest32,
    predicted_bps: u16,
    minimum_samples: u32,
    samples: &[self_model::ResolvedPrediction],
    evidence: &EvidenceReader,
) -> Result<
    (
        SelfAssessment,
        self_model::CalibrationReport,
        WorkerExecutionRecord,
    ),
    &'static str,
> {
    if predicted_bps > 10_000 {
        return Err("invalid predicted_bps");
    }
    let (report, cal_record) =
        self_model::calibrate_history(cohort, minimum_samples, samples, evidence)?;
    let bin_index = usize::from(predicted_bps / 1000).min(9);
    let confidence_bps =
        if report.status() == self_model::HistoryStatus::DescriptiveMetricsAvailable {
            let bin = &report.bins()[bin_index];
            if bin.count > 0 {
                bin.observed_success_bps
            } else {
                None
            }
        } else {
            None
        };
    let evidence_coverage_bps = if evidence_refs.is_empty() {
        None
    } else {
        let present = evidence_refs
            .iter()
            .filter(|digest| evidence.get(**digest).is_some())
            .count();
        Some(((present as u64) * 10_000 / (evidence_refs.len() as u64)) as u16)
    };
    let report_digest = report.object_digest();
    let uncertainty = match (report.status(), confidence_bps) {
        (self_model::HistoryStatus::InsufficientHistory, _) => format!(
            "insufficient cohort history (count={}, minimum_samples={}); calibration_report={}",
            report.count(),
            minimum_samples,
            report_digest.to_hex()
        ),
        (self_model::HistoryStatus::DescriptiveMetricsAvailable, None) => format!(
            "calibrated cohort has empty bin {} for predicted_bps={}; calibration_report={}",
            bin_index,
            predicted_bps,
            report_digest.to_hex()
        ),
        (self_model::HistoryStatus::DescriptiveMetricsAvailable, Some(_)) => format!(
            "descriptive cohort calibration (count={}, bin={}); calibration_report={}",
            report.count(),
            bin_index,
            report_digest.to_hex()
        ),
    };
    let mut seen = HashSet::with_capacity(evidence_refs.len() + cal_record.evidence_refs.len());
    let mut bound_refs = Vec::with_capacity(evidence_refs.len() + cal_record.evidence_refs.len());
    for digest in evidence_refs.into_iter().chain(cal_record.evidence_refs) {
        if seen.insert(digest) {
            bound_refs.push(digest);
        }
    }
    let assessment = SelfAssessment {
        confidence_bps,
        evidence_coverage_bps,
        brier_score_ppm: report.brier_score_ppm(),
        expected_calibration_error_bps: report.expected_calibration_error_bps(),
        calibration_status: report.status(),
        sample_count: report.count(),
        uncertainty,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs: bound_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
        formal_invariant_proof: None,
    };
    Ok((assessment, report, record))
}

/// Número padrão de seeds determinísticas do benchmark de overhead ACAL (`n = 32 >= 20`).
pub const ACAL_BENCH_DEFAULT_SEEDS: usize = CANONICAL_BASELINE_SEEDS;

/// Número padrão de iterações por seed em cada cenário de benchmark ACAL.
pub const ACAL_BENCH_DEFAULT_ITERATIONS_PER_SEED: usize = 64;

/// Número padrão de threads concorrentes no cenário de contenção de `Mutex`.
pub const ACAL_BENCH_DEFAULT_CONCURRENT_THREADS: usize = 4;

/// Orçamento provisório (`HIPÓTESE`) de latência p95 em microssegundos para
/// `ingest_acal_into_gate` em execução single-thread.
pub const ACAL_BENCH_INGEST_P95_BUDGET_US: u64 = 1_500;

/// Orçamento provisório (`HIPÓTESE`) de latência p99 em microssegundos para
/// `ingest_acal_into_gate` em execução single-thread.
pub const ACAL_BENCH_INGEST_P99_BUDGET_US: u64 = 3_000;

/// Orçamento provisório (`HIPÓTESE`) de latência p95 em microssegundos para
/// `observe_proposal_with_acal` em execução single-thread.
pub const ACAL_BENCH_OBSERVE_P95_BUDGET_US: u64 = 1_500;

/// Orçamento provisório (`HIPÓTESE`) de latência p99 em microssegundos para
/// `observe_proposal_with_acal` em execução single-thread.
pub const ACAL_BENCH_OBSERVE_P99_BUDGET_US: u64 = 3_000;

/// Orçamento provisório (`HIPÓTESE`) de latência p95 em microssegundos sob
/// contenção multi-thread no `Mutex` compartilhado de monitoramento ACAL.
pub const ACAL_BENCH_CONTENDED_P95_BUDGET_US: u64 = 5_000;

/// Orçamento provisório (`HIPÓTESE`) de latência p99 em microssegundos sob
/// contenção multi-thread no `Mutex` compartilhado de monitoramento ACAL.
pub const ACAL_BENCH_CONTENDED_P99_BUDGET_US: u64 = 10_000;

/// Limites explícitos de orçamento de latência por operação ACAL (em microssegundos).
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
/// Os limiares padrão são provisórios ([`TauEpistemicStatus::Hipotese`]) para
/// detecção de regressões em CI; não substituem qualificação em hardware alvo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalOperationBudget {
    /// Limite superior permitido para latência p95 em microssegundos (`> 0`).
    pub p95_max_us: u64,
    /// Limite superior permitido para latência p99 em microssegundos (`>= p95_max_us`).
    pub p99_max_us: u64,
}

impl AcalOperationBudget {
    /// Valida a coerência interna do orçamento em modo fail-closed.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.p95_max_us == 0 || self.p99_max_us == 0 {
            return Err("orçamento ACAL exige limites p95_max_us e p99_max_us > 0");
        }
        if self.p95_max_us > self.p99_max_us {
            return Err("orçamento ACAL inválido: p95_max_us excede p99_max_us");
        }
        Ok(())
    }

    /// Verifica em modo fail-closed se as latências observadas (`p95_us`, `p99_us`)
    /// respeitam os limites configurados.
    pub fn check_latency_us(&self, p95_us: u64, p99_us: u64) -> Result<(), &'static str> {
        self.validate()?;
        if p95_us > self.p95_max_us {
            return Err("latência p95 ACAL excedeu o orçamento configurado");
        }
        if p99_us > self.p99_max_us {
            return Err("latência p99 ACAL excedeu o orçamento configurado");
        }
        Ok(())
    }
}

/// Configuração reproduzível de carga e orçamento para benchmarks de overhead ACAL.
///
/// Define parâmetros determinísticos (múltiplas seeds `>= MIN_BASELINE_SEEDS`,
/// iterações por seed e concorrência multi-thread) e limites explícitos por operação
/// sem dependências externas.
///
/// # Disciplina epistemológica (τ)
/// - As medições geradas em memória são classificadas como **`DERIVADO`**
///   ([`TauEpistemicStatus::DerivadoSimulacaoEmMemoria`]).
/// - Os limites de orçamento são classificados como **`HIPÓTESE`**
///   ([`TauEpistemicStatus::Hipotese`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalBenchmarkScenario {
    /// Quantidade de seeds determinísticas (`>= MIN_BASELINE_SEEDS`).
    pub seed_count: usize,
    /// Seed inicial usada para derivar a sequência reproduzível de seeds.
    pub initial_seed: u64,
    /// Número de avaliações executadas por seed em cada cenário.
    pub iterations_per_seed: usize,
    /// Quantidade de threads simultâneas no cenário de contenção de `Mutex` (`>= 2`).
    pub concurrent_threads: usize,
    /// Orçamento de latência para `ingest_acal_into_gate` (single-thread).
    pub ingest_budget: AcalOperationBudget,
    /// Orçamento de latência para `observe_proposal_with_acal` (single-thread).
    pub observe_budget: AcalOperationBudget,
    /// Orçamento de latência sob contenção concorrente no `Mutex` compartilhado.
    pub contended_budget: AcalOperationBudget,
}

impl AcalBenchmarkScenario {
    /// Retorna a configuração canônica reproduzível do benchmark de overhead ACAL.
    pub const fn canonical() -> Self {
        Self {
            seed_count: ACAL_BENCH_DEFAULT_SEEDS,
            initial_seed: 0xA11C_0DE5_0000_0001,
            iterations_per_seed: ACAL_BENCH_DEFAULT_ITERATIONS_PER_SEED,
            concurrent_threads: ACAL_BENCH_DEFAULT_CONCURRENT_THREADS,
            ingest_budget: AcalOperationBudget {
                p95_max_us: ACAL_BENCH_INGEST_P95_BUDGET_US,
                p99_max_us: ACAL_BENCH_INGEST_P99_BUDGET_US,
            },
            observe_budget: AcalOperationBudget {
                p95_max_us: ACAL_BENCH_OBSERVE_P95_BUDGET_US,
                p99_max_us: ACAL_BENCH_OBSERVE_P99_BUDGET_US,
            },
            contended_budget: AcalOperationBudget {
                p95_max_us: ACAL_BENCH_CONTENDED_P95_BUDGET_US,
                p99_max_us: ACAL_BENCH_CONTENDED_P99_BUDGET_US,
            },
        }
    }

    /// Classificação epistemológica τ das medições produzidas por este cenário.
    pub const fn measurement_tau_status(&self) -> TauEpistemicStatus {
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria
    }

    /// Classificação epistemológica τ dos limiares de orçamento deste cenário.
    pub const fn budget_tau_status(&self) -> TauEpistemicStatus {
        TauEpistemicStatus::Hipotese
    }

    /// Valida os parâmetros de carga e orçamento em modo fail-closed.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.seed_count < MIN_BASELINE_SEEDS {
            return Err("AcalBenchmarkScenario exige seed_count >= MIN_BASELINE_SEEDS");
        }
        if self.iterations_per_seed == 0 {
            return Err("AcalBenchmarkScenario exige iterations_per_seed >= 1");
        }
        if self.concurrent_threads < 2 {
            return Err("AcalBenchmarkScenario exige concurrent_threads >= 2");
        }
        self.ingest_budget.validate()?;
        self.observe_budget.validate()?;
        self.contended_budget.validate()?;
        Ok(())
    }

    /// Gera a sequência determinística de seeds do cenário usando passo fixo SplitMix64.
    pub fn seeds(&self) -> Vec<u64> {
        let mut out = Vec::with_capacity(self.seed_count);
        let mut state = self.initial_seed;
        for _ in 0..self.seed_count {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            out.push(z ^ (z >> 31));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_acal_benchmark_scenario_validates_and_is_deterministic() {
        let scenario = AcalBenchmarkScenario::canonical();
        assert!(scenario.validate().is_ok());
        assert!(scenario.seed_count >= MIN_BASELINE_SEEDS);
        assert_eq!(scenario.seeds(), scenario.seeds());
        assert_eq!(scenario.seeds().len(), scenario.seed_count);
        assert_eq!(
            scenario.measurement_tau_status(),
            TauEpistemicStatus::DerivadoSimulacaoEmMemoria
        );
        assert_eq!(scenario.budget_tau_status(), TauEpistemicStatus::Hipotese);
    }

    #[test]
    fn acal_benchmark_scenario_rejects_invalid_config_and_budget_breach_fail_closed() {
        let mut low_seeds = AcalBenchmarkScenario::canonical();
        low_seeds.seed_count = MIN_BASELINE_SEEDS - 1;
        assert!(low_seeds.validate().is_err());

        let mut single_thread_contention = AcalBenchmarkScenario::canonical();
        single_thread_contention.concurrent_threads = 1;
        assert!(single_thread_contention.validate().is_err());

        let mut inverted_budget = AcalBenchmarkScenario::canonical();
        inverted_budget.ingest_budget = AcalOperationBudget {
            p95_max_us: 2_000,
            p99_max_us: 1_000,
        };
        assert!(inverted_budget.validate().is_err());

        let budget = AcalBenchmarkScenario::canonical().observe_budget;
        assert!(budget.check_latency_us(100, 200).is_ok());
        assert!(budget.check_latency_us(budget.p95_max_us + 1, 200).is_err());
        assert!(budget.check_latency_us(100, budget.p99_max_us + 1).is_err());
    }

    #[test]
    fn shared_f64_threshold_validators_reject_non_finite_and_out_of_range_values() {
        assert!(validate_p_value_threshold(0.05, "max_p_value").is_ok());
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.01,
            0.0,
            1.0,
            1.5,
        ] {
            assert!(validate_p_value_threshold(bad, "max_p_value").is_err());
        }

        for ok in [0.0, 0.5, 1.0] {
            assert!(validate_unit_interval_threshold(ok, "unit").is_ok());
        }
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.001, 1.001] {
            assert!(validate_unit_interval_threshold(bad, "unit").is_err());
        }

        for ok in [0.01, 1.0, 2.0] {
            assert!(validate_positive_bounded_threshold(ok, 2.0, "drop").is_ok());
        }
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 0.0, 2.001] {
            assert!(validate_positive_bounded_threshold(bad, 2.0, "drop").is_err());
        }
        assert!(validate_positive_bounded_threshold(0.5, f64::NAN, "drop").is_err());
        assert!(validate_positive_bounded_threshold(0.5, 0.0, "drop").is_err());
    }
}
