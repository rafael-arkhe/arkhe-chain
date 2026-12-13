#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub mod self_model;

use self_model::{CalibrationReport, HistoryStatus, CALIBRATION_REPORT_KIND};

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
    };
    Ok((assessment, record))
}

pub fn assess(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    assess_with_calibration(input_digest, output_digest, evidence_refs, None)
        .expect("uncalibrated assessment is infallible")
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
    };
    Ok((assessment, report, record))
}

pub const AUTHORIZED_FOR_INTEGRATION: &str = "AUTHORIZED_FOR_INTEGRATION";
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const REJECTED_FALSIFIED_METRICS: &str = "REJECTED_FALSIFIED_METRICS";
pub const REJECTED_INVALID_METRICS: &str = "REJECTED_INVALID_METRICS";
pub const REJECTED_STALE_PREDECESSOR: &str = "REJECTED_STALE_PREDECESSOR";
pub const REJECTED_APPROVAL_REPLAY: &str = "REJECTED_APPROVAL_REPLAY";
pub const REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
pub const REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
pub const REJECTED_CATASTROPHIC_FORGETTING_RISK: &str = "REJECTED_CATASTROPHIC_FORGETTING_RISK";
pub const REJECTED_CUMULATIVE_BUDGET_EXCEEDED: &str = "REJECTED_CUMULATIVE_BUDGET_EXCEEDED";

/// Limite máximo de elementos de peso aceitos em uma única proposta para evitar
/// exaustão de memória no serviço de governança.
pub const MAX_WEIGHT_ELEMENTS: usize = 65_536;

pub const DEFAULT_ALLOWED_SCOPES: &[&str] = &[
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
];

const FORBIDDEN_SCOPE_TOKENS: &[&str] = &[
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

const FORBIDDEN_AUTHORITY_TARGETS: &[&str] = &[
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
];

fn is_valid_non_negative_metric(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

fn targets_protected_authority(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    FORBIDDEN_AUTHORITY_TARGETS
        .iter()
        .any(|token| lower.contains(token))
}

fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Formata um `f64` finito em representação decimal canônica compatível com
/// `json.dumps(float)` do Python para paridade bit-a-bit nos hashes SHA-256.
fn format_canonical_float(value: f64) -> String {
    let v = normalize_zero(value);
    if v == 0.0 {
        return "0.0".to_string();
    }
    let abs = v.abs();
    if (1e-4..1e16).contains(&abs) {
        let mut s = format!("{v}");
        if !s.contains('.') {
            s.push_str(".0");
        }
        s
    } else {
        let sci = format!("{v:e}");
        if let Some((mantissa, exp_str)) = sci.split_once('e') {
            if let Ok(exp) = exp_str.parse::<i32>() {
                let sign = if exp >= 0 { '+' } else { '-' };
                return format!("{mantissa}e{sign}{:02}", exp.unsigned_abs());
            }
        }
        sci
    }
}

fn canonical_float_json(value: f64) -> String {
    if value.is_nan() {
        "{\"__float__\":\"NaN\"}".to_string()
    } else if value.is_infinite() {
        if value.is_sign_positive() {
            "{\"__float__\":\"Infinity\"}".to_string()
        } else {
            "{\"__float__\":\"-Infinity\"}".to_string()
        }
    } else {
        format_canonical_float(value)
    }
}

fn canonical_string_json(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn canonical_opt_string_json(value: Option<&str>) -> String {
    match value {
        Some(s) => canonical_string_json(s),
        None => "null".to_string(),
    }
}

fn canonical_opt_float_json(value: Option<f64>) -> String {
    match value {
        Some(v) => canonical_float_json(v),
        None => "null".to_string(),
    }
}

mod flex_f64 {
    use super::*;
    use serde::de::{self, MapAccess, Visitor};

    pub fn serialize<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
        if value.is_nan() {
            let mut map = BTreeMap::new();
            map.insert("__float__", "NaN");
            map.serialize(serializer)
        } else if value.is_infinite() {
            let mut map = BTreeMap::new();
            map.insert(
                "__float__",
                if value.is_sign_positive() {
                    "Infinity"
                } else {
                    "-Infinity"
                },
            );
            map.serialize(serializer)
        } else {
            serializer.serialize_f64(normalize_zero(*value))
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
        struct FlexF64Visitor;

        impl<'de> Visitor<'de> for FlexF64Visitor {
            type Value = f64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("um número real ou objeto {\"__float__\": ...}")
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(v as f64)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(v as f64)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut tag: Option<String> = None;
                while let Some((k, v)) = map.next_entry::<String, String>()? {
                    if k == "__float__" {
                        tag = Some(v);
                    }
                }
                match tag.as_deref() {
                    Some("NaN") => Ok(f64::NAN),
                    Some("Infinity") => Ok(f64::INFINITY),
                    Some("-Infinity") => Ok(f64::NEG_INFINITY),
                    _ => Err(de::Error::custom("marcador __float__ inválido")),
                }
            }
        }

        deserializer.deserialize_any(FlexF64Visitor)
    }
}

mod flex_f64_vec {
    use super::*;
    use serde::ser::SerializeSeq;

    #[derive(Deserialize)]
    struct FlexItem(#[serde(with = "flex_f64")] f64);

    #[derive(Serialize)]
    struct FlexItemRef<'a>(#[serde(with = "flex_f64")] &'a f64);

    pub fn serialize<S: Serializer>(values: &[f64], serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(values.len()))?;
        for v in values {
            seq.serialize_element(&FlexItemRef(v))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<f64>, D::Error> {
        let items = Vec::<FlexItem>::deserialize(deserializer)?;
        Ok(items.into_iter().map(|item| item.0).collect())
    }
}

/// Erro de validação de política ou inicialização do `MetacognitiveGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatePolicyError {
    InvalidThreshold(&'static str),
    EmptyAllowedScopes,
    ForbiddenScope(String),
    InvalidInitialWeights(WeightValidationError),
    InvalidInitialModelHash,
}

impl fmt::Display for GatePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GatePolicyError::InvalidThreshold(name) => {
                write!(f, "limiar inválido para '{name}'")
            }
            GatePolicyError::EmptyAllowedScopes => {
                write!(f, "allowed_scopes não pode ser vazio")
            }
            GatePolicyError::ForbiddenScope(scope) => {
                write!(f, "escopo proibido ou inválido na política: '{scope}'")
            }
            GatePolicyError::InvalidInitialWeights(err) => {
                write!(f, "pesos iniciais inválidos: {err}")
            }
            GatePolicyError::InvalidInitialModelHash => {
                write!(f, "initial_model_hash deve ser uma string não vazia")
            }
        }
    }
}

impl std::error::Error for GatePolicyError {}

/// Erro de validação estrutural ou numérica de pesos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WeightValidationError {
    EmptyWeights,
    EmptyKey,
    ShapeMismatch,
    NonFiniteElement,
    TooManyElements { count: usize, max: usize },
}

impl fmt::Display for WeightValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WeightValidationError::EmptyWeights => write!(f, "pesos vazios"),
            WeightValidationError::EmptyKey => write!(f, "chave de peso vazia"),
            WeightValidationError::ShapeMismatch => write!(f, "forma divergente nos pesos"),
            WeightValidationError::NonFiniteElement => {
                write!(f, "peso contém NaN ou infinito")
            }
            WeightValidationError::TooManyElements { count, max } => {
                write!(
                    f,
                    "quantidade de elementos ({count}) excede o limite ({max})"
                )
            }
        }
    }
}

impl std::error::Error for WeightValidationError {}

/// Tensor numérico serializável com forma e dados linearizados.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WeightTensor {
    pub shape: Vec<usize>,
    #[serde(with = "flex_f64_vec")]
    pub data: Vec<f64>,
}

/// Carga útil de pesos suportando vetores/matrizes únicos ou mapas nomeados de tensores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WeightPayload {
    Array {
        shape: Vec<usize>,
        #[serde(with = "flex_f64_vec")]
        data: Vec<f64>,
    },
    Mapping {
        items: BTreeMap<String, WeightTensor>,
    },
}

impl WeightPayload {
    pub fn from_vec(data: Vec<f64>) -> Self {
        let len = data.len();
        Self::Array {
            shape: vec![len],
            data,
        }
    }

    pub fn element_count(&self) -> usize {
        match self {
            WeightPayload::Array { data, .. } => data.len(),
            WeightPayload::Mapping { items } => items.values().map(|t| t.data.len()).sum(),
        }
    }

    fn canonical_json_for_proof(&self) -> String {
        match self {
            WeightPayload::Array { shape, data } => {
                let shape_str = shape
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let data_str = data
                    .iter()
                    .map(|v| canonical_float_json(*v))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{{\"__ndarray\":{{\"data\":[{data_str}],\"shape\":[{shape_str}]}}}}")
            }
            WeightPayload::Mapping { items } => {
                let entries = items
                    .iter()
                    .map(|(k, tensor)| {
                        let shape_str = tensor
                            .shape
                            .iter()
                            .map(|d| d.to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        let data_str = tensor
                            .data
                            .iter()
                            .map(|v| canonical_float_json(*v))
                            .collect::<Vec<_>>()
                            .join(",");
                        format!(
                            "{}:{{\"__ndarray\":{{\"data\":[{data_str}],\"shape\":[{shape_str}]}}}}",
                            canonical_string_json(k)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{{{entries}}}")
            }
        }
    }
}

fn validate_tensor(shape: &[usize], data: &[f64]) -> Result<(), WeightValidationError> {
    if data.is_empty() {
        return Err(WeightValidationError::EmptyWeights);
    }
    if data.len() > MAX_WEIGHT_ELEMENTS {
        return Err(WeightValidationError::TooManyElements {
            count: data.len(),
            max: MAX_WEIGHT_ELEMENTS,
        });
    }
    let expected: Option<usize> = shape
        .iter()
        .try_fold(1usize, |acc, &dim| acc.checked_mul(dim));
    if expected != Some(data.len()) {
        return Err(WeightValidationError::ShapeMismatch);
    }
    if !data.iter().all(|v| v.is_finite()) {
        return Err(WeightValidationError::NonFiniteElement);
    }
    Ok(())
}

fn encode_f64_le_hex(data: &[f64]) -> String {
    let mut bytes = Vec::with_capacity(data.len() * 8);
    for &v in data {
        bytes.extend_from_slice(&normalize_zero(v).to_le_bytes());
    }
    hex::encode(bytes)
}

/// Calcula o resumo SHA-256 canônico (64 dígitos hex) dos pesos usando codificação
/// IEEE-754 little-endian (`<f8`), garantindo paridade bit-a-bit entre Rust e Python.
pub fn compute_weights_hash(weights: &WeightPayload) -> Result<String, WeightValidationError> {
    let total = weights.element_count();
    if total == 0 {
        return Err(WeightValidationError::EmptyWeights);
    }
    if total > MAX_WEIGHT_ELEMENTS {
        return Err(WeightValidationError::TooManyElements {
            count: total,
            max: MAX_WEIGHT_ELEMENTS,
        });
    }

    let canonical = match weights {
        WeightPayload::Array { shape, data } => {
            validate_tensor(shape, data)?;
            let data_le_hex = encode_f64_le_hex(data);
            let shape_str = shape
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"data_le_hex\":\"{data_le_hex}\",\"kind\":\"array\",\"shape\":[{shape_str}]}}"
            )
        }
        WeightPayload::Mapping { items } => {
            if items.is_empty() {
                return Err(WeightValidationError::EmptyWeights);
            }
            let mut rendered = Vec::with_capacity(items.len());
            for (key, tensor) in items {
                if key.is_empty() {
                    return Err(WeightValidationError::EmptyKey);
                }
                validate_tensor(&tensor.shape, &tensor.data)?;
                let data_le_hex = encode_f64_le_hex(&tensor.data);
                let shape_str = tensor
                    .shape
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                rendered.push(format!(
                    "[{},{{\"data_le_hex\":\"{data_le_hex}\",\"shape\":[{shape_str}]}}]",
                    canonical_string_json(key)
                ));
            }
            format!(
                "{{\"items\":[{}],\"kind\":\"mapping\"}}",
                rendered.join(",")
            )
        }
    };

    let digest = Sha256::digest(canonical.as_bytes());
    Ok(hex::encode(digest))
}

enum AlignmentError {
    Structural,
    InvalidMetric,
}

fn extract_aligned_weight_vectors(
    weights_before: &WeightPayload,
    weights_after: &WeightPayload,
) -> Result<(Vec<f64>, Vec<f64>), AlignmentError> {
    let before_count = weights_before.element_count();
    let after_count = weights_after.element_count();
    if before_count > MAX_WEIGHT_ELEMENTS || after_count > MAX_WEIGHT_ELEMENTS {
        return Err(AlignmentError::InvalidMetric);
    }

    match (weights_before, weights_after) {
        (
            WeightPayload::Array {
                shape: b_shape,
                data: b_data,
            },
            WeightPayload::Array {
                shape: a_shape,
                data: a_data,
            },
        ) => {
            if b_data.is_empty() || a_data.is_empty() {
                return Err(AlignmentError::InvalidMetric);
            }
            if !b_data.iter().all(|v| v.is_finite()) || !a_data.iter().all(|v| v.is_finite()) {
                return Err(AlignmentError::InvalidMetric);
            }
            let b_expected = b_shape
                .iter()
                .try_fold(1usize, |acc, &d| acc.checked_mul(d));
            let a_expected = a_shape
                .iter()
                .try_fold(1usize, |acc, &d| acc.checked_mul(d));
            if b_expected != Some(b_data.len()) || a_expected != Some(a_data.len()) {
                return Err(AlignmentError::Structural);
            }
            if b_shape != a_shape {
                return Err(AlignmentError::Structural);
            }
            Ok((
                b_data.iter().map(|v| normalize_zero(*v)).collect(),
                a_data.iter().map(|v| normalize_zero(*v)).collect(),
            ))
        }
        (WeightPayload::Mapping { items: b_map }, WeightPayload::Mapping { items: a_map }) => {
            if b_map.is_empty() || a_map.is_empty() {
                return Err(AlignmentError::Structural);
            }
            if b_map.len() != a_map.len() || !b_map.keys().eq(a_map.keys()) {
                return Err(AlignmentError::Structural);
            }
            let mut b_vec = Vec::with_capacity(before_count);
            let mut a_vec = Vec::with_capacity(after_count);
            for (key, b_tensor) in b_map {
                if key.is_empty() {
                    return Err(AlignmentError::InvalidMetric);
                }
                let a_tensor = &a_map[key];
                if b_tensor.data.is_empty() || a_tensor.data.is_empty() {
                    return Err(AlignmentError::InvalidMetric);
                }
                if !b_tensor.data.iter().all(|v| v.is_finite())
                    || !a_tensor.data.iter().all(|v| v.is_finite())
                {
                    return Err(AlignmentError::InvalidMetric);
                }
                let b_expected = b_tensor
                    .shape
                    .iter()
                    .try_fold(1usize, |acc, &d| acc.checked_mul(d));
                let a_expected = a_tensor
                    .shape
                    .iter()
                    .try_fold(1usize, |acc, &d| acc.checked_mul(d));
                if b_expected != Some(b_tensor.data.len())
                    || a_expected != Some(a_tensor.data.len())
                    || b_tensor.shape != a_tensor.shape
                {
                    return Err(AlignmentError::Structural);
                }
                b_vec.extend(b_tensor.data.iter().map(|v| normalize_zero(*v)));
                a_vec.extend(a_tensor.data.iter().map(|v| normalize_zero(*v)));
            }
            Ok((b_vec, a_vec))
        }
        _ => Err(AlignmentError::Structural),
    }
}

fn is_close(a: f64, b: f64, tol: f64) -> bool {
    (a - b).abs() <= (tol * a.abs().max(b.abs())).max(tol)
}

/// Política imutável de limiares e escopos permitidos do gate (MG-6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatePolicy {
    max_delta_norm: f64,
    max_budget_ratio: f64,
    max_forgetting_tolerance: f64,
    max_cumulative_delta_norm: f64,
    allowed_scopes: Vec<String>,
    delta_tolerance: f64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            max_delta_norm: 5.0,
            max_budget_ratio: 0.8,
            max_forgetting_tolerance: 0.15,
            max_cumulative_delta_norm: 10.0,
            allowed_scopes: DEFAULT_ALLOWED_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            delta_tolerance: 1e-6,
        }
    }
}

impl GatePolicy {
    pub fn new(
        max_delta_norm: f64,
        max_budget_ratio: f64,
        max_forgetting_tolerance: f64,
        max_cumulative_delta_norm: f64,
        allowed_scopes: Vec<String>,
        delta_tolerance: f64,
    ) -> Result<Self, GatePolicyError> {
        let policy = Self {
            max_delta_norm,
            max_budget_ratio,
            max_forgetting_tolerance,
            max_cumulative_delta_norm,
            allowed_scopes,
            delta_tolerance,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), GatePolicyError> {
        for (name, val) in [
            ("max_delta_norm", self.max_delta_norm),
            ("max_budget_ratio", self.max_budget_ratio),
            ("max_forgetting_tolerance", self.max_forgetting_tolerance),
            ("max_cumulative_delta_norm", self.max_cumulative_delta_norm),
            ("delta_tolerance", self.delta_tolerance),
        ] {
            if !is_valid_non_negative_metric(val) {
                return Err(GatePolicyError::InvalidThreshold(name));
            }
        }
        if self.allowed_scopes.is_empty() {
            return Err(GatePolicyError::EmptyAllowedScopes);
        }
        for scope in &self.allowed_scopes {
            if is_forbidden_scope(scope) || targets_protected_authority(scope) {
                return Err(GatePolicyError::ForbiddenScope(scope.clone()));
            }
        }
        Ok(())
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.max_delta_norm
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.max_budget_ratio
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.max_forgetting_tolerance
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.max_cumulative_delta_norm
    }

    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }

    pub fn delta_tolerance(&self) -> f64 {
        self.delta_tolerance
    }

    fn canonical_json(&self) -> String {
        let scopes = self
            .allowed_scopes
            .iter()
            .map(|s| canonical_string_json(s))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"allowed_scopes\":[{scopes}],\"delta_tolerance\":{},\"max_budget_ratio\":{},\"max_cumulative_delta_norm\":{},\"max_delta_norm\":{},\"max_forgetting_tolerance\":{}}}",
            canonical_float_json(self.delta_tolerance),
            canonical_float_json(self.max_budget_ratio),
            canonical_float_json(self.max_cumulative_delta_norm),
            canonical_float_json(self.max_delta_norm),
            canonical_float_json(self.max_forgetting_tolerance),
        )
    }
}

/// Proposta de atualização de pesos ou hiperparâmetros avaliada pelo gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateProposal {
    pub proposal_id: String,
    pub target_scope: String,
    #[serde(with = "flex_f64")]
    pub delta_norm: f64,
    #[serde(with = "flex_f64")]
    pub budget_ratio: f64,
    #[serde(with = "flex_f64")]
    pub forgetting_estimate: f64,
    #[serde(default)]
    pub weights_before: Option<WeightPayload>,
    #[serde(default)]
    pub weights_after: Option<WeightPayload>,
    #[serde(default)]
    pub model_hash_before: Option<String>,
}

impl GateProposal {
    fn canonical_json(&self) -> String {
        let weights_after = match &self.weights_after {
            Some(w) => w.canonical_json_for_proof(),
            None => "null".to_string(),
        };
        let weights_before = match &self.weights_before {
            Some(w) => w.canonical_json_for_proof(),
            None => "null".to_string(),
        };
        format!(
            "{{\"budget_ratio\":{},\"delta_norm\":{},\"forgetting_estimate\":{},\"model_hash_before\":{},\"proposal_id\":{},\"target_scope\":{},\"weights_after\":{weights_after},\"weights_before\":{weights_before}}}",
            canonical_float_json(self.budget_ratio),
            canonical_float_json(self.delta_norm),
            canonical_float_json(self.forgetting_estimate),
            canonical_opt_string_json(self.model_hash_before.as_deref()),
            canonical_string_json(&self.proposal_id),
            canonical_string_json(&self.target_scope),
        )
    }
}

/// Decisão imutável emitida pelo gate com `proof_hash` SHA-256 canônico (MG-7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateDecision {
    pub approved: bool,
    pub status: String,
    pub recomputed_delta_norm: Option<f64>,
    pub model_hash_after: Option<String>,
    pub proof_hash: String,
}

/// Registro append-only de cada avaliação processada pelo gate (MG-5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateLedgerEntry {
    pub sequence: u64,
    pub proposal_id: Option<String>,
    pub target_scope: Option<String>,
    pub model_hash_before: Option<String>,
    pub model_hash_after: Option<String>,
    pub recomputed_delta_norm: Option<f64>,
    pub approved: bool,
    pub status: String,
    pub proof_hash: String,
}

/// Gate metacognitivo endurecido com estado e invariantes MG-1 a MG-7 em modo fail-closed.
#[derive(Debug, Clone)]
pub struct MetacognitiveGate {
    policy: GatePolicy,
    active_model_hash: Option<String>,
    cumulative_delta_norm: f64,
    consumed_proposal_ids: HashSet<String>,
    superseded_hashes: HashSet<String>,
    approved_transitions: HashSet<(String, String)>,
    ledger: Vec<GateLedgerEntry>,
}

impl Default for MetacognitiveGate {
    fn default() -> Self {
        Self::with_policy(GatePolicy::default(), None, None)
            .expect("política padrão do MetacognitiveGate é sempre válida")
    }
}

impl MetacognitiveGate {
    pub fn with_policy(
        policy: GatePolicy,
        initial_weights: Option<&WeightPayload>,
        initial_model_hash: Option<String>,
    ) -> Result<Self, GatePolicyError> {
        policy.validate()?;
        let active_model_hash = if let Some(weights) = initial_weights {
            Some(compute_weights_hash(weights).map_err(GatePolicyError::InvalidInitialWeights)?)
        } else if let Some(hash) = initial_model_hash {
            if hash.trim().is_empty() {
                return Err(GatePolicyError::InvalidInitialModelHash);
            }
            Some(hash)
        } else {
            None
        };

        Ok(Self {
            policy,
            active_model_hash,
            cumulative_delta_norm: 0.0,
            consumed_proposal_ids: HashSet::new(),
            superseded_hashes: HashSet::new(),
            approved_transitions: HashSet::new(),
            ledger: Vec::new(),
        })
    }

    pub fn policy(&self) -> &GatePolicy {
        &self.policy
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.policy.max_delta_norm()
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.policy.max_budget_ratio()
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.policy.max_forgetting_tolerance()
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.policy.max_cumulative_delta_norm()
    }

    pub fn allowed_scopes(&self) -> &[String] {
        self.policy.allowed_scopes()
    }

    pub fn active_model_hash(&self) -> Option<&str> {
        self.active_model_hash.as_deref()
    }

    pub fn cumulative_delta_norm(&self) -> f64 {
        self.cumulative_delta_norm
    }

    pub fn ledger(&self) -> &[GateLedgerEntry] {
        &self.ledger
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        proposal: &GateProposal,
        approved: bool,
        status: &str,
        recomputed_delta_norm: Option<f64>,
        model_hash_before: Option<String>,
        model_hash_after: Option<String>,
        record_proposal_id: bool,
    ) -> GateDecision {
        let sequence = self.ledger.len() as u64;
        let cumulative_after = if approved {
            self.cumulative_delta_norm + recomputed_delta_norm.unwrap_or(0.0)
        } else {
            self.cumulative_delta_norm
        };

        let decision_json = format!(
            "{{\"active_model_hash_before\":{},\"approved\":{approved},\"cumulative_delta_norm_after\":{},\"model_hash_after\":{},\"recomputed_delta_norm\":{},\"sequence\":{sequence},\"status\":{}}}",
            canonical_opt_string_json(self.active_model_hash.as_deref()),
            canonical_float_json(cumulative_after),
            canonical_opt_string_json(model_hash_after.as_deref()),
            canonical_opt_float_json(recomputed_delta_norm),
            canonical_string_json(status),
        );
        let proof_payload = format!(
            "{{\"decision\":{decision_json},\"policy\":{},\"proposal\":{}}}",
            self.policy.canonical_json(),
            proposal.canonical_json(),
        );
        let proof_hash = hex::encode(Sha256::digest(proof_payload.as_bytes()));

        let proposal_id_opt = if proposal.proposal_id.is_empty() {
            None
        } else {
            Some(proposal.proposal_id.clone())
        };
        let target_scope_opt = Some(proposal.target_scope.clone());

        if approved {
            self.cumulative_delta_norm = cumulative_after;
            if let (Some(before), Some(after)) = (&model_hash_before, &model_hash_after) {
                if before != after {
                    self.superseded_hashes.insert(before.clone());
                    self.approved_transitions
                        .insert((before.clone(), after.clone()));
                }
            }
            if let Some(after) = &model_hash_after {
                self.active_model_hash = Some(after.clone());
            }
        }

        if record_proposal_id {
            if let Some(pid) = &proposal_id_opt {
                self.consumed_proposal_ids.insert(pid.clone());
            }
        }

        self.ledger.push(GateLedgerEntry {
            sequence,
            proposal_id: proposal_id_opt,
            target_scope: target_scope_opt,
            model_hash_before,
            model_hash_after: model_hash_after.clone(),
            recomputed_delta_norm,
            approved,
            status: status.to_string(),
            proof_hash: proof_hash.clone(),
        });

        GateDecision {
            approved,
            status: status.to_string(),
            recomputed_delta_norm,
            model_hash_after: if approved {
                model_hash_after
            } else {
                self.active_model_hash.clone()
            },
            proof_hash,
        }
    }

    /// Avalia uma proposta em modo fail-closed aplicando as invariantes MG-1 a MG-7.
    pub fn evaluate_proposal(&mut self, proposal: &GateProposal) -> GateDecision {
        if proposal.proposal_id.trim().is_empty() {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        // MG-2: validação estrita de escalares finitos e não negativos.
        if !(is_valid_non_negative_metric(proposal.delta_norm)
            && is_valid_non_negative_metric(proposal.budget_ratio)
            && is_valid_non_negative_metric(proposal.forgetting_estimate))
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        // MG-6: validação de escopo e bloqueio de automodificação de autoridade/gate.
        if targets_protected_authority(&proposal.proposal_id)
            || targets_protected_authority(&proposal.target_scope)
            || is_forbidden_scope(&proposal.target_scope)
            || !self
                .policy
                .allowed_scopes()
                .iter()
                .any(|allowed| allowed == &proposal.target_scope)
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_AUTHORITY_VIOLATION,
                None,
                None,
                None,
                false,
            );
        }

        // MG-5: bloqueio de replay de proposal_id já consumido.
        if self.consumed_proposal_ids.contains(&proposal.proposal_id) {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                None,
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-1 e MG-2: exigência de pesos reais e validação de elementos finitos.
        let (weights_before, weights_after) =
            match (&proposal.weights_before, &proposal.weights_after) {
                (Some(before), Some(after)) => (before, after),
                _ => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let (before_vec, after_vec) =
            match extract_aligned_weight_vectors(weights_before, weights_after) {
                Ok(pair) => pair,
                Err(AlignmentError::Structural) => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                Err(AlignmentError::InvalidMetric) => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_INVALID_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let sum_sq: f64 = before_vec
            .iter()
            .zip(after_vec.iter())
            .map(|(b, a)| {
                let d = a - b;
                d * d
            })
            .sum();
        let recomputed_delta = sum_sq.sqrt();
        if !is_valid_non_negative_metric(recomputed_delta) {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        if !is_close(
            recomputed_delta,
            proposal.delta_norm,
            self.policy.delta_tolerance(),
        ) {
            return self.finalize(
                proposal,
                false,
                REJECTED_FALSIFIED_METRICS,
                Some(recomputed_delta),
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-4 e MG-5: hashes canônicos de pesos e vínculo ao predecessor ativo.
        let computed_hash_before = match compute_weights_hash(weights_before) {
            Ok(h) => h,
            Err(_) => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_INVALID_METRICS,
                    Some(recomputed_delta),
                    None,
                    None,
                    false,
                );
            }
        };
        let computed_hash_after = match compute_weights_hash(weights_after) {
            Ok(h) => h,
            Err(_) => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_INVALID_METRICS,
                    Some(recomputed_delta),
                    Some(computed_hash_before),
                    None,
                    false,
                );
            }
        };

        let declared_hash_before = match proposal.model_hash_before.as_deref() {
            Some(h) if !h.trim().is_empty() => h,
            _ => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_STALE_PREDECESSOR,
                    Some(recomputed_delta),
                    None,
                    Some(computed_hash_after),
                    false,
                );
            }
        };

        if self.superseded_hashes.contains(declared_hash_before) {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before.to_string()),
                Some(computed_hash_after),
                false,
            );
        }

        if computed_hash_before != computed_hash_after
            && self
                .approved_transitions
                .contains(&(computed_hash_before.clone(), computed_hash_after.clone()))
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before.to_string()),
                Some(computed_hash_after),
                false,
            );
        }

        if declared_hash_before != computed_hash_before {
            return self.finalize(
                proposal,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
                Some(declared_hash_before.to_string()),
                Some(computed_hash_after),
                false,
            );
        }

        if let Some(active) = &self.active_model_hash {
            if declared_hash_before != active {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_STALE_PREDECESSOR,
                    Some(recomputed_delta),
                    Some(declared_hash_before.to_string()),
                    Some(computed_hash_after),
                    false,
                );
            }
        }

        // Contenção individual e cumulativa (MG-3).
        if recomputed_delta > self.policy.max_delta_norm() {
            return self.finalize(
                proposal,
                false,
                REJECTED_DELTA_NORM_VIOLATION,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if proposal.budget_ratio > self.policy.max_budget_ratio() {
            return self.finalize(
                proposal,
                false,
                REJECTED_BUDGET_EXHAUSTED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if proposal.forgetting_estimate > self.policy.max_forgetting_tolerance() {
            return self.finalize(
                proposal,
                false,
                REJECTED_CATASTROPHIC_FORGETTING_RISK,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if self.cumulative_delta_norm + recomputed_delta
            > self.policy.max_cumulative_delta_norm() + 1e-12
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        self.finalize(
            proposal,
            true,
            AUTHORIZED_FOR_INTEGRATION,
            Some(recomputed_delta),
            Some(computed_hash_before),
            Some(computed_hash_after),
            true,
        )
    }
}
