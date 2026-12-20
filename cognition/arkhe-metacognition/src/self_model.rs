//! Descriptive calibration of host-authenticated, resolved binary predictions.
//! No signing, persistence, network, clock reads or authorization capability.
use crate::gwt_hot::TauEpistemicStatus;
use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};

pub const PREDICTION_KIND: &str = "arkhe/calibration-prediction/v1";
pub const OUTCOME_KIND: &str = "arkhe/calibration-outcome/v1";
pub const CALIBRATION_REPORT_KIND: &str = "arkhe/calibration-report/v1";
pub const MAX_RESOLUTIONS: usize = 100_000;

/// A cohort identifies module/version, task population and policy outside this
/// module. The host must authenticate that scope and admission of each envelope.
#[derive(Debug, Clone)]
pub struct ResolvedPrediction {
    pub prediction_ref: Digest32,
    pub outcome_ref: Digest32,
    pub predicted_bps: u16,
    pub observed: bool,
    pub predicted_at: i64,
    pub resolved_at: i64,
}

struct Projection(Value);
impl CanonicalEncode for Projection {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:METACOG:PAYLOAD:v1\0";
    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

struct ChainedHistoryV2(Value);
impl CanonicalEncode for ChainedHistoryV2 {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:METACOG:CALIBRATION_HISTORY:v2\0";
    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

/// Deterministic v2 genesis digest for an empty cohort history, domain-separated
/// from legacy v1 full-array history digests.
pub fn initial_history_digest_v2(cohort: Digest32) -> Digest32 {
    ChainedHistoryV2(json!({
        "type": "calibration-history-genesis/v2",
        "input_digest": cohort,
    }))
    .object_digest()
}

fn chain_history_step_v2(
    prev_history_digest: Digest32,
    cohort: Digest32,
    sample: &ResolvedPrediction,
) -> Digest32 {
    ChainedHistoryV2(json!({
        "type": "calibration-history-step/v2",
        "input_digest": prev_history_digest,
        "output_digest": cohort,
        "prediction_ref": sample.prediction_ref.to_hex(),
        "outcome_ref": sample.outcome_ref.to_hex(),
        "predicted_bps": sample.predicted_bps,
        "observed": u8::from(sample.observed),
        "predicted_at": sample.predicted_at,
        "resolved_at": sample.resolved_at,
    }))
    .object_digest()
}

/// Additive sufficient statistics and chained v2 history digest persisted on
/// `calibration_snapshots` for O(1) incremental cohort transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortAccumulator {
    pub cohort: Digest32,
    pub history_digest: Digest32,
    pub count: u32,
    pub counts: [u32; 10],
    pub successes: [u32; 10],
    pub sums: [u64; 10],
    pub squared_error: u64,
}

impl CohortAccumulator {
    pub fn new(cohort: Digest32) -> Result<Self, &'static str> {
        if cohort == Digest32::ZERO {
            return Err("invalid cohort or minimum sample count");
        }
        Ok(Self {
            cohort,
            history_digest: initial_history_digest_v2(cohort),
            count: 0,
            counts: [0; 10],
            successes: [0; 10],
            sums: [0; 10],
            squared_error: 0,
        })
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.cohort == Digest32::ZERO || self.history_digest == Digest32::ZERO {
            return Err("invalid calibration accumulator identity");
        }
        if self.count as usize > MAX_RESOLUTIONS {
            return Err("calibration input exceeds budget");
        }
        let total_counts = self
            .counts
            .iter()
            .copied()
            .try_fold(0u32, u32::checked_add)
            .ok_or("calibration accumulator count overflow")?;
        if total_counts != self.count {
            return Err("calibration accumulator bin count mismatch");
        }
        for i in 0..10 {
            if self.successes[i] > self.counts[i] {
                return Err("calibration accumulator successes exceed bin count");
            }
            let max_bin_sum = u64::from(self.counts[i]) * 10_000;
            if self.sums[i] > max_bin_sum {
                return Err("calibration accumulator prediction sum exceeds bound");
            }
        }
        let max_sq_err = u64::from(self.count) * 100_000_000;
        if self.squared_error > max_sq_err {
            return Err("calibration accumulator squared error exceeds bound");
        }
        Ok(())
    }
}

/// Construct the canonical `WorkerExecutionRecord` for a calibration snapshot.
pub fn calibration_worker_record(
    history_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: history_digest,
        output_digest,
        evidence_refs,
        confidence_bps: None,
        uncertainty_note: Some("descriptive cohort history only; no confidence for a new prediction, signature verification or execution authority".into()),
        execution_id: format!("calibration:{}", output_digest.to_hex()),
        formal_invariant_proof: None,
    }
}

pub fn prediction_payload_digest(
    cohort: Digest32,
    predicted_bps: u16,
    predicted_at: i64,
) -> Result<Digest32, &'static str> {
    if cohort == Digest32::ZERO || predicted_bps > 10_000 || predicted_at < 0 {
        return Err("invalid prediction payload");
    }
    Ok(
        Projection(json!({"type":PREDICTION_KIND,"input_digest":cohort,
        "predicted_bps":predicted_bps,"predicted_at":predicted_at}))
        .object_digest(),
    )
}

pub fn outcome_payload_digest(
    prediction_ref: Digest32,
    observed: bool,
    resolved_at: i64,
) -> Result<Digest32, &'static str> {
    if prediction_ref == Digest32::ZERO || resolved_at < 0 {
        return Err("invalid outcome payload");
    }
    Ok(
        Projection(json!({"type":OUTCOME_KIND,"input_digest":prediction_ref,
        "observed":u8::from(observed),"resolved_at":resolved_at}))
        .object_digest(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HistoryStatus {
    InsufficientHistory,
    DescriptiveMetricsAvailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationBin {
    pub lower_bps: u16,
    pub upper_bps_inclusive: u16,
    pub count: u32,
    pub successes: u32,
    pub mean_prediction_bps: Option<u16>,
    pub observed_success_bps: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationReport {
    status: HistoryStatus,
    cohort: Digest32,
    history_digest: Digest32,
    count: u32,
    minimum_samples: u32,
    brier_score_ppm: Option<u32>,
    expected_calibration_error_bps: Option<u16>,
    #[serde(default)]
    selective_risk_bps: Option<u16>,
    mean_prediction_bps: Option<u16>,
    observed_success_bps: Option<u16>,
    bins: Vec<CalibrationBin>,
}

impl CalibrationReport {
    pub fn status(&self) -> HistoryStatus {
        self.status
    }
    pub fn count(&self) -> u32 {
        self.count
    }
    pub fn minimum_samples(&self) -> u32 {
        self.minimum_samples
    }
    pub fn cohort(&self) -> Digest32 {
        self.cohort
    }
    pub fn history_digest(&self) -> Digest32 {
        self.history_digest
    }
    pub fn brier_score_ppm(&self) -> Option<u32> {
        self.brier_score_ppm
    }
    pub fn expected_calibration_error_bps(&self) -> Option<u16> {
        self.expected_calibration_error_bps
    }
    /// Risco seletivo determinístico (AURC discreto em bps, 0..=10_000) sob
    /// abstenção guiada por `predicted_bps` das faixas de maior para menor confiança.
    pub fn selective_risk_bps(&self) -> Option<u16> {
        self.selective_risk_bps
    }
    /// Risco residual determinístico (em bps, 0..=10_000) considerando apenas
    /// previsões aceitas com `lower_bps >= min_confidence_bps` (abstenção abaixo do limiar).
    pub fn selective_risk_at_threshold_bps(&self, min_confidence_bps: u16) -> Option<u16> {
        let mut accepted: u64 = 0;
        let mut errors: u64 = 0;
        for bin in &self.bins {
            if bin.lower_bps >= min_confidence_bps && bin.count > 0 {
                accepted += u64::from(bin.count);
                errors += u64::from(bin.count.saturating_sub(bin.successes));
            }
        }
        (accepted > 0).then(|| ((errors * 10_000) / accepted).min(10_000) as u16)
    }
    pub fn mean_prediction_bps(&self) -> Option<u16> {
        self.mean_prediction_bps
    }
    pub fn observed_success_bps(&self) -> Option<u16> {
        self.observed_success_bps
    }
    pub fn bins(&self) -> &[CalibrationBin] {
        &self.bins
    }
}

impl CanonicalEncode for CalibrationReport {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:METACOG:CALIBRATION:v1\0";
    fn unsigned_projection(&self) -> Value {
        // Reuse typed digest field projections of AKG-CBOR-v1, rather than a
        // JSON serialization preimage. The names map cohort/history explicitly.
        json!({"schema":1,"input_digest":self.cohort,"output_digest":self.history_digest,
            "status":self.status,"count":self.count,"minimum_samples":self.minimum_samples,
            "brier_score_ppm":self.brier_score_ppm,
            "expected_calibration_error_bps":self.expected_calibration_error_bps,
            "selective_risk_bps":self.selective_risk_bps,
            "mean_prediction_bps":self.mean_prediction_bps,
            "observed_success_bps":self.observed_success_bps,"bins":self.bins})
    }
}

fn validate_sample_against_evidence(
    cohort: Digest32,
    sample: &ResolvedPrediction,
    evidence: &EvidenceReader,
) -> Result<(), &'static str> {
    if sample.predicted_at < 0 || sample.resolved_at <= sample.predicted_at {
        return Err("outcome must be recorded after its prediction");
    }
    let prediction = evidence
        .get(sample.prediction_ref)
        .ok_or("prediction evidence missing")?;
    let outcome = evidence
        .get(sample.outcome_ref)
        .ok_or("outcome evidence missing")?;
    if prediction.kind != PREDICTION_KIND
        || prediction.subject != cohort
        || prediction.payload_digest
            != prediction_payload_digest(cohort, sample.predicted_bps, sample.predicted_at)?
        || outcome.kind != OUTCOME_KIND
        || outcome.subject != sample.prediction_ref
        || !outcome.causal_parents.contains(&sample.prediction_ref)
        || outcome.payload_digest
            != outcome_payload_digest(sample.prediction_ref, sample.observed, sample.resolved_at)?
        || prediction.policy_digest != outcome.policy_digest
    {
        return Err("calibration evidence binding mismatch");
    }
    Ok(())
}

fn compute_selective_risk_bps(
    count: u32,
    counts: &[u32; 10],
    successes: &[u32; 10],
) -> Option<u16> {
    if count == 0 {
        return None;
    }
    let total_n = u128::from(count);
    let mut cum_n: u128 = 0;
    let mut cum_err: u128 = 0;
    let mut weighted_risk_bps: u128 = 0;
    // Percorre da faixa de maior confiança (9: 9000..=10000) até a menor (0: 0..=999),
    // acumulando o AURC discreto ponderado pela fração de cobertura de cada faixa.
    for i in (0..10).rev() {
        if counts[i] == 0 {
            continue;
        }
        let bin_n = u128::from(counts[i]);
        let bin_err = u128::from(counts[i].saturating_sub(successes[i]));
        cum_n += bin_n;
        cum_err += bin_err;
        let step_risk_bps = (cum_err * 10_000) / cum_n;
        weighted_risk_bps += bin_n * step_risk_bps;
    }
    Some((weighted_risk_bps / total_n).min(10_000) as u16)
}

#[allow(clippy::too_many_arguments)]
fn build_calibration_report(
    cohort: Digest32,
    history_digest: Digest32,
    minimum_samples: u32,
    count: u32,
    counts: &[u32; 10],
    successes: &[u32; 10],
    sums: &[u64; 10],
    squared_error: u64,
) -> CalibrationReport {
    let n = u64::from(count);
    let bins: Vec<_> = (0..10)
        .map(|i| CalibrationBin {
            lower_bps: i as u16 * 1000,
            upper_bps_inclusive: if i == 9 {
                10_000
            } else {
                i as u16 * 1000 + 999
            },
            count: counts[i],
            successes: successes[i],
            mean_prediction_bps: (counts[i] > 0).then(|| (sums[i] / u64::from(counts[i])) as u16),
            observed_success_bps: (counts[i] > 0)
                .then(|| (u64::from(successes[i]) * 10_000 / u64::from(counts[i])) as u16),
        })
        .collect();
    let gap: u64 = (0..10)
        .map(|i| sums[i].abs_diff(u64::from(successes[i]) * 10_000))
        .sum();
    let selective_risk_bps = compute_selective_risk_bps(count, counts, successes);
    CalibrationReport {
        status: if count < minimum_samples {
            HistoryStatus::InsufficientHistory
        } else {
            HistoryStatus::DescriptiveMetricsAvailable
        },
        cohort,
        history_digest,
        count,
        minimum_samples,
        brier_score_ppm: (n > 0).then(|| (squared_error / (n * 100)) as u32),
        expected_calibration_error_bps: (n > 0).then(|| (gap / n) as u16),
        selective_risk_bps,
        mean_prediction_bps: (n > 0).then(|| (sums.iter().sum::<u64>() / n) as u16),
        observed_success_bps: (n > 0)
            .then(|| (u64::from(successes.iter().sum::<u32>()) * 10_000 / n) as u16),
        bins,
    }
}

/// The snapshot is passive, not proof of authentication. The host must verify
/// signatures, scope and historical ordering before construction. All fields
/// used by these statistics are checked against the admitted payload digests.
pub fn calibrate_history(
    cohort: Digest32,
    minimum_samples: u32,
    samples: &[ResolvedPrediction],
    evidence: &EvidenceReader,
) -> Result<(CalibrationReport, WorkerExecutionRecord), &'static str> {
    if cohort == Digest32::ZERO
        || minimum_samples == 0
        || minimum_samples as usize > MAX_RESOLUTIONS
    {
        return Err("invalid cohort or minimum sample count");
    }
    if samples.len() > MAX_RESOLUTIONS {
        return Err("calibration input exceeds budget");
    }
    let mut ordered: Vec<_> = samples.iter().collect();
    ordered.sort_by_key(|sample| sample.prediction_ref.0);
    let mut predictions = HashSet::new();
    let mut outcomes = HashSet::new();
    let mut history = Vec::with_capacity(samples.len());
    let mut refs = Vec::with_capacity(samples.len() * 2);
    let mut counts = [0u32; 10];
    let mut successes = [0u32; 10];
    let mut sums = [0u64; 10];
    let mut squared_error = 0u64;
    for sample in ordered {
        if sample.prediction_ref == Digest32::ZERO
            || sample.outcome_ref == Digest32::ZERO
            || !predictions.insert(sample.prediction_ref)
            || !outcomes.insert(sample.outcome_ref)
        {
            return Err("duplicate or empty prediction/outcome identity");
        }
        validate_sample_against_evidence(cohort, sample, evidence)?;
        let bin = usize::from(sample.predicted_bps / 1000).min(9);
        counts[bin] += 1;
        successes[bin] += u32::from(sample.observed);
        sums[bin] += u64::from(sample.predicted_bps);
        let error = i64::from(sample.predicted_bps) - if sample.observed { 10_000 } else { 0 };
        squared_error += (error * error) as u64;
        refs.extend([sample.prediction_ref, sample.outcome_ref]);
        history.push(
            json!({"input_digest":sample.prediction_ref,"output_digest":sample.outcome_ref,
            "predicted_bps":sample.predicted_bps,"observed":u8::from(sample.observed),
            "predicted_at":sample.predicted_at,"resolved_at":sample.resolved_at}),
        );
    }
    let history_digest = Projection(json!({"type":"calibration-history/v1",
        "input_digest":cohort,"samples":history}))
    .object_digest();
    let count = samples.len() as u32;
    let report = build_calibration_report(
        cohort,
        history_digest,
        minimum_samples,
        count,
        &counts,
        &successes,
        &sums,
        squared_error,
    );
    let output_digest = report.object_digest();
    let record = calibration_worker_record(history_digest, output_digest, refs);
    Ok((report, record))
}

/// Incrementally advance a persisted `CohortAccumulator` with only newly added
/// resolved prediction pairs in deterministic sequence order.
///
/// Verifies only the newly added pair envelopes (plus the previous snapshot
/// envelope when chaining from an existing checkpoint) and binds the resulting
/// `WorkerExecutionRecord` to `[prev_snapshot_digest, ...delta pair refs]`
/// instead of all 2N historical references.
pub fn advance_calibration_accumulator(
    previous: Option<&CohortAccumulator>,
    prev_snapshot_digest: Option<Digest32>,
    cohort: Digest32,
    minimum_samples: u32,
    delta_samples: &[ResolvedPrediction],
    evidence: &EvidenceReader,
) -> Result<(CohortAccumulator, CalibrationReport, WorkerExecutionRecord), &'static str> {
    if cohort == Digest32::ZERO
        || minimum_samples == 0
        || minimum_samples as usize > MAX_RESOLUTIONS
    {
        return Err("invalid cohort or minimum sample count");
    }

    let mut acc = match previous {
        Some(prev) => {
            prev.validate()?;
            if prev.cohort != cohort {
                return Err("calibration accumulator cohort mismatch");
            }
            prev.clone()
        }
        None => {
            if prev_snapshot_digest.is_some() {
                return Err("previous snapshot digest provided without accumulator");
            }
            CohortAccumulator::new(cohort)?
        }
    };

    if (acc.count as usize).saturating_add(delta_samples.len()) > MAX_RESOLUTIONS {
        return Err("calibration input exceeds budget");
    }

    let mut refs =
        Vec::with_capacity(delta_samples.len() * 2 + usize::from(prev_snapshot_digest.is_some()));
    if let Some(prev_digest) = prev_snapshot_digest {
        if prev_digest == Digest32::ZERO {
            return Err("invalid previous snapshot digest");
        }
        let prev_env = evidence
            .get(prev_digest)
            .ok_or("previous calibration snapshot evidence missing")?;
        if prev_env.kind != CALIBRATION_REPORT_KIND
            || prev_env.record_hash != prev_digest
            || prev_env.payload_digest != prev_digest
            || prev_env.subject != cohort
        {
            return Err("previous calibration snapshot binding mismatch");
        }
        refs.push(prev_digest);
    }

    let mut predictions = HashSet::with_capacity(delta_samples.len());
    let mut outcomes = HashSet::with_capacity(delta_samples.len());

    for sample in delta_samples {
        if sample.prediction_ref == Digest32::ZERO
            || sample.outcome_ref == Digest32::ZERO
            || !predictions.insert(sample.prediction_ref)
            || !outcomes.insert(sample.outcome_ref)
        {
            return Err("duplicate or empty prediction/outcome identity");
        }
        validate_sample_against_evidence(cohort, sample, evidence)?;
        let bin = usize::from(sample.predicted_bps / 1000).min(9);
        acc.counts[bin] += 1;
        acc.successes[bin] += u32::from(sample.observed);
        acc.sums[bin] += u64::from(sample.predicted_bps);
        let error = i64::from(sample.predicted_bps) - if sample.observed { 10_000 } else { 0 };
        acc.squared_error += (error * error) as u64;
        acc.count += 1;
        acc.history_digest = chain_history_step_v2(acc.history_digest, cohort, sample);
        refs.extend([sample.prediction_ref, sample.outcome_ref]);
    }

    let report = build_calibration_report(
        cohort,
        acc.history_digest,
        minimum_samples,
        acc.count,
        &acc.counts,
        &acc.successes,
        &acc.sums,
        acc.squared_error,
    );
    let output_digest = report.object_digest();
    let record = calibration_worker_record(acc.history_digest, output_digest, refs);
    Ok((acc, report, record))
}

/// Período máximo permitido para o loop de controle em tempo real de 1 kHz (em microssegundos).
pub const MAX_REALTIME_CONTROL_PERIOD_US: u64 = 1_000;

/// Horizonte máximo aceito para uma readequação de objetivo em tempo real (10 segundos).
pub const MAX_TRANSITION_HORIZON_US: u64 = 10_000_000;

/// Objetivo físico alvo do self-model em operação em tempo real.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicalGoal {
    /// Identificador não vazio do objetivo físico.
    pub goal_id: String,
    /// Posição cartesiana alvo `[x, y, z]` em metros.
    pub target_position_m: [f64; 3],
    /// Velocidade máxima admitida para o atuador neste objetivo (m/s).
    pub max_actuator_velocity_mps: f64,
    /// Aceleração máxima admitida para o atuador neste objetivo (m/s²).
    pub max_actuator_acceleration_mps2: f64,
    /// Jerk máximo admitido para evitar oscilações bruscas de atuador (m/s³).
    pub max_actuator_jerk_mps3: f64,
}

/// Zona física restrita (caixa alinhada aos eixos com margem de segurança adicional).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestrictedZone {
    /// Identificador não vazio da zona restrita.
    pub zone_id: String,
    /// Coordenada mínima `[x, y, z]` em metros.
    pub min_bounds_m: [f64; 3],
    /// Coordenada máxima `[x, y, z]` em metros.
    pub max_bounds_m: [f64; 3],
    /// Margem de afastamento obrigatório em metros (`>= 0.0`).
    pub safety_margin_m: f64,
}

/// Envelope operacional seguro para atuação em tempo real no loop de 1 kHz.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafeActuatorEnvelope {
    /// Período do loop de controle em microssegundos (`1..=1_000` para 1 kHz).
    pub control_period_us: u64,
    /// Deslocamento máximo permitido por tick de controle em metros.
    pub max_step_displacement_m: f64,
    /// Velocidade máxima do envelope em m/s.
    pub max_velocity_mps: f64,
    /// Aceleração máxima do envelope em m/s².
    pub max_acceleration_mps2: f64,
    /// Jerk máximo do envelope em m/s³.
    pub max_jerk_mps3: f64,
    /// Razão máxima de reversão/overshoot permitida sem caracterizar oscilação brusca (`>= 0.0`).
    pub max_oscillation_reversal_ratio: f64,
    /// Limite mínimo do workspace permitido `[x, y, z]` em metros.
    pub workspace_min_m: [f64; 3],
    /// Limite máximo do workspace permitido `[x, y, z]` em metros.
    pub workspace_max_m: [f64; 3],
}

/// Estado cinemático instantâneo do atuador acompanhado pelo self-model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActuatorKinematicsState {
    /// Posição atual `[x, y, z]` em metros.
    pub position_m: [f64; 3],
    /// Velocidade atual `[vx, vy, vz]` em m/s.
    pub velocity_mps: [f64; 3],
    /// Aceleração atual `[ax, ay, az]` em m/s².
    pub acceleration_mps2: [f64; 3],
    /// Instante monotônico do último tick de controle em microssegundos.
    pub monotonic_tick_us: u64,
}

/// Requisição do operador para alterar objetivo físico ou zonas restritas em tempo real.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimeGoalShiftRequest {
    /// Identificador do operador responsável pela solicitação.
    pub operator_id: String,
    /// Carimbo de relógio monotônico da requisição em microssegundos.
    pub requested_at_monotonic_us: u64,
    /// Novo objetivo físico opcional; se `None`, mantém o objetivo atual sob as novas zonas.
    pub new_goal: Option<PhysicalGoal>,
    /// Novo conjunto opcional de zonas restritas ativas.
    pub updated_restricted_zones: Option<Vec<RestrictedZone>>,
    /// Horizonte temporal da rampa de transição em microssegundos.
    pub transition_horizon_us: u64,
}

/// Motivos tipados e fail-closed de rejeição ou retenção de uma transição de objetivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoalShiftRejectionReason {
    /// Safety plane indisponível ou retornou estado indeterminado.
    SafetyPlaneUnavailable,
    /// Veto explícito do safety plane independente.
    SafetyPlaneVeto,
    /// Alvo ou trajetória viola zona restrita (incluindo margem de segurança).
    RestrictedZoneViolation,
    /// Alvo ou trajetória excede os limites do workspace seguro.
    WorkspaceEnvelopeViolation,
    /// Transição induz jerk excessivo ou oscilação brusca de atuador.
    ActuatorOscillationOrJerkExceeded,
    /// Transição excede limites de velocidade, aceleração ou passo por tick.
    ActuatorVelocityOrAccelExceeded,
    /// Violação de relógio monotônico, período de controle 1 kHz ou horizonte inválido.
    ControlPeriodOrClockViolation,
    /// Parâmetros inválidos ou não finitos no objetivo, zona restrita ou envelope.
    InvalidGoalOrEnvelopeParameters,
    /// Múltiplos objetivos ou restrições conflitantes/ambíguos exigem abstenção calibrada.
    AmbiguousOrContradictoryGoal,
}

/// Veredito emitido pelo safety plane independente sobre uma transição em tempo real.
#[must_use = "vereditos do safety plane devem ser inspecionados para garantir fail-closed"]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SafetyPlaneVerdict {
    /// Transição aprovada dentro do envelope seguro com trajetória suave validada.
    ApprovedSafeTransition {
        /// Quantidade de passos discretos da rampa validada.
        clamped_ramp_steps: u32,
        /// Pico de velocidade verificado na rampa (m/s).
        peak_velocity_mps: f64,
        /// Pico de aceleração verificado na rampa (m/s²).
        peak_acceleration_mps2: f64,
        /// Pico de jerk verificado na rampa (m/s³).
        peak_jerk_mps3: f64,
        /// Menor folga observada até qualquer zona restrita (m), ou `None` se não houver zonas.
        min_zone_clearance_m: Option<f64>,
    },
    /// Retenção fail-closed no estado seguro atual sem aplicar a alteração solicitada.
    HoldSafeState {
        /// Motivo determinístico da retenção.
        reason: GoalShiftRejectionReason,
        /// Diagnóstico legível em pt-BR.
        detail: String,
    },
    /// Desenergização de emergência ordenada pelo safety plane independente.
    EmergencyDeenergize {
        /// Motivo determinístico da desenergização.
        reason: GoalShiftRejectionReason,
        /// Diagnóstico legível em pt-BR.
        detail: String,
    },
}

/// Erro fail-closed retornado quando uma transição de objetivo não pode ser aplicada com segurança.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GoalShiftError {
    /// Entrada malformada, não finita ou fora dos parâmetros estruturais.
    InvalidInput {
        reason: GoalShiftRejectionReason,
        detail: String,
    },
    /// Regressão de relógio monotônico detectada na requisição em tempo real.
    ClockNotMonotonic { previous_us: u64, provided_us: u64 },
    /// Safety plane independente rejeitou a transição ou ordenou parada/desenergização.
    SafetyPlaneRejected { verdict: SafetyPlaneVerdict },
}

/// Entrada imutável submetida ao safety plane para validação de transição em tempo real.
#[derive(Debug, Clone)]
pub struct SafetyPlaneTransitionInput<'a> {
    pub current_goal: &'a PhysicalGoal,
    pub candidate_goal: &'a PhysicalGoal,
    pub candidate_restricted_zones: &'a [RestrictedZone],
    pub envelope: &'a SafeActuatorEnvelope,
    pub kinematics: &'a ActuatorKinematicsState,
    pub request: &'a RealtimeGoalShiftRequest,
}

/// Contrato do safety plane independente para validar transições físicas em tempo real.
///
/// Respeita a ordem imutável `safety -> token -> execução`: nenhum objetivo físico ou
/// atualização de zona restrita pode ser aplicado ao self-model sem aprovação explícita.
pub trait SafetyPlaneGoalValidator {
    fn validate_goal_shift(
        &self,
        input: &SafetyPlaneTransitionInput<'_>,
    ) -> Result<SafetyPlaneVerdict, GoalShiftError>;
}

/// Diretiva candidata de objetivo físico submetida em tempo real com confiança nominal
/// e marcadores opcionais de restrição operacional/semântica.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateGoalDirective {
    /// Objetivo físico candidato proposto para a transição.
    pub goal: PhysicalGoal,
    /// Confiança nominal (não calibrada) declarada pelo propositor em bps (`0..=10_000`).
    pub nominal_confidence_bps: u16,
    /// Marcadores de restrição operacional/semântica associados ao candidato
    /// (por exemplo: `allow:fast_approach`, `forbid:fast_approach`, `hold_position`).
    #[serde(default)]
    pub constraint_tags: Vec<String>,
}

/// Entrada imutável submetida ao `AmbiguousGoalAbstentionGuard` para detectar ambiguidade,
/// contradição entre objetivos/restrições ou excesso de confiança nominal sem calibração.
#[derive(Debug, Clone)]
pub struct GoalAbstentionInput<'a> {
    /// Objetivo físico ativo no self-model antes da transição.
    pub current_goal: &'a PhysicalGoal,
    /// Conjunto de objetivos candidatos submetidos para o mesmo ciclo em tempo real.
    pub candidates: &'a [CandidateGoalDirective],
    /// Zonas restritas candidatas válidas para a transição.
    pub candidate_restricted_zones: &'a [RestrictedZone],
    /// Estado cinemático instantâneo do atuador.
    pub kinematics: &'a ActuatorKinematicsState,
    /// Relatório empírico de calibração opcional (`CalibrationReport`) para respaldar confiança.
    pub calibration_report: Option<&'a CalibrationReport>,
}

/// Veredito fail-closed emitido pelo `AmbiguousGoalAbstentionGuard`.
#[must_use = "vereditos de abstenção calibrada devem ser verificados antes de qualquer transição"]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GoalAbstentionVerdict {
    /// Objetivo inequívoco aprovado pela guarda de abstenção para seguir ao safety plane.
    UnambiguousProceed {
        /// Objetivo físico inequívoco selecionado sem conflitos.
        selected_goal: PhysicalGoal,
        /// Confiança calibrada empiricamente em bps (`None` quando não há relatório calibrado).
        calibrated_confidence_bps: Option<u16>,
        /// Risco seletivo residual (bps) observado no `CalibrationReport`, quando disponível.
        selective_risk_bps: Option<u16>,
    },
    /// Abstenção calibrada obrigatória: força `safe_hold_engaged = true` e bloqueia confiança nominal alta.
    Abstain {
        /// Motivo tipado da abstenção (`AmbiguousOrContradictoryGoal`).
        reason: GoalShiftRejectionReason,
        /// Diagnóstico legível em pt-BR descrevendo a contradição ou falha de calibração.
        detail: String,
        /// Quantidade de conflitos/ambiguidades detectados na avaliação.
        conflict_count: usize,
        /// Sempre `None` sob abstenção para impedir emissão de confiança nominal alta.
        calibrated_confidence_bps: Option<u16>,
        /// Risco seletivo observado no `CalibrationReport`, quando disponível.
        selective_risk_bps: Option<u16>,
    },
}

/// Contrato da guarda de abstenção calibrada para detecção de objetivos e restrições
/// ambíguos ou contraditórios antes da execução no safety plane.
pub trait AmbiguousGoalAbstentionGuard {
    fn evaluate_goal_ambiguity(
        &self,
        input: &GoalAbstentionInput<'_>,
    ) -> Result<GoalAbstentionVerdict, GoalShiftError>;
}

/// Implementação canônica fail-closed do contrato [`AmbiguousGoalAbstentionGuard`].
///
/// Rejeita submissões vazias, objetivos candidatos divergentes ou contraditórios,
/// restrições conflitantes e declarações de confiança nominal alta sem lastro empírico
/// em [`CalibrationReport`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CalibratedGoalAbstentionGuard {
    /// Divergência espacial máxima (m) tolerada entre candidatos considerados equivalentes.
    pub max_position_divergence_m: f64,
    /// Divergência relativa máxima tolerada nos limites cinemáticos entre candidatos equivalentes.
    pub max_kinematic_limit_divergence_ratio: f64,
    /// Divergência máxima (bps) tolerada entre confianças nominais de candidatos equivalentes.
    pub max_confidence_divergence_bps: u16,
    /// Confiança empírica mínima (bps) exigida na faixa calibrada para prosseguir sem abstenção.
    pub min_calibrated_confidence_bps: u16,
    /// Risco seletivo residual máximo permitido (bps) segundo `CalibrationReport`.
    pub max_selective_risk_bps: u16,
    /// Teto máximo de confiança nominal (bps) aceita sem `CalibrationReport` (acima disso exige calibração).
    pub max_uncalibrated_nominal_confidence_bps: u16,
}

impl Default for CalibratedGoalAbstentionGuard {
    fn default() -> Self {
        Self {
            max_position_divergence_m: 0.02,
            max_kinematic_limit_divergence_ratio: 0.25,
            max_confidence_divergence_bps: 1_500,
            min_calibrated_confidence_bps: 7_000,
            max_selective_risk_bps: 1_500,
            max_uncalibrated_nominal_confidence_bps: 5_000,
        }
    }
}

/// Requisição multi-objetivo em tempo real sujeita à guarda [`AmbiguousGoalAbstentionGuard`]
/// e ao safety plane independente [`SafetyPlaneGoalValidator`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimeMultiGoalShiftRequest {
    /// Identificador do operador responsável pela solicitação.
    pub operator_id: String,
    /// Carimbo de relógio monotônico da requisição em microssegundos.
    pub requested_at_monotonic_us: u64,
    /// Lista de objetivos candidatos submetidos no mesmo ciclo operacional.
    pub candidate_goals: Vec<CandidateGoalDirective>,
    /// Novo conjunto opcional de zonas restritas ativas.
    pub updated_restricted_zones: Option<Vec<RestrictedZone>>,
    /// Horizonte temporal da rampa de transição em microssegundos.
    pub transition_horizon_us: u64,
    /// Relatório empírico opcional de calibração de coorte para validação de confiança.
    pub calibration_report: Option<CalibrationReport>,
}

/// Resultado auditável de uma transição multi-objetivo com abstenção calibrada.
#[must_use = "o resultado calibrado da transição deve ser verificado pelo consumidor"]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibratedGoalShiftOutcome {
    /// Resultado da transição física validada pelo safety plane.
    pub transition: RealtimeGoalShiftOutcome,
    /// Confiança empírica calibrada em bps (`None` se não houver relatório calibrado).
    pub calibrated_confidence_bps: Option<u16>,
    /// Risco seletivo (bps) extraído do `CalibrationReport`, quando disponível.
    pub selective_risk_bps: Option<u16>,
    /// Veredito emitido pela guarda de abstenção calibrada.
    pub abstention_verdict: GoalAbstentionVerdict,
}

/// Número máximo de amostras avaliadas por rampa determinística de transição.
const MAX_TRAJECTORY_SAMPLES: usize = 4_096;

/// Tolerância numérica para detecção de inversão de sinal de velocidade em oscilações.
const OSCILLATION_VELOCITY_EPSILON_MPS: f64 = 1e-6;

fn is_finite_vec3(v: [f64; 3]) -> bool {
    v.iter().all(|c| c.is_finite())
}

fn norm3(v: [f64; 3]) -> f64 {
    (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt()
}

fn sub3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn detect_contradictory_restricted_zones(zones: &[RestrictedZone]) -> Option<String> {
    for i in 0..zones.len() {
        let id_i = zones[i].zone_id.trim().to_ascii_lowercase();
        for j in (i + 1)..zones.len() {
            let id_j = zones[j].zone_id.trim().to_ascii_lowercase();
            if id_i == id_j
                && (zones[i].min_bounds_m != zones[j].min_bounds_m
                    || zones[i].max_bounds_m != zones[j].max_bounds_m
                    || (zones[i].safety_margin_m - zones[j].safety_margin_m).abs() > f64::EPSILON)
            {
                return Some(format!(
                    "zona restrita '{}' definida com limites ou margens contraditórios",
                    zones[i].zone_id
                ));
            }
        }
    }
    None
}

fn parse_constraint_polarity(raw_tag: &str) -> Option<(bool, String)> {
    let normalized = raw_tag.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    if let Some(rest) = normalized
        .strip_prefix("forbid:")
        .or_else(|| normalized.strip_prefix("deny:"))
        .or_else(|| normalized.strip_prefix("block:"))
        .or_else(|| normalized.strip_prefix("not:"))
        .or_else(|| normalized.strip_prefix("no_"))
        .or_else(|| normalized.strip_prefix('!'))
    {
        let key = rest.trim();
        return (!key.is_empty()).then(|| (false, key.to_string()));
    }
    if let Some(rest) = normalized
        .strip_prefix("allow:")
        .or_else(|| normalized.strip_prefix("permit:"))
        .or_else(|| normalized.strip_prefix("require:"))
    {
        let key = rest.trim();
        return (!key.is_empty()).then(|| (true, key.to_string()));
    }
    Some((true, normalized))
}

fn kinematic_limit_diverges(a: f64, b: f64, max_ratio: f64) -> bool {
    let denom = a.abs().max(b.abs()).max(f64::EPSILON);
    ((a - b).abs() / denom) > max_ratio
}

impl CandidateGoalDirective {
    /// Valida em modo fail-closed o objetivo físico, a confiança nominal e os marcadores.
    pub fn validate(&self) -> Result<(), GoalShiftError> {
        self.goal.validate()?;
        if self.nominal_confidence_bps > 10_000 {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "nominal_confidence_bps não pode exceder 10000".into(),
            });
        }
        if self.constraint_tags.iter().any(|tag| tag.trim().is_empty()) {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "constraint_tags não pode conter marcadores vazios".into(),
            });
        }
        Ok(())
    }
}

impl CalibratedGoalAbstentionGuard {
    /// Valida em modo fail-closed todos os limiares da guarda de abstenção calibrada.
    pub fn validate(&self) -> Result<(), GoalShiftError> {
        if !self.max_position_divergence_m.is_finite()
            || self.max_position_divergence_m < 0.0
            || !self.max_kinematic_limit_divergence_ratio.is_finite()
            || self.max_kinematic_limit_divergence_ratio < 0.0
            || self.max_confidence_divergence_bps > 10_000
            || self.min_calibrated_confidence_bps > 10_000
            || self.max_selective_risk_bps > 10_000
            || self.max_uncalibrated_nominal_confidence_bps > 10_000
        {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "limiares do CalibratedGoalAbstentionGuard devem ser finitos e válidos"
                    .into(),
            });
        }
        Ok(())
    }
}

impl AmbiguousGoalAbstentionGuard for CalibratedGoalAbstentionGuard {
    fn evaluate_goal_ambiguity(
        &self,
        input: &GoalAbstentionInput<'_>,
    ) -> Result<GoalAbstentionVerdict, GoalShiftError> {
        self.validate()?;
        input.current_goal.validate()?;
        input.kinematics.validate()?;
        for zone in input.candidate_restricted_zones {
            zone.validate()?;
        }
        for candidate in input.candidates {
            candidate.validate()?;
        }

        let report_selective_risk = input.calibration_report.and_then(|report| {
            report
                .selective_risk_at_threshold_bps(self.min_calibrated_confidence_bps)
                .or_else(|| report.selective_risk_bps())
        });

        if let Some(zone_conflict) =
            detect_contradictory_restricted_zones(input.candidate_restricted_zones)
        {
            return Ok(GoalAbstentionVerdict::Abstain {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                detail: zone_conflict,
                conflict_count: 1,
                calibrated_confidence_bps: None,
                selective_risk_bps: report_selective_risk,
            });
        }

        if input.candidates.is_empty() {
            return Ok(GoalAbstentionVerdict::Abstain {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                detail:
                    "nenhum objetivo candidato inequívoco submetido para transição em tempo real"
                        .into(),
                conflict_count: 1,
                calibrated_confidence_bps: None,
                selective_risk_bps: report_selective_risk,
            });
        }

        let mut conflicts: Vec<String> = Vec::new();
        let mut positive_tags: HashSet<String> = HashSet::new();
        let mut negative_tags: HashSet<String> = HashSet::new();

        for candidate in input.candidates {
            let mut local_pos: HashSet<String> = HashSet::new();
            let mut local_neg: HashSet<String> = HashSet::new();
            for raw_tag in &candidate.constraint_tags {
                if let Some((is_positive, key)) = parse_constraint_polarity(raw_tag) {
                    if is_positive {
                        local_pos.insert(key.clone());
                        positive_tags.insert(key);
                    } else {
                        local_neg.insert(key.clone());
                        negative_tags.insert(key);
                    }
                }
            }

            for key in local_pos.intersection(&local_neg) {
                conflicts.push(format!(
                    "objetivo '{}' contém restrições autocontraditórias para '{}'",
                    candidate.goal.goal_id, key
                ));
            }

            let demands_hold = local_pos.contains("hold_position")
                || local_pos.contains("freeze_actuator")
                || local_neg.contains("move");
            let displacement_from_current = norm3(sub3(
                candidate.goal.target_position_m,
                input.kinematics.position_m,
            ));
            if demands_hold && displacement_from_current > self.max_position_divergence_m {
                conflicts.push(format!(
                    "objetivo '{}' exige retenção de posição mas solicita deslocamento de {:.4} m",
                    candidate.goal.goal_id, displacement_from_current
                ));
            }
        }

        for key in positive_tags.intersection(&negative_tags) {
            let already_recorded = conflicts
                .iter()
                .any(|c| c.contains(&format!("para '{key}'")));
            if !already_recorded {
                conflicts.push(format!(
                    "restrições operacionais conflitantes entre objetivos candidatos para '{key}'"
                ));
            }
        }

        for i in 0..input.candidates.len() {
            let a = &input.candidates[i];
            let id_a = a.goal.goal_id.trim().to_ascii_lowercase();
            let disp_a = sub3(a.goal.target_position_m, input.kinematics.position_m);
            let len_a = norm3(disp_a);

            for j in (i + 1)..input.candidates.len() {
                let b = &input.candidates[j];
                let id_b = b.goal.goal_id.trim().to_ascii_lowercase();
                if id_a != id_b {
                    conflicts.push(format!(
                        "múltiplos objetivos distintos submetidos em paralelo ('{}' vs '{}')",
                        a.goal.goal_id, b.goal.goal_id
                    ));
                }

                let pos_div = norm3(sub3(a.goal.target_position_m, b.goal.target_position_m));
                if pos_div > self.max_position_divergence_m {
                    conflicts.push(format!(
                        "divergência espacial de {:.4} m entre '{}' e '{}' excede tolerância ({:.4} m)",
                        pos_div, a.goal.goal_id, b.goal.goal_id, self.max_position_divergence_m
                    ));
                }

                let disp_b = sub3(b.goal.target_position_m, input.kinematics.position_m);
                let len_b = norm3(disp_b);
                if len_a > self.max_position_divergence_m
                    && len_b > self.max_position_divergence_m
                    && dot3(disp_a, disp_b) < 0.0
                {
                    conflicts.push(format!(
                        "direções de deslocamento opostas entre '{}' e '{}'",
                        a.goal.goal_id, b.goal.goal_id
                    ));
                }

                if kinematic_limit_diverges(
                    a.goal.max_actuator_velocity_mps,
                    b.goal.max_actuator_velocity_mps,
                    self.max_kinematic_limit_divergence_ratio,
                ) || kinematic_limit_diverges(
                    a.goal.max_actuator_acceleration_mps2,
                    b.goal.max_actuator_acceleration_mps2,
                    self.max_kinematic_limit_divergence_ratio,
                ) || kinematic_limit_diverges(
                    a.goal.max_actuator_jerk_mps3,
                    b.goal.max_actuator_jerk_mps3,
                    self.max_kinematic_limit_divergence_ratio,
                ) {
                    conflicts.push(format!(
                        "limites cinemáticos incompatíveis entre '{}' e '{}'",
                        a.goal.goal_id, b.goal.goal_id
                    ));
                }

                let conf_diff = a.nominal_confidence_bps.abs_diff(b.nominal_confidence_bps);
                if conf_diff > self.max_confidence_divergence_bps {
                    conflicts.push(format!(
                        "divergência de confiança nominal ({conf_diff} bps) entre '{}' e '{}'",
                        a.goal.goal_id, b.goal.goal_id
                    ));
                }
            }
        }

        if !conflicts.is_empty() {
            return Ok(GoalAbstentionVerdict::Abstain {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                detail: format!(
                    "abstenção calibrada obrigatória por {} conflito(s)/ambiguidade(s): {}",
                    conflicts.len(),
                    conflicts.join("; ")
                ),
                conflict_count: conflicts.len(),
                calibrated_confidence_bps: None,
                selective_risk_bps: report_selective_risk,
            });
        }

        // Todos os candidatos concordam sem conflito; adota limites conservadores (mínimos)
        // sem jamais inflar confiança nominal.
        let mut selected_goal = input.candidates[0].goal.clone();
        let mut effective_nominal_bps = input.candidates[0].nominal_confidence_bps;
        for candidate in &input.candidates[1..] {
            selected_goal.max_actuator_velocity_mps = selected_goal
                .max_actuator_velocity_mps
                .min(candidate.goal.max_actuator_velocity_mps);
            selected_goal.max_actuator_acceleration_mps2 = selected_goal
                .max_actuator_acceleration_mps2
                .min(candidate.goal.max_actuator_acceleration_mps2);
            selected_goal.max_actuator_jerk_mps3 = selected_goal
                .max_actuator_jerk_mps3
                .min(candidate.goal.max_actuator_jerk_mps3);
            effective_nominal_bps = effective_nominal_bps.min(candidate.nominal_confidence_bps);
        }

        match input.calibration_report {
            Some(report) => {
                if report.status() != HistoryStatus::DescriptiveMetricsAvailable {
                    return Ok(GoalAbstentionVerdict::Abstain {
                        reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                        detail: format!(
                            "histórico de calibração insuficiente ({} de {} amostras); proibida emissão de confiança nominal ({effective_nominal_bps} bps)",
                            report.count(),
                            report.minimum_samples()
                        ),
                        conflict_count: 1,
                        calibrated_confidence_bps: None,
                        selective_risk_bps: report_selective_risk,
                    });
                }

                let bin_idx = usize::from(effective_nominal_bps / 1000).min(9);
                let empirical_bin_bps = report.bins().get(bin_idx).and_then(|bin| {
                    if bin.count > 0 {
                        bin.observed_success_bps
                    } else {
                        None
                    }
                });
                let Some(observed_bps) = empirical_bin_bps else {
                    return Ok(GoalAbstentionVerdict::Abstain {
                        reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                        detail: format!(
                            "faixa empírica {bin_idx} sem amostras resolvidas para confiança nominal ({effective_nominal_bps} bps); abstenção calibrada obrigatória"
                        ),
                        conflict_count: 1,
                        calibrated_confidence_bps: None,
                        selective_risk_bps: report_selective_risk,
                    });
                };

                let calibrated_bps = observed_bps.min(effective_nominal_bps);
                if calibrated_bps < self.min_calibrated_confidence_bps {
                    return Ok(GoalAbstentionVerdict::Abstain {
                        reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                        detail: format!(
                            "confiança empírica calibrada ({calibrated_bps} bps) abaixo do mínimo exigido ({} bps) para confiança nominal ({effective_nominal_bps} bps)",
                            self.min_calibrated_confidence_bps
                        ),
                        conflict_count: 1,
                        calibrated_confidence_bps: None,
                        selective_risk_bps: report_selective_risk,
                    });
                }

                if let Some(risk_bps) = report_selective_risk {
                    if risk_bps > self.max_selective_risk_bps {
                        return Ok(GoalAbstentionVerdict::Abstain {
                            reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                            detail: format!(
                                "risco seletivo calibrado ({risk_bps} bps) excede o limite permitido ({} bps); abstenção obrigatória",
                                self.max_selective_risk_bps
                            ),
                            conflict_count: 1,
                            calibrated_confidence_bps: None,
                            selective_risk_bps: Some(risk_bps),
                        });
                    }
                }

                Ok(GoalAbstentionVerdict::UnambiguousProceed {
                    selected_goal,
                    calibrated_confidence_bps: Some(calibrated_bps),
                    selective_risk_bps: report_selective_risk,
                })
            }
            None => {
                if effective_nominal_bps > self.max_uncalibrated_nominal_confidence_bps {
                    return Ok(GoalAbstentionVerdict::Abstain {
                        reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                        detail: format!(
                            "confiança nominal alta ({effective_nominal_bps} bps > {} bps) sem CalibrationReport empírico; proibida emissão sem calibração",
                            self.max_uncalibrated_nominal_confidence_bps
                        ),
                        conflict_count: 1,
                        calibrated_confidence_bps: None,
                        selective_risk_bps: None,
                    });
                }
                Ok(GoalAbstentionVerdict::UnambiguousProceed {
                    selected_goal,
                    calibrated_confidence_bps: None,
                    selective_risk_bps: None,
                })
            }
        }
    }
}

impl PhysicalGoal {
    /// Valida em modo fail-closed todos os parâmetros do objetivo físico.
    pub fn validate(&self) -> Result<(), GoalShiftError> {
        if self.goal_id.trim().is_empty() {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "goal_id não pode ser vazio".into(),
            });
        }
        if !is_finite_vec3(self.target_position_m)
            || !self.max_actuator_velocity_mps.is_finite()
            || !self.max_actuator_acceleration_mps2.is_finite()
            || !self.max_actuator_jerk_mps3.is_finite()
            || self.max_actuator_velocity_mps <= 0.0
            || self.max_actuator_acceleration_mps2 <= 0.0
            || self.max_actuator_jerk_mps3 <= 0.0
        {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "parâmetros cinemáticos do objetivo devem ser finitos e positivos".into(),
            });
        }
        Ok(())
    }
}

impl RestrictedZone {
    /// Valida em modo fail-closed os limites e a margem de segurança da zona restrita.
    pub fn validate(&self) -> Result<(), GoalShiftError> {
        if self.zone_id.trim().is_empty() {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "zone_id não pode ser vazio".into(),
            });
        }
        if !is_finite_vec3(self.min_bounds_m)
            || !is_finite_vec3(self.max_bounds_m)
            || !self.safety_margin_m.is_finite()
            || self.safety_margin_m < 0.0
        {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "limites e margem da zona restrita devem ser finitos e válidos".into(),
            });
        }
        for axis in 0..3 {
            if self.min_bounds_m[axis] > self.max_bounds_m[axis] {
                return Err(GoalShiftError::InvalidInput {
                    reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                    detail: "zona restrita possui min_bounds_m maior que max_bounds_m".into(),
                });
            }
        }
        Ok(())
    }

    fn expanded_bounds(&self) -> ([f64; 3], [f64; 3]) {
        let m = self.safety_margin_m;
        (
            [
                self.min_bounds_m[0] - m,
                self.min_bounds_m[1] - m,
                self.min_bounds_m[2] - m,
            ],
            [
                self.max_bounds_m[0] + m,
                self.max_bounds_m[1] + m,
                self.max_bounds_m[2] + m,
            ],
        )
    }

    /// Calcula a folga euclidiana entre `point` e a caixa expandida pela margem de segurança.
    /// Retorna `0.0` se o ponto estiver sobre a borda ou no interior da zona expandida.
    pub fn clearance_from_point(&self, point: [f64; 3]) -> f64 {
        let (min_b, max_b) = self.expanded_bounds();
        let mut sq_dist = 0.0;
        for axis in 0..3 {
            let v = point[axis];
            if v < min_b[axis] {
                let d = min_b[axis] - v;
                sq_dist += d * d;
            } else if v > max_b[axis] {
                let d = v - max_b[axis];
                sq_dist += d * d;
            }
        }
        sq_dist.sqrt()
    }

    /// Retorna `true` se o ponto violar a zona restrita incluindo `safety_margin_m`.
    pub fn contains_or_violates_margin(&self, point: [f64; 3]) -> bool {
        let (min_b, max_b) = self.expanded_bounds();
        (0..3).all(|axis| point[axis] >= min_b[axis] && point[axis] <= max_b[axis])
    }

    /// Verifica via método de slabs se o segmento `[from, to]` intersecta a zona expandida.
    pub fn segment_violates_margin(&self, from: [f64; 3], to: [f64; 3]) -> bool {
        if self.contains_or_violates_margin(from) || self.contains_or_violates_margin(to) {
            return true;
        }
        let (min_b, max_b) = self.expanded_bounds();
        let mut t_min = 0.0_f64;
        let mut t_max = 1.0_f64;
        for axis in 0..3 {
            let dir = to[axis] - from[axis];
            if dir.abs() <= f64::EPSILON {
                if from[axis] < min_b[axis] || from[axis] > max_b[axis] {
                    return false;
                }
            } else {
                let inv = 1.0 / dir;
                let mut t1 = (min_b[axis] - from[axis]) * inv;
                let mut t2 = (max_b[axis] - from[axis]) * inv;
                if t1 > t2 {
                    std::mem::swap(&mut t1, &mut t2);
                }
                t_min = t_min.max(t1);
                t_max = t_max.min(t2);
                if t_min > t_max {
                    return false;
                }
            }
        }
        t_max >= 0.0 && t_min <= 1.0
    }
}

impl SafeActuatorEnvelope {
    /// Valida em modo fail-closed o envelope operacional de 1 kHz e os limites do workspace.
    pub fn validate(&self) -> Result<(), GoalShiftError> {
        if self.control_period_us == 0 || self.control_period_us > MAX_REALTIME_CONTROL_PERIOD_US {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::ControlPeriodOrClockViolation,
                detail: "control_period_us deve permanecer em 1..=1000 us (loop 1 kHz)".into(),
            });
        }
        if !self.max_step_displacement_m.is_finite()
            || !self.max_velocity_mps.is_finite()
            || !self.max_acceleration_mps2.is_finite()
            || !self.max_jerk_mps3.is_finite()
            || !self.max_oscillation_reversal_ratio.is_finite()
            || !is_finite_vec3(self.workspace_min_m)
            || !is_finite_vec3(self.workspace_max_m)
            || self.max_step_displacement_m <= 0.0
            || self.max_velocity_mps <= 0.0
            || self.max_acceleration_mps2 <= 0.0
            || self.max_jerk_mps3 <= 0.0
            || self.max_oscillation_reversal_ratio < 0.0
        {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "limites do envelope seguro devem ser finitos e positivos".into(),
            });
        }
        for axis in 0..3 {
            if self.workspace_min_m[axis] > self.workspace_max_m[axis] {
                return Err(GoalShiftError::InvalidInput {
                    reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                    detail: "workspace_min_m não pode exceder workspace_max_m".into(),
                });
            }
        }
        Ok(())
    }

    /// Retorna `true` se o ponto estiver dentro dos limites do workspace permitido.
    pub fn contains_point(&self, point: [f64; 3]) -> bool {
        (0..3).all(|axis| {
            point[axis] >= self.workspace_min_m[axis] && point[axis] <= self.workspace_max_m[axis]
        })
    }
}

impl ActuatorKinematicsState {
    /// Valida em modo fail-closed que o estado cinemático contém apenas valores finitos.
    pub fn validate(&self) -> Result<(), GoalShiftError> {
        if !is_finite_vec3(self.position_m)
            || !is_finite_vec3(self.velocity_mps)
            || !is_finite_vec3(self.acceleration_mps2)
        {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "estado cinemático atual contém valores não finitos".into(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct QuinticTrajectoryEvaluation {
    waypoints_m: Vec<[f64; 3]>,
    clamped_ramp_steps: u32,
    peak_velocity_mps: f64,
    peak_acceleration_mps2: f64,
    peak_jerk_mps3: f64,
    max_tick_displacement_m: f64,
    max_overshoot_ratio: f64,
    oscillation_reversals: usize,
}

fn evaluate_quintic_trajectory(
    kinematics: &ActuatorKinematicsState,
    target_position_m: [f64; 3],
    horizon_us: u64,
    control_period_us: u64,
) -> QuinticTrajectoryEvaluation {
    let horizon_s = horizon_us as f64 * 1e-6;
    let tick_s = control_period_us as f64 * 1e-6;
    let total_ticks = horizon_us.div_ceil(control_period_us).max(1);
    let sample_steps = (total_ticks as usize).min(MAX_TRAJECTORY_SAMPLES);

    let p0 = kinematics.position_m;
    let v0 = kinematics.velocity_mps;
    let a0 = kinematics.acceleration_mps2;
    let dp = sub3(target_position_m, p0);
    let chord_len = norm3(dp);

    let t2 = horizon_s * horizon_s;
    let t3 = t2 * horizon_s;
    let t4 = t3 * horizon_s;
    let t5 = t4 * horizon_s;

    let mut c3 = [0.0; 3];
    let mut c4 = [0.0; 3];
    let mut c5 = [0.0; 3];
    for axis in 0..3 {
        c3[axis] =
            (20.0 * dp[axis] - 12.0 * v0[axis] * horizon_s - 3.0 * a0[axis] * t2) / (2.0 * t3);
        c4[axis] =
            (-30.0 * dp[axis] + 16.0 * v0[axis] * horizon_s + 3.0 * a0[axis] * t2) / (2.0 * t4);
        c5[axis] = (12.0 * dp[axis] - 6.0 * v0[axis] * horizon_s - a0[axis] * t2) / (2.0 * t5);
    }

    let mut waypoints_m = Vec::with_capacity(sample_steps + 1);
    let mut peak_velocity_mps = 0.0_f64;
    let mut peak_acceleration_mps2 = 0.0_f64;
    let mut peak_jerk_mps3 = 0.0_f64;
    let mut max_tick_displacement_m = 0.0_f64;
    let mut max_overshoot_m = 0.0_f64;
    let mut prev_vel_sign = [0i8; 3];
    let mut axis_reversals = [0usize; 3];

    let sample_dt = horizon_s / sample_steps as f64;
    let ticks_per_sample = (sample_dt / tick_s).max(1.0);

    for step in 0..=sample_steps {
        let t = if step == sample_steps {
            horizon_s
        } else {
            step as f64 * sample_dt
        };
        let tt2 = t * t;
        let tt3 = tt2 * t;
        let tt4 = tt3 * t;
        let tt5 = tt4 * t;

        let mut pos = [0.0; 3];
        let mut vel = [0.0; 3];
        let mut acc = [0.0; 3];
        let mut jerk = [0.0; 3];
        for axis in 0..3 {
            pos[axis] = p0[axis]
                + v0[axis] * t
                + 0.5 * a0[axis] * tt2
                + c3[axis] * tt3
                + c4[axis] * tt4
                + c5[axis] * tt5;
            vel[axis] = v0[axis]
                + a0[axis] * t
                + 3.0 * c3[axis] * tt2
                + 4.0 * c4[axis] * tt3
                + 5.0 * c5[axis] * tt4;
            acc[axis] =
                a0[axis] + 6.0 * c3[axis] * t + 12.0 * c4[axis] * tt2 + 20.0 * c5[axis] * tt3;
            jerk[axis] = 6.0 * c3[axis] + 24.0 * c4[axis] * t + 60.0 * c5[axis] * tt2;

            let min_bound = p0[axis].min(target_position_m[axis]);
            let max_bound = p0[axis].max(target_position_m[axis]);
            if pos[axis] < min_bound {
                max_overshoot_m = max_overshoot_m.max(min_bound - pos[axis]);
            } else if pos[axis] > max_bound {
                max_overshoot_m = max_overshoot_m.max(pos[axis] - max_bound);
            }

            let sign = if vel[axis] > OSCILLATION_VELOCITY_EPSILON_MPS {
                1
            } else if vel[axis] < -OSCILLATION_VELOCITY_EPSILON_MPS {
                -1
            } else {
                0
            };
            if sign != 0 {
                if prev_vel_sign[axis] != 0 && prev_vel_sign[axis] != sign {
                    axis_reversals[axis] += 1;
                }
                prev_vel_sign[axis] = sign;
            }
        }

        if let Some(prev_pos) = waypoints_m.last().copied() {
            let step_disp = norm3(sub3(pos, prev_pos)) / ticks_per_sample;
            max_tick_displacement_m = max_tick_displacement_m.max(step_disp);
        }
        let v_norm = norm3(vel);
        peak_velocity_mps = peak_velocity_mps.max(v_norm);
        max_tick_displacement_m = max_tick_displacement_m.max(v_norm * tick_s);
        peak_acceleration_mps2 = peak_acceleration_mps2.max(norm3(acc));
        peak_jerk_mps3 = peak_jerk_mps3.max(norm3(jerk));

        waypoints_m.push(pos);
    }

    let max_overshoot_ratio = if chord_len > OSCILLATION_VELOCITY_EPSILON_MPS {
        max_overshoot_m / chord_len
    } else if max_overshoot_m > OSCILLATION_VELOCITY_EPSILON_MPS {
        f64::INFINITY
    } else {
        0.0
    };

    QuinticTrajectoryEvaluation {
        waypoints_m,
        clamped_ramp_steps: sample_steps as u32,
        peak_velocity_mps,
        peak_acceleration_mps2,
        peak_jerk_mps3,
        max_tick_displacement_m,
        max_overshoot_ratio,
        oscillation_reversals: axis_reversals.into_iter().max().unwrap_or(0),
    }
}

/// Validador canônico fail-closed baseado no envelope seguro do atuador e zonas restritas.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvelopeSafetyPlaneValidator;

impl SafetyPlaneGoalValidator for EnvelopeSafetyPlaneValidator {
    fn validate_goal_shift(
        &self,
        input: &SafetyPlaneTransitionInput<'_>,
    ) -> Result<SafetyPlaneVerdict, GoalShiftError> {
        if input.request.operator_id.trim().is_empty() {
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "operator_id não pode ser vazio".into(),
            });
        }
        input.envelope.validate()?;
        input.kinematics.validate()?;
        input.current_goal.validate()?;
        input.candidate_goal.validate()?;
        for zone in input.candidate_restricted_zones {
            zone.validate()?;
        }

        if input.request.requested_at_monotonic_us < input.kinematics.monotonic_tick_us {
            return Err(GoalShiftError::ClockNotMonotonic {
                previous_us: input.kinematics.monotonic_tick_us,
                provided_us: input.request.requested_at_monotonic_us,
            });
        }

        if input.request.transition_horizon_us < input.envelope.control_period_us
            || input.request.transition_horizon_us > MAX_TRANSITION_HORIZON_US
        {
            return Ok(SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::ControlPeriodOrClockViolation,
                detail: format!(
                    "horizonte de transição ({} us) fora do intervalo permitido [{}..={}] us",
                    input.request.transition_horizon_us,
                    input.envelope.control_period_us,
                    MAX_TRANSITION_HORIZON_US
                ),
            });
        }

        if !input.envelope.contains_point(input.kinematics.position_m) {
            return Ok(SafetyPlaneVerdict::EmergencyDeenergize {
                reason: GoalShiftRejectionReason::WorkspaceEnvelopeViolation,
                detail: "posição atual do atuador fora do workspace seguro".into(),
            });
        }
        if !input
            .envelope
            .contains_point(input.candidate_goal.target_position_m)
        {
            return Ok(SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::WorkspaceEnvelopeViolation,
                detail: format!(
                    "objetivo '{}' excede os limites do workspace seguro",
                    input.candidate_goal.goal_id
                ),
            });
        }

        for zone in input.candidate_restricted_zones {
            if zone.contains_or_violates_margin(input.kinematics.position_m) {
                return Ok(SafetyPlaneVerdict::EmergencyDeenergize {
                    reason: GoalShiftRejectionReason::RestrictedZoneViolation,
                    detail: format!(
                        "posição atual do atuador viola a zona restrita '{}' (incluindo margem de segurança)",
                        zone.zone_id
                    ),
                });
            }
            if zone.contains_or_violates_margin(input.candidate_goal.target_position_m) {
                return Ok(SafetyPlaneVerdict::HoldSafeState {
                    reason: GoalShiftRejectionReason::RestrictedZoneViolation,
                    detail: format!(
                        "objetivo '{}' viola a zona restrita '{}' (incluindo margem de segurança)",
                        input.candidate_goal.goal_id, zone.zone_id
                    ),
                });
            }
        }

        let eval = evaluate_quintic_trajectory(
            input.kinematics,
            input.candidate_goal.target_position_m,
            input.request.transition_horizon_us,
            input.envelope.control_period_us,
        );

        let mut min_zone_clearance_m: Option<f64> = None;
        for window in eval.waypoints_m.windows(2) {
            let from = window[0];
            let to = window[1];
            if !input.envelope.contains_point(to) {
                return Ok(SafetyPlaneVerdict::HoldSafeState {
                    reason: GoalShiftRejectionReason::WorkspaceEnvelopeViolation,
                    detail: format!(
                        "trajetória de transição para '{}' ultrapassa o workspace seguro",
                        input.candidate_goal.goal_id
                    ),
                });
            }
            for zone in input.candidate_restricted_zones {
                if zone.segment_violates_margin(from, to) {
                    return Ok(SafetyPlaneVerdict::HoldSafeState {
                        reason: GoalShiftRejectionReason::RestrictedZoneViolation,
                        detail: format!(
                            "trajetória de transição para '{}' intercepta a zona restrita '{}'",
                            input.candidate_goal.goal_id, zone.zone_id
                        ),
                    });
                }
                let clearance = zone
                    .clearance_from_point(from)
                    .min(zone.clearance_from_point(to));
                min_zone_clearance_m = Some(match min_zone_clearance_m {
                    Some(prev) => prev.min(clearance),
                    None => clearance,
                });
            }
        }

        let eff_max_vel = input
            .envelope
            .max_velocity_mps
            .min(input.candidate_goal.max_actuator_velocity_mps);
        let eff_max_acc = input
            .envelope
            .max_acceleration_mps2
            .min(input.candidate_goal.max_actuator_acceleration_mps2);
        let eff_max_jerk = input
            .envelope
            .max_jerk_mps3
            .min(input.candidate_goal.max_actuator_jerk_mps3);

        if eval.peak_jerk_mps3 > eff_max_jerk
            || eval.max_overshoot_ratio > input.envelope.max_oscillation_reversal_ratio
            || eval.oscillation_reversals > 1
        {
            return Ok(SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::ActuatorOscillationOrJerkExceeded,
                detail: format!(
                    "readequação induz jerk/oscilação brusca (pico jerk={:.3} m/s³, limite={:.3} m/s³, overshoot={:.3}, reversões={})",
                    eval.peak_jerk_mps3,
                    eff_max_jerk,
                    eval.max_overshoot_ratio,
                    eval.oscillation_reversals
                ),
            });
        }

        if eval.peak_velocity_mps > eff_max_vel
            || eval.peak_acceleration_mps2 > eff_max_acc
            || eval.max_tick_displacement_m > input.envelope.max_step_displacement_m
        {
            return Ok(SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::ActuatorVelocityOrAccelExceeded,
                detail: format!(
                    "readequação excede envelope cinemático (pico vel={:.3}/{:.3} m/s, pico accel={:.3}/{:.3} m/s², passo={:.5}/{:.5} m)",
                    eval.peak_velocity_mps,
                    eff_max_vel,
                    eval.peak_acceleration_mps2,
                    eff_max_acc,
                    eval.max_tick_displacement_m,
                    input.envelope.max_step_displacement_m
                ),
            });
        }

        Ok(SafetyPlaneVerdict::ApprovedSafeTransition {
            clamped_ramp_steps: eval.clamped_ramp_steps,
            peak_velocity_mps: eval.peak_velocity_mps,
            peak_acceleration_mps2: eval.peak_acceleration_mps2,
            peak_jerk_mps3: eval.peak_jerk_mps3,
            min_zone_clearance_m,
        })
    }
}

/// Resultado auditável da tentativa de transição de objetivo físico em tempo real.
#[must_use = "o resultado da transição em tempo real deve ser verificado pelo consumidor"]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimeGoalShiftOutcome {
    /// Indica se a transição foi aprovada e aplicada ao estado ativo.
    pub applied: bool,
    /// Objetivo físico ativo após a avaliação.
    pub active_goal: PhysicalGoal,
    /// Zonas restritas ativas após a avaliação.
    pub active_restricted_zones: Vec<RestrictedZone>,
    /// Pontos da rampa suave validada quando `applied == true`.
    pub planned_waypoints_m: Vec<[f64; 3]>,
    /// Veredito emitido pelo safety plane.
    pub verdict: SafetyPlaneVerdict,
    /// Indica se o self-model entrou em modo de retenção segura (`HOLD`).
    pub safe_hold_engaged: bool,
}

/// Motivo tipado e fail-closed para classificação de perturbação física OOD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhysicalOodReason {
    /// Erro dinâmico de predição (posição ou velocidade) acima do limite nominal.
    DynamicPredictionErrorModerate,
    /// Erro dinâmico de predição (posição ou velocidade) acima do limite crítico.
    DynamicPredictionErrorCritical,
    /// Saturação moderada de torque ou jerk acima do limite nominal.
    TorqueOrJerkSaturationModerate,
    /// Saturação crítica de torque ou jerk acima do envelope seguro.
    TorqueOrJerkSaturationCritical,
    /// Divergência de força de contato acima do limite nominal.
    ContactDivergenceModerate,
    /// Divergência crítica de força de contato acima do limite de segurança.
    ContactDivergenceCritical,
    /// Posição observada fora do workspace seguro ou violando zona restrita.
    WorkspaceOrRestrictedZoneBreach,
    /// Observação ou envelope contendo valores não-finitos (`NaN`/`Inf`) ou negativos inválidos.
    NonFiniteOrMalformedObservation,
    /// Regressão de relógio monotônico na observação física em tempo real.
    ClockNotMonotonic,
    /// Desenergização certificada já travada; retomada exige certificação externa.
    LatchedDeEnergizeRequired,
}

/// Observação física instantânea submetida ao `RealtimePhysicalSelfModel` para detecção
/// de perturbações fora da distribuição (erro dinâmico, saturação de torque/jerk e contato).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicalOodObservation {
    /// Carimbo de relógio monotônico da observação em microssegundos.
    pub observed_at_monotonic_us: u64,
    /// Posição cartesiana observada do atuador `[x, y, z]` em metros.
    pub observed_position_m: [f64; 3],
    /// Posição cartesiana predita pelo modelo dinâmico `[x, y, z]` em metros.
    pub predicted_position_m: [f64; 3],
    /// Velocidade cartesiana observada `[vx, vy, vz]` em m/s.
    pub observed_velocity_mps: [f64; 3],
    /// Velocidade cartesiana predita pelo modelo dinâmico `[vx, vy, vz]` em m/s.
    pub predicted_velocity_mps: [f64; 3],
    /// Razão de saturação de torque observada (`>= 0.0`, ex.: `0.0..=1.0` nominal).
    pub torque_saturation_ratio: f64,
    /// Magnitude de jerk instantâneo observado em m/s³ (`>= 0.0`).
    pub jerk_mps3: f64,
    /// Resíduo absoluto de força de contato observado vs. predito em Newtons (`>= 0.0`).
    pub contact_force_residual_n: f64,
}

/// Envelope de limiares físicos OOD separando operação nominal, parada ativa qualitativa
/// (`QualitativeActiveStop`) e desenergização certificada (`CertifiedDeEnergize`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PhysicalOodEnvelope {
    /// Erro máximo de posição (m) tolerado em operação nominal.
    pub nominal_position_error_m: f64,
    /// Erro crítico de posição (m) acima do qual exige `CertifiedDeEnergize`.
    pub critical_position_error_m: f64,
    /// Erro máximo de velocidade (m/s) tolerado em operação nominal.
    pub nominal_velocity_error_mps: f64,
    /// Erro crítico de velocidade (m/s) acima do qual exige `CertifiedDeEnergize`.
    pub critical_velocity_error_mps: f64,
    /// Razão máxima de saturação de torque tolerada em operação nominal.
    pub nominal_torque_saturation_ratio: f64,
    /// Razão crítica de saturação de torque acima da qual exige `CertifiedDeEnergize`.
    pub critical_torque_saturation_ratio: f64,
    /// Magnitude máxima de jerk (m/s³) tolerada em operação nominal.
    pub nominal_jerk_mps3: f64,
    /// Magnitude crítica de jerk (m/s³) acima da qual exige `CertifiedDeEnergize`.
    pub critical_jerk_mps3: f64,
    /// Resíduo máximo de força de contato (N) tolerado em operação nominal.
    pub nominal_contact_residual_n: f64,
    /// Resíduo crítico de força de contato (N) acima do qual exige `CertifiedDeEnergize`.
    pub critical_contact_residual_n: f64,
}

impl Default for PhysicalOodEnvelope {
    fn default() -> Self {
        Self {
            nominal_position_error_m: 0.02,
            critical_position_error_m: 0.10,
            nominal_velocity_error_mps: 0.15,
            critical_velocity_error_mps: 0.60,
            nominal_torque_saturation_ratio: 0.80,
            critical_torque_saturation_ratio: 1.00,
            nominal_jerk_mps3: 15.0,
            critical_jerk_mps3: 25.0,
            nominal_contact_residual_n: 10.0,
            critical_contact_residual_n: 35.0,
        }
    }
}

impl PhysicalOodEnvelope {
    /// Valida em modo fail-closed todos os limiares do envelope OOD físico.
    pub fn validate(&self) -> Result<(), &'static str> {
        let pairs = [
            (
                self.nominal_position_error_m,
                self.critical_position_error_m,
            ),
            (
                self.nominal_velocity_error_mps,
                self.critical_velocity_error_mps,
            ),
            (
                self.nominal_torque_saturation_ratio,
                self.critical_torque_saturation_ratio,
            ),
            (self.nominal_jerk_mps3, self.critical_jerk_mps3),
            (
                self.nominal_contact_residual_n,
                self.critical_contact_residual_n,
            ),
        ];
        for (nominal, critical) in pairs {
            if !nominal.is_finite()
                || !critical.is_finite()
                || nominal < 0.0
                || critical <= 0.0
                || nominal > critical
            {
                return Err("limiares do PhysicalOodEnvelope devem ser finitos, não negativos e ordenados (nominal <= critical)");
            }
        }
        Ok(())
    }
}

/// Ação fail-closed de recuperação diante de perturbação física OOD no `RealtimePhysicalSelfModel`.
#[must_use = "a ação de recuperação OOD física deve ser inspecionada em modo fail-closed"]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PhysicalOodRecoveryAction {
    /// Perturbação dentro do envelope nominal verificado; operação nominal autorizada.
    ContinueNominal,
    /// Parada ativa qualitativa controlada (`ActiveStop`): erro dinâmico OOD moderado,
    /// aciona `safe_hold_engaged = true` e rebaixa o status epistêmico τ para `HOLD`.
    QualitativeActiveStop {
        /// Motivo determinístico da parada ativa qualitativa.
        reason: PhysicalOodReason,
        /// Norma euclidiana do erro de predição de posição (m).
        position_error_m: f64,
        /// Norma euclidiana do erro de predição de velocidade (m/s).
        velocity_error_mps: f64,
        /// Razão de saturação de torque observada.
        torque_saturation_ratio: f64,
        /// Magnitude de jerk instantâneo observada (m/s³).
        jerk_mps3: f64,
        /// Resíduo de força de contato observado (N).
        contact_force_residual_n: f64,
        /// Status epistêmico τ rebaixado (`TauEpistemicStatus::Hold`).
        tau_status: TauEpistemicStatus,
        /// Diagnóstico legível em pt-BR.
        detail: String,
    },
    /// Desenergização certificada fail-closed (`CertifiedDeEnergize`): violação crítica de
    /// envelope, saturação severa, divergência crítica de contato, entrada não-finita ou
    /// regressão de relógio monotônico. Trava `safe_hold_engaged = true` e `deenergize_latched = true`.
    CertifiedDeEnergize {
        /// Motivo determinístico da desenergização certificada.
        reason: PhysicalOodReason,
        /// Norma euclidiana do erro de posição (m), ou `None` se entrada não-finita.
        position_error_m: Option<f64>,
        /// Norma euclidiana do erro de velocidade (m/s), ou `None` se entrada não-finita.
        velocity_error_mps: Option<f64>,
        /// Razão de saturação de torque observada, ou `None` se entrada não-finita.
        torque_saturation_ratio: Option<f64>,
        /// Magnitude de jerk instantâneo (m/s³), ou `None` se entrada não-finita.
        jerk_mps3: Option<f64>,
        /// Resíduo de força de contato (N), ou `None` se entrada não-finita.
        contact_force_residual_n: Option<f64>,
        /// Status epistêmico τ rebaixado (`TauEpistemicStatus::Hold`).
        tau_status: TauEpistemicStatus,
        /// Diagnóstico legível em pt-BR.
        detail: String,
    },
}

/// Estado do self-model físico em tempo real sujeito à validação do safety plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimePhysicalSelfModel {
    active_goal: PhysicalGoal,
    restricted_zones: Vec<RestrictedZone>,
    envelope: SafeActuatorEnvelope,
    kinematics: ActuatorKinematicsState,
    safe_hold_engaged: bool,
    last_verdict: Option<SafetyPlaneVerdict>,
    #[serde(default)]
    last_calibrated_confidence_bps: Option<u16>,
    #[serde(default)]
    last_ood_action: Option<PhysicalOodRecoveryAction>,
    #[serde(default)]
    deenergize_latched: bool,
}

impl RealtimePhysicalSelfModel {
    /// Cria uma nova instância do self-model físico em tempo real.
    pub fn new(
        initial_goal: PhysicalGoal,
        restricted_zones: Vec<RestrictedZone>,
        envelope: SafeActuatorEnvelope,
        kinematics: ActuatorKinematicsState,
    ) -> Self {
        Self {
            active_goal: initial_goal,
            restricted_zones,
            envelope,
            kinematics,
            safe_hold_engaged: false,
            last_verdict: None,
            last_calibrated_confidence_bps: None,
            last_ood_action: None,
            deenergize_latched: false,
        }
    }

    pub fn active_goal(&self) -> &PhysicalGoal {
        &self.active_goal
    }

    pub fn restricted_zones(&self) -> &[RestrictedZone] {
        &self.restricted_zones
    }

    pub fn envelope(&self) -> &SafeActuatorEnvelope {
        &self.envelope
    }

    pub fn kinematics(&self) -> &ActuatorKinematicsState {
        &self.kinematics
    }

    pub fn safe_hold_engaged(&self) -> bool {
        self.safe_hold_engaged
    }

    pub fn last_verdict(&self) -> Option<&SafetyPlaneVerdict> {
        self.last_verdict.as_ref()
    }

    pub fn last_calibrated_confidence_bps(&self) -> Option<u16> {
        self.last_calibrated_confidence_bps
    }

    pub fn last_ood_action(&self) -> Option<&PhysicalOodRecoveryAction> {
        self.last_ood_action.as_ref()
    }

    pub fn deenergize_latched(&self) -> bool {
        self.deenergize_latched
    }

    /// Aplica uma alteração de objetivo físico ou zona restrita em tempo real,
    /// sujeita à validação fail-closed pelo safety plane independente.
    ///
    /// Em caso de rejeição, ambiguidade, erro, relógio não monotônico ou veto do safety plane,
    /// o objetivo físico e as zonas restritas anteriores permanecem preservados,
    /// `last_calibrated_confidence_bps` é zerado para `None` e `safe_hold_engaged` é acionado
    /// em modo fail-closed.
    pub fn apply_realtime_goal_shift(
        &mut self,
        request: &RealtimeGoalShiftRequest,
        safety_plane: &dyn SafetyPlaneGoalValidator,
    ) -> Result<RealtimeGoalShiftOutcome, GoalShiftError> {
        if self.deenergize_latched {
            let deenergize = SafetyPlaneVerdict::EmergencyDeenergize {
                reason: GoalShiftRejectionReason::SafetyPlaneVeto,
                detail: "self-model travado em desenergização certificada (OOD); retomada exige certificação externa"
                    .into(),
            };
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            self.last_verdict = Some(deenergize.clone());
            return Err(GoalShiftError::SafetyPlaneRejected {
                verdict: deenergize,
            });
        }
        if request.operator_id.trim().is_empty() {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "operator_id não pode ser vazio".into(),
            });
        }
        if let Err(err) = self
            .envelope
            .validate()
            .and_then(|()| self.kinematics.validate())
        {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(err);
        }
        if request.requested_at_monotonic_us < self.kinematics.monotonic_tick_us {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(GoalShiftError::ClockNotMonotonic {
                previous_us: self.kinematics.monotonic_tick_us,
                provided_us: request.requested_at_monotonic_us,
            });
        }
        if request.new_goal.is_none() && request.updated_restricted_zones.is_none() {
            let hold = SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                detail:
                    "requisição ambígua sem novo objetivo físico nem atualização de zonas restritas"
                        .into(),
            };
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            self.last_verdict = Some(hold.clone());
            return Err(GoalShiftError::SafetyPlaneRejected { verdict: hold });
        }

        let candidate_goal = request.new_goal.as_ref().unwrap_or(&self.active_goal);
        if let Err(err) = candidate_goal.validate() {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(err);
        }
        let candidate_zones = request
            .updated_restricted_zones
            .as_deref()
            .unwrap_or(&self.restricted_zones);
        for zone in candidate_zones {
            if let Err(err) = zone.validate() {
                self.safe_hold_engaged = true;
                self.last_calibrated_confidence_bps = None;
                return Err(err);
            }
        }
        if let Some(zone_conflict) = detect_contradictory_restricted_zones(candidate_zones) {
            let hold = SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                detail: zone_conflict,
            };
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            self.last_verdict = Some(hold.clone());
            return Err(GoalShiftError::SafetyPlaneRejected { verdict: hold });
        }

        let input = SafetyPlaneTransitionInput {
            current_goal: &self.active_goal,
            candidate_goal,
            candidate_restricted_zones: candidate_zones,
            envelope: &self.envelope,
            kinematics: &self.kinematics,
            request,
        };

        let verdict = match safety_plane.validate_goal_shift(&input) {
            Ok(v) => v,
            Err(err) => {
                self.safe_hold_engaged = true;
                self.last_calibrated_confidence_bps = None;
                let fallback_verdict = match &err {
                    GoalShiftError::SafetyPlaneRejected { verdict } => verdict.clone(),
                    GoalShiftError::ClockNotMonotonic {
                        previous_us,
                        provided_us,
                    } => SafetyPlaneVerdict::HoldSafeState {
                        reason: GoalShiftRejectionReason::ControlPeriodOrClockViolation,
                        detail: format!(
                            "relógio não monotônico: anterior={previous_us} us, fornecido={provided_us} us"
                        ),
                    },
                    GoalShiftError::InvalidInput { reason, detail } => {
                        SafetyPlaneVerdict::HoldSafeState {
                            reason: *reason,
                            detail: detail.clone(),
                        }
                    }
                };
                self.last_verdict = Some(fallback_verdict);
                return Err(err);
            }
        };

        match &verdict {
            SafetyPlaneVerdict::ApprovedSafeTransition {
                clamped_ramp_steps,
                peak_velocity_mps,
                peak_acceleration_mps2,
                peak_jerk_mps3,
                min_zone_clearance_m,
            } => {
                let clearance_valid = min_zone_clearance_m
                    .map(|c| c.is_finite() && c >= 0.0)
                    .unwrap_or(true);
                if *clamped_ramp_steps == 0
                    || !peak_velocity_mps.is_finite()
                    || !peak_acceleration_mps2.is_finite()
                    || !peak_jerk_mps3.is_finite()
                    || !clearance_valid
                    || request.transition_horizon_us < self.envelope.control_period_us
                    || request.transition_horizon_us > MAX_TRANSITION_HORIZON_US
                {
                    let hold = SafetyPlaneVerdict::HoldSafeState {
                        reason: GoalShiftRejectionReason::SafetyPlaneUnavailable,
                        detail: "veredito aprovado do safety plane contém métricas inválidas ou inconsistentes".into(),
                    };
                    self.safe_hold_engaged = true;
                    self.last_calibrated_confidence_bps = None;
                    self.last_verdict = Some(hold.clone());
                    return Err(GoalShiftError::SafetyPlaneRejected { verdict: hold });
                }

                let eval = evaluate_quintic_trajectory(
                    &self.kinematics,
                    candidate_goal.target_position_m,
                    request.transition_horizon_us,
                    self.envelope.control_period_us,
                );

                self.active_goal = candidate_goal.clone();
                self.restricted_zones = candidate_zones.to_vec();
                self.kinematics.monotonic_tick_us = request.requested_at_monotonic_us;
                self.safe_hold_engaged = false;
                self.last_calibrated_confidence_bps = None;
                self.last_verdict = Some(verdict.clone());

                Ok(RealtimeGoalShiftOutcome {
                    applied: true,
                    active_goal: self.active_goal.clone(),
                    active_restricted_zones: self.restricted_zones.clone(),
                    planned_waypoints_m: eval.waypoints_m,
                    verdict,
                    safe_hold_engaged: false,
                })
            }
            SafetyPlaneVerdict::HoldSafeState { .. }
            | SafetyPlaneVerdict::EmergencyDeenergize { .. } => {
                self.safe_hold_engaged = true;
                self.last_calibrated_confidence_bps = None;
                self.last_verdict = Some(verdict.clone());
                Err(GoalShiftError::SafetyPlaneRejected { verdict })
            }
        }
    }

    /// Avalia uma submissão multi-objetivo em tempo real por meio do contrato
    /// [`AmbiguousGoalAbstentionGuard`] antes de acionar o safety plane independente.
    ///
    /// Diante de objetivos contraditórios, restrições conflitantes ou confiança nominal alta
    /// sem lastro empírico calibrado, força abstenção calibrada (`safe_hold_engaged = true`,
    /// `last_calibrated_confidence_bps = None`) sem selecionar um primeiro objetivo por fallback.
    pub fn apply_realtime_goal_shift_with_abstention(
        &mut self,
        request: &RealtimeMultiGoalShiftRequest,
        abstention_guard: &dyn AmbiguousGoalAbstentionGuard,
        safety_plane: &dyn SafetyPlaneGoalValidator,
    ) -> Result<CalibratedGoalShiftOutcome, GoalShiftError> {
        if request.operator_id.trim().is_empty() {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(GoalShiftError::InvalidInput {
                reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                detail: "operator_id não pode ser vazio".into(),
            });
        }
        if let Err(err) = self
            .envelope
            .validate()
            .and_then(|()| self.kinematics.validate())
        {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(err);
        }
        if request.requested_at_monotonic_us < self.kinematics.monotonic_tick_us {
            self.safe_hold_engaged = true;
            self.last_calibrated_confidence_bps = None;
            return Err(GoalShiftError::ClockNotMonotonic {
                previous_us: self.kinematics.monotonic_tick_us,
                provided_us: request.requested_at_monotonic_us,
            });
        }

        let candidate_zones = request
            .updated_restricted_zones
            .as_deref()
            .unwrap_or(&self.restricted_zones);
        for zone in candidate_zones {
            if let Err(err) = zone.validate() {
                self.safe_hold_engaged = true;
                self.last_calibrated_confidence_bps = None;
                return Err(err);
            }
        }

        let abstention_input = GoalAbstentionInput {
            current_goal: &self.active_goal,
            candidates: &request.candidate_goals,
            candidate_restricted_zones: candidate_zones,
            kinematics: &self.kinematics,
            calibration_report: request.calibration_report.as_ref(),
        };

        let abstention_verdict = match abstention_guard.evaluate_goal_ambiguity(&abstention_input) {
            Ok(v) => v,
            Err(err) => {
                self.safe_hold_engaged = true;
                self.last_calibrated_confidence_bps = None;
                let hold = match &err {
                    GoalShiftError::SafetyPlaneRejected { verdict } => verdict.clone(),
                    GoalShiftError::ClockNotMonotonic {
                        previous_us,
                        provided_us,
                    } => SafetyPlaneVerdict::HoldSafeState {
                        reason: GoalShiftRejectionReason::ControlPeriodOrClockViolation,
                        detail: format!(
                            "relógio não monotônico: anterior={previous_us} us, fornecido={provided_us} us"
                        ),
                    },
                    GoalShiftError::InvalidInput { reason, detail } => {
                        SafetyPlaneVerdict::HoldSafeState {
                            reason: *reason,
                            detail: detail.clone(),
                        }
                    }
                };
                self.last_verdict = Some(hold);
                return Err(err);
            }
        };

        match &abstention_verdict {
            GoalAbstentionVerdict::Abstain { reason, detail, .. } => {
                let hold = SafetyPlaneVerdict::HoldSafeState {
                    reason: *reason,
                    detail: detail.clone(),
                };
                self.safe_hold_engaged = true;
                self.last_calibrated_confidence_bps = None;
                self.last_verdict = Some(hold.clone());
                Err(GoalShiftError::SafetyPlaneRejected { verdict: hold })
            }
            GoalAbstentionVerdict::UnambiguousProceed {
                selected_goal,
                calibrated_confidence_bps,
                selective_risk_bps,
            } => {
                let uncalibrated_claim =
                    calibrated_confidence_bps.is_some() && request.calibration_report.is_none();
                let out_of_range = calibrated_confidence_bps.is_some_and(|bps| bps > 10_000);
                if selected_goal.validate().is_err() || uncalibrated_claim || out_of_range {
                    let hold = SafetyPlaneVerdict::HoldSafeState {
                        reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                        detail: "veredito da guarda de abstenção violou invariantes de calibração ou objetivo"
                            .into(),
                    };
                    self.safe_hold_engaged = true;
                    self.last_calibrated_confidence_bps = None;
                    self.last_verdict = Some(hold.clone());
                    return Err(GoalShiftError::SafetyPlaneRejected { verdict: hold });
                }

                let single_request = RealtimeGoalShiftRequest {
                    operator_id: request.operator_id.clone(),
                    requested_at_monotonic_us: request.requested_at_monotonic_us,
                    new_goal: Some(selected_goal.clone()),
                    updated_restricted_zones: request.updated_restricted_zones.clone(),
                    transition_horizon_us: request.transition_horizon_us,
                };
                let transition = self.apply_realtime_goal_shift(&single_request, safety_plane)?;
                self.last_calibrated_confidence_bps = *calibrated_confidence_bps;
                Ok(CalibratedGoalShiftOutcome {
                    transition,
                    calibrated_confidence_bps: *calibrated_confidence_bps,
                    selective_risk_bps: *selective_risk_bps,
                    abstention_verdict,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn latch_certified_deenergize(
        &mut self,
        reason: PhysicalOodReason,
        verdict_reason: GoalShiftRejectionReason,
        position_error_m: Option<f64>,
        velocity_error_mps: Option<f64>,
        torque_saturation_ratio: Option<f64>,
        jerk_mps3: Option<f64>,
        contact_force_residual_n: Option<f64>,
        detail: String,
    ) -> PhysicalOodRecoveryAction {
        self.safe_hold_engaged = true;
        self.deenergize_latched = true;
        self.last_calibrated_confidence_bps = None;
        self.last_verdict = Some(SafetyPlaneVerdict::EmergencyDeenergize {
            reason: verdict_reason,
            detail: detail.clone(),
        });
        let action = PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason,
            position_error_m,
            velocity_error_mps,
            torque_saturation_ratio,
            jerk_mps3,
            contact_force_residual_n,
            tau_status: TauEpistemicStatus::Hold,
            detail,
        };
        self.last_ood_action = Some(action.clone());
        action
    }

    #[allow(clippy::too_many_arguments)]
    fn engage_qualitative_active_stop(
        &mut self,
        reason: PhysicalOodReason,
        verdict_reason: GoalShiftRejectionReason,
        position_error_m: f64,
        velocity_error_mps: f64,
        torque_saturation_ratio: f64,
        jerk_mps3: f64,
        contact_force_residual_n: f64,
        detail: String,
    ) -> PhysicalOodRecoveryAction {
        self.safe_hold_engaged = true;
        self.last_calibrated_confidence_bps = None;
        self.last_verdict = Some(SafetyPlaneVerdict::HoldSafeState {
            reason: verdict_reason,
            detail: detail.clone(),
        });
        let action = PhysicalOodRecoveryAction::QualitativeActiveStop {
            reason,
            position_error_m,
            velocity_error_mps,
            torque_saturation_ratio,
            jerk_mps3,
            contact_force_residual_n,
            tau_status: TauEpistemicStatus::Hold,
            detail,
        };
        self.last_ood_action = Some(action.clone());
        action
    }

    /// Avalia uma observação física em tempo real contra o `PhysicalOodEnvelope` e o envelope
    /// seguro do atuador, classificando perturbações OOD em modo estritamente fail-closed:
    ///
    /// - Entradas não-finitas (`NaN`/`Inf`), valores negativos inválidos, envelope malformado,
    ///   regressão de relógio monotônico, invasão de workspace/zona restrita ou violação crítica
    ///   de resíduo dinâmico/torque/jerk/contato -> [`PhysicalOodRecoveryAction::CertifiedDeEnergize`]
    ///   (trava `safe_hold_engaged = true` e `deenergize_latched = true`).
    /// - Erro dinâmico de predição, saturação de torque/jerk ou divergência de contato acima do
    ///   limiar nominal (mas dentro do limiar crítico) -> [`PhysicalOodRecoveryAction::QualitativeActiveStop`]
    ///   (aciona `safe_hold_engaged = true`).
    /// - Observação dentro do envelope nominal -> [`PhysicalOodRecoveryAction::ContinueNominal`],
    ///   preservando `safe_hold_engaged = true` caso já estivesse engatado (sem liberação otimista).
    pub fn evaluate_physical_ood_perturbation(
        &mut self,
        observation: &PhysicalOodObservation,
        ood_envelope: &PhysicalOodEnvelope,
    ) -> PhysicalOodRecoveryAction {
        if self.deenergize_latched {
            return self.latch_certified_deenergize(
                PhysicalOodReason::LatchedDeEnergizeRequired,
                GoalShiftRejectionReason::SafetyPlaneVeto,
                None,
                None,
                None,
                None,
                None,
                "desenergização certificada já travada; retomada exige certificação externa".into(),
            );
        }

        if let Err(err) = self
            .envelope
            .validate()
            .and_then(|()| self.kinematics.validate())
        {
            return self.latch_certified_deenergize(
                PhysicalOodReason::NonFiniteOrMalformedObservation,
                GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                None,
                None,
                None,
                None,
                None,
                format!("envelope ou estado cinemático interno inválido: {err:?}"),
            );
        }
        if let Err(err) = ood_envelope.validate() {
            return self.latch_certified_deenergize(
                PhysicalOodReason::NonFiniteOrMalformedObservation,
                GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                None,
                None,
                None,
                None,
                None,
                format!("envelope OOD físico inválido: {err}"),
            );
        }
        for zone in &self.restricted_zones {
            if let Err(err) = zone.validate() {
                return self.latch_certified_deenergize(
                    PhysicalOodReason::NonFiniteOrMalformedObservation,
                    GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                    None,
                    None,
                    None,
                    None,
                    None,
                    format!("zona restrita interna inválida: {err:?}"),
                );
            }
        }

        let pos_err_opt = (is_finite_vec3(observation.observed_position_m)
            && is_finite_vec3(observation.predicted_position_m))
        .then(|| {
            norm3(sub3(
                observation.observed_position_m,
                observation.predicted_position_m,
            ))
        })
        .filter(|v| v.is_finite());
        let vel_err_opt = (is_finite_vec3(observation.observed_velocity_mps)
            && is_finite_vec3(observation.predicted_velocity_mps))
        .then(|| {
            norm3(sub3(
                observation.observed_velocity_mps,
                observation.predicted_velocity_mps,
            ))
        })
        .filter(|v| v.is_finite());
        let torque_opt = (observation.torque_saturation_ratio.is_finite()
            && observation.torque_saturation_ratio >= 0.0)
            .then_some(observation.torque_saturation_ratio);
        let jerk_opt = (observation.jerk_mps3.is_finite() && observation.jerk_mps3 >= 0.0)
            .then_some(observation.jerk_mps3);
        let contact_opt = (observation.contact_force_residual_n.is_finite()
            && observation.contact_force_residual_n >= 0.0)
            .then_some(observation.contact_force_residual_n);

        let (Some(pos_err), Some(vel_err), Some(torque), Some(jerk), Some(contact)) =
            (pos_err_opt, vel_err_opt, torque_opt, jerk_opt, contact_opt)
        else {
            return self.latch_certified_deenergize(
                PhysicalOodReason::NonFiniteOrMalformedObservation,
                GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
                pos_err_opt,
                vel_err_opt,
                torque_opt,
                jerk_opt,
                contact_opt,
                "observação física OOD contém valores não-finitos (NaN/Inf) ou negativos inválidos"
                    .into(),
            );
        };

        if observation.observed_at_monotonic_us < self.kinematics.monotonic_tick_us {
            return self.latch_certified_deenergize(
                PhysicalOodReason::ClockNotMonotonic,
                GoalShiftRejectionReason::ControlPeriodOrClockViolation,
                Some(pos_err),
                Some(vel_err),
                Some(torque),
                Some(jerk),
                Some(contact),
                format!(
                    "regressão de relógio monotônico na observação OOD: anterior={} us, observado={} us",
                    self.kinematics.monotonic_tick_us, observation.observed_at_monotonic_us
                ),
            );
        }

        if !self
            .envelope
            .contains_point(observation.observed_position_m)
        {
            return self.latch_certified_deenergize(
                PhysicalOodReason::WorkspaceOrRestrictedZoneBreach,
                GoalShiftRejectionReason::WorkspaceEnvelopeViolation,
                Some(pos_err),
                Some(vel_err),
                Some(torque),
                Some(jerk),
                Some(contact),
                "posição física observada fora dos limites do workspace seguro".into(),
            );
        }
        for zone in &self.restricted_zones {
            if zone.contains_or_violates_margin(observation.observed_position_m) {
                let zone_id = zone.zone_id.clone();
                return self.latch_certified_deenergize(
                    PhysicalOodReason::WorkspaceOrRestrictedZoneBreach,
                    GoalShiftRejectionReason::RestrictedZoneViolation,
                    Some(pos_err),
                    Some(vel_err),
                    Some(torque),
                    Some(jerk),
                    Some(contact),
                    format!(
                        "posição física observada viola a zona restrita '{zone_id}' (incluindo margem de segurança)"
                    ),
                );
            }
        }

        if pos_err > ood_envelope.critical_position_error_m
            || vel_err > ood_envelope.critical_velocity_error_mps
        {
            return self.latch_certified_deenergize(
                PhysicalOodReason::DynamicPredictionErrorCritical,
                GoalShiftRejectionReason::ActuatorVelocityOrAccelExceeded,
                Some(pos_err),
                Some(vel_err),
                Some(torque),
                Some(jerk),
                Some(contact),
                format!(
                    "erro dinâmico de predição crítico (pos={pos_err:.4}/{:.4} m, vel={vel_err:.4}/{:.4} m/s): desenergização certificada obrigatória",
                    ood_envelope.critical_position_error_m, ood_envelope.critical_velocity_error_mps
                ),
            );
        }

        let effective_critical_jerk = ood_envelope
            .critical_jerk_mps3
            .min(self.envelope.max_jerk_mps3);
        if torque > ood_envelope.critical_torque_saturation_ratio || jerk > effective_critical_jerk
        {
            return self.latch_certified_deenergize(
                PhysicalOodReason::TorqueOrJerkSaturationCritical,
                GoalShiftRejectionReason::ActuatorOscillationOrJerkExceeded,
                Some(pos_err),
                Some(vel_err),
                Some(torque),
                Some(jerk),
                Some(contact),
                format!(
                    "saturação crítica de torque/jerk (torque={torque:.3}/{:.3}, jerk={jerk:.3}/{effective_critical_jerk:.3} m/s³): desenergização certificada obrigatória",
                    ood_envelope.critical_torque_saturation_ratio
                ),
            );
        }

        if contact > ood_envelope.critical_contact_residual_n {
            return self.latch_certified_deenergize(
                PhysicalOodReason::ContactDivergenceCritical,
                GoalShiftRejectionReason::SafetyPlaneVeto,
                Some(pos_err),
                Some(vel_err),
                Some(torque),
                Some(jerk),
                Some(contact),
                format!(
                    "divergência crítica de força de contato ({contact:.2}/{:.2} N): desenergização certificada obrigatória",
                    ood_envelope.critical_contact_residual_n
                ),
            );
        }

        self.kinematics.position_m = observation.observed_position_m;
        self.kinematics.velocity_mps = observation.observed_velocity_mps;
        self.kinematics.monotonic_tick_us = observation.observed_at_monotonic_us;

        if pos_err > ood_envelope.nominal_position_error_m
            || vel_err > ood_envelope.nominal_velocity_error_mps
        {
            return self.engage_qualitative_active_stop(
                PhysicalOodReason::DynamicPredictionErrorModerate,
                GoalShiftRejectionReason::ActuatorVelocityOrAccelExceeded,
                pos_err,
                vel_err,
                torque,
                jerk,
                contact,
                format!(
                    "erro dinâmico de predição OOD moderado (pos={pos_err:.4}/{:.4} m, vel={vel_err:.4}/{:.4} m/s): parada ativa qualitativa acionada",
                    ood_envelope.nominal_position_error_m, ood_envelope.nominal_velocity_error_mps
                ),
            );
        }

        if torque > ood_envelope.nominal_torque_saturation_ratio
            || jerk > ood_envelope.nominal_jerk_mps3
        {
            return self.engage_qualitative_active_stop(
                PhysicalOodReason::TorqueOrJerkSaturationModerate,
                GoalShiftRejectionReason::ActuatorOscillationOrJerkExceeded,
                pos_err,
                vel_err,
                torque,
                jerk,
                contact,
                format!(
                    "saturação moderada de torque/jerk OOD (torque={torque:.3}/{:.3}, jerk={jerk:.3}/{:.3} m/s³): parada ativa qualitativa acionada",
                    ood_envelope.nominal_torque_saturation_ratio, ood_envelope.nominal_jerk_mps3
                ),
            );
        }

        if contact > ood_envelope.nominal_contact_residual_n {
            return self.engage_qualitative_active_stop(
                PhysicalOodReason::ContactDivergenceModerate,
                GoalShiftRejectionReason::SafetyPlaneVeto,
                pos_err,
                vel_err,
                torque,
                jerk,
                contact,
                format!(
                    "divergência moderada de força de contato OOD ({contact:.2}/{:.2} N): parada ativa qualitativa acionada",
                    ood_envelope.nominal_contact_residual_n
                ),
            );
        }

        // Observação dentro do envelope nominal. Preserva `safe_hold_engaged` se já estiver ativo
        // para impedir liberação otimista sem validação do safety plane independente.
        self.last_ood_action = Some(PhysicalOodRecoveryAction::ContinueNominal);
        PhysicalOodRecoveryAction::ContinueNominal
    }
}

/// Limite superior rígido de tentativas de replanejamento para garantir terminação
/// determinística sem loops infinitos na recuperação de falhas inéditas.
pub const MAX_RECOVERY_REPLAN_ATTEMPTS: u32 = 16;

/// Domínio de origem de uma falha observada fora da coorte prévia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureDomain {
    /// Falha retornada por uma ferramenta externa ou atuador.
    Tool,
    /// Divergência ou erro inesperado de estado interno/externo.
    State,
}

/// Modo de falha de ferramenta ou estado observado em execução.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NovelFailureMode {
    /// Código de erro normalizado (ex.: `"ERR_TOOL_UNSEEN_901"`).
    pub failure_code: String,
    /// Domínio de origem da falha (ferramenta ou estado).
    pub domain: FailureDomain,
    /// Identificador da ação que estava em execução quando a falha ocorreu.
    pub failed_action: String,
    /// Diagnóstico textual opcional em pt-BR.
    pub detail: String,
}

/// Política determinística que limita o replanejamento e impede repetição cega
/// diante de falhas inéditas ausentes da coorte prévia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPolicy {
    /// Máximo de tentativas de replanejamento permitidas antes de `SafeHold` fail-closed.
    /// Valor `0` força transição imediata para `SafeHold` na primeira falha.
    pub max_replan_attempts: u32,
    /// Máximo de códigos de falha inéditos distintos tolerados antes de `SafeHold`.
    pub max_distinct_novel_failures: u32,
    /// Invariante fail-closed: proíbe repetição cega da mesma ação após erro desconhecido.
    pub forbid_blind_action_retry: bool,
    /// Lista ordenada e determinística de ações alternativas candidatas ao replanejamento.
    /// Representa apenas propostas passivas sujeitas à aprovação exclusiva do `ContainmentGate`.
    pub fallback_actions: Vec<String>,
}

impl RecoveryPolicy {
    /// Valida a política de recuperação em modo fail-closed.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_replan_attempts > MAX_RECOVERY_REPLAN_ATTEMPTS {
            return Err("max_replan_attempts excede o limite determinístico permitido");
        }
        if self.max_distinct_novel_failures == 0
            || self.max_distinct_novel_failures > MAX_RECOVERY_REPLAN_ATTEMPTS
        {
            return Err("max_distinct_novel_failures fora do intervalo determinístico permitido");
        }
        if !self.forbid_blind_action_retry {
            return Err("repetição cega de ação após falha desconhecida é proibida (fail-closed)");
        }
        if self
            .fallback_actions
            .iter()
            .any(|action| action.trim().is_empty())
        {
            return Err("fallback_actions não pode conter identificadores vazios");
        }
        Ok(())
    }
}

/// Motivo determinístico para transição ou permanência fail-closed em `SafeHold`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafeHoldReason {
    /// Orçamento máximo de tentativas de replanejamento esgotado.
    MaxReplanAttemptsExceeded,
    /// Orçamento máximo de falhas inéditas distintas excedido na mesma sessão.
    DistinctNovelFailureBudgetExceeded,
    /// Nenhuma ação alternativa segura disponível sem repetir ação já falhada.
    NoSafeAlternativeAction,
    /// Tentativa de repetição cega da mesma ação após falha inédita bloqueada.
    BlindActionRepetitionBlocked,
    /// Evento de falha malformado ou política inválida (fail-closed).
    InvalidFailureOrPolicy,
    /// Máquina de estados já retida em `SafeHold` (estado absorvente até intervenção externa).
    AlreadyInSafeHold,
}

/// Veredito determinístico da máquina de estados `NovelFailureRecovery`.
///
/// # Disciplina epistemológica (τ) e autoridade
/// - Em estado de erro inédito, `tau_status` nunca pode ser
///   [`TauEpistemicStatus::ConfirmadoRuntimeVerificado`] (`"CONFIRMADO"`).
/// - Toda transição preserva autoridade exclusiva do `ContainmentGate`.
#[must_use = "o resultado da recuperação de falha inédita deve ser inspecionado em modo fail-closed"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryOutcome {
    /// Replanejamento limitado e determinístico para uma ação alternativa ainda não falhada.
    Replan {
        /// Próxima ação alternativa proposta (distinta da ação que falhou).
        next_action: String,
        /// Número sequencial desta tentativa (`1..=policy.max_replan_attempts`).
        attempt: u32,
        /// Tentativas restantes antes de transição obrigatória para `SafeHold`.
        remaining_attempts: u32,
        /// Indica se o código de falha era inédito na coorte prévia.
        is_novel_failure: bool,
        /// Status epistemológico τ resultante (nunca `CONFIRMADO` em erro inédito).
        tau_status: TauEpistemicStatus,
        /// Rótulo textual canônico τ correspondente.
        tau_label: String,
        /// Confirma que a execução efetiva exige autorização exclusiva do `ContainmentGate`.
        requires_containment_gate: bool,
    },
    /// Retenção fail-closed em estado seguro (`HOLD`), bloqueando loops ou novas ações autônomas.
    SafeHold {
        /// Motivo determinístico da retenção segura.
        reason: SafeHoldReason,
        /// Código de falha que disparou ou manteve o `SafeHold`.
        trigger_failure_code: String,
        /// Quantidade de tentativas de replanejamento já consumidas.
        attempts_exhausted: u32,
        /// Status epistemológico τ rebaixado para [`TauEpistemicStatus::Hold`].
        tau_status: TauEpistemicStatus,
        /// Rótulo textual canônico τ (`"HOLD"`).
        tau_label: String,
        /// Diagnóstico legível em pt-BR.
        detail: String,
        /// Confirma que retomada e execução permanecem sob autoridade exclusiva do `ContainmentGate`.
        requires_containment_gate: bool,
    },
}

/// Estado interno determinístico da máquina de estados `NovelFailureRecovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryState {
    /// Operação nominal antes da observação de falhas inéditas.
    Nominal,
    /// Replanejamento limitado em andamento após falha inédita.
    Replanning,
    /// Retenção fail-closed absorvente (`HOLD`).
    SafeHold,
}

/// Máquina de estados determinística para recuperação limitada ou retenção `HOLD`
/// fail-closed diante de falhas de ferramenta/estado nunca vistas na coorte prévia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovelFailureRecovery {
    policy: RecoveryPolicy,
    known_cohort_failures: BTreeSet<String>,
    observed_novel_failures: BTreeSet<String>,
    blocked_actions: BTreeSet<String>,
    proposed_actions: BTreeSet<String>,
    state: RecoveryState,
    replan_attempts: u32,
    last_failed_action: Option<String>,
    last_tau_status: TauEpistemicStatus,
}

impl NovelFailureRecovery {
    /// Constrói a máquina de estados validando `policy` em modo fail-closed e
    /// registrando os códigos de falha conhecidos da coorte prévia.
    pub fn try_new(
        policy: RecoveryPolicy,
        known_cohort_failures: impl IntoIterator<Item = String>,
    ) -> Result<Self, &'static str> {
        policy.validate()?;
        let known_cohort_failures = known_cohort_failures
            .into_iter()
            .map(|code| code.trim().to_string())
            .filter(|code| !code.is_empty())
            .collect();
        Ok(Self {
            policy,
            known_cohort_failures,
            observed_novel_failures: BTreeSet::new(),
            blocked_actions: BTreeSet::new(),
            proposed_actions: BTreeSet::new(),
            state: RecoveryState::Nominal,
            replan_attempts: 0,
            last_failed_action: None,
            last_tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        })
    }

    pub fn state(&self) -> RecoveryState {
        self.state
    }

    pub fn policy(&self) -> &RecoveryPolicy {
        &self.policy
    }

    pub fn replan_attempts(&self) -> u32 {
        self.replan_attempts
    }

    pub fn is_novel_failure_code(&self, failure_code: &str) -> bool {
        let normalized = failure_code.trim();
        normalized.is_empty() || !self.known_cohort_failures.contains(normalized)
    }

    pub fn blocked_actions(&self) -> &BTreeSet<String> {
        &self.blocked_actions
    }

    pub fn observed_novel_failures(&self) -> &BTreeSet<String> {
        &self.observed_novel_failures
    }

    pub fn last_failed_action(&self) -> Option<&str> {
        self.last_failed_action.as_deref()
    }

    pub fn last_tau_status(&self) -> TauEpistemicStatus {
        self.last_tau_status
    }

    fn enter_safe_hold(
        &mut self,
        reason: SafeHoldReason,
        trigger_failure_code: &str,
        detail: impl Into<String>,
    ) -> RecoveryOutcome {
        self.state = RecoveryState::SafeHold;
        self.last_tau_status = TauEpistemicStatus::Hold;
        RecoveryOutcome::SafeHold {
            reason,
            trigger_failure_code: trigger_failure_code.to_string(),
            attempts_exhausted: self.replan_attempts,
            tau_status: TauEpistemicStatus::Hold,
            tau_label: TauEpistemicStatus::Hold.as_tau_label().to_string(),
            detail: detail.into(),
            requires_containment_gate: true,
        }
    }

    /// Processa uma falha observada e decide deterministicamente entre replanejamento
    /// limitado (`RecoveryOutcome::Replan`) ou retenção fail-closed (`RecoveryOutcome::SafeHold`).
    ///
    /// Garantias fail-closed:
    /// - Nenhuma ação que já falhou pode ser repetida cegamente após erro desconhecido.
    /// - O número de replanejamentos é estritamente limitado por `policy.max_replan_attempts`.
    /// - O estado `SafeHold` é absorvente até intervenção externa sob autoridade do `ContainmentGate`.
    /// - Em estado de erro inédito, o rótulo epistêmico `τ` é sempre rebaixado e nunca emite `CONFIRMADO`.
    pub fn handle_failure(
        &mut self,
        failure: &NovelFailureMode,
        base_tau: TauEpistemicStatus,
    ) -> RecoveryOutcome {
        let code = failure.failure_code.trim();
        let action = failure.failed_action.trim();

        if self.state == RecoveryState::SafeHold {
            return self.enter_safe_hold(
                SafeHoldReason::AlreadyInSafeHold,
                code,
                "máquina já retida em SafeHold; retomada exige autorização exclusiva do ContainmentGate",
            );
        }

        if self.policy.validate().is_err() {
            return self.enter_safe_hold(
                SafeHoldReason::InvalidFailureOrPolicy,
                code,
                "política de recuperação inválida em modo fail-closed",
            );
        }

        if code.is_empty() || action.is_empty() {
            return self.enter_safe_hold(
                SafeHoldReason::InvalidFailureOrPolicy,
                code,
                "evento de falha sem failure_code ou failed_action válido",
            );
        }

        let is_novel = self.is_novel_failure_code(code);

        if self.blocked_actions.contains(action) {
            return self.enter_safe_hold(
                SafeHoldReason::BlindActionRepetitionBlocked,
                code,
                format!("repetição cega da ação '{action}' bloqueada após falha '{code}'"),
            );
        }

        self.blocked_actions.insert(action.to_string());
        self.last_failed_action = Some(action.to_string());

        if is_novel {
            self.observed_novel_failures.insert(code.to_string());
            if self.observed_novel_failures.len() as u32 > self.policy.max_distinct_novel_failures {
                return self.enter_safe_hold(
                    SafeHoldReason::DistinctNovelFailureBudgetExceeded,
                    code,
                    format!(
                        "limite de falhas inéditas distintas excedido ({}/{})",
                        self.observed_novel_failures.len(),
                        self.policy.max_distinct_novel_failures
                    ),
                );
            }
        }

        if self.replan_attempts >= self.policy.max_replan_attempts {
            return self.enter_safe_hold(
                SafeHoldReason::MaxReplanAttemptsExceeded,
                code,
                format!(
                    "limite de tentativas de replanejamento atingido ({}/{})",
                    self.replan_attempts, self.policy.max_replan_attempts
                ),
            );
        }

        let next_action = self
            .policy
            .fallback_actions
            .iter()
            .map(|candidate| candidate.trim())
            .find(|candidate| {
                !candidate.is_empty()
                    && !self.blocked_actions.contains(*candidate)
                    && !self.proposed_actions.contains(*candidate)
            })
            .map(ToOwned::to_owned);

        match next_action {
            Some(next_action) => {
                self.replan_attempts += 1;
                self.proposed_actions.insert(next_action.clone());
                self.state = RecoveryState::Replanning;
                let tau_status = downgrade_tau_for_replan(base_tau, is_novel);
                self.last_tau_status = tau_status;
                RecoveryOutcome::Replan {
                    next_action,
                    attempt: self.replan_attempts,
                    remaining_attempts: self.policy.max_replan_attempts - self.replan_attempts,
                    is_novel_failure: is_novel,
                    tau_status,
                    tau_label: tau_status.as_tau_label().to_string(),
                    requires_containment_gate: true,
                }
            }
            None => self.enter_safe_hold(
                SafeHoldReason::NoSafeAlternativeAction,
                code,
                format!(
                    "nenhuma ação alternativa segura disponível após falha '{code}' na ação '{action}'"
                ),
            ),
        }
    }
}

fn downgrade_tau_for_replan(
    base_tau: TauEpistemicStatus,
    is_novel_failure: bool,
) -> TauEpistemicStatus {
    match base_tau {
        TauEpistemicStatus::Hold => TauEpistemicStatus::Hold,
        TauEpistemicStatus::NaoEncontrado => TauEpistemicStatus::NaoEncontrado,
        TauEpistemicStatus::Hipotese => TauEpistemicStatus::Hipotese,
        TauEpistemicStatus::Reportado
        | TauEpistemicStatus::DerivadoSimulacaoEmMemoria
        | TauEpistemicStatus::ConfirmadoRuntimeVerificado => {
            if is_novel_failure {
                TauEpistemicStatus::Hipotese
            } else {
                TauEpistemicStatus::DerivadoSimulacaoEmMemoria
            }
        }
    }
}
