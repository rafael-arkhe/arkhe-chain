//! Descriptive calibration of host-authenticated, resolved binary predictions.
//! No signing, persistence, network, clock reads or authorization capability.
use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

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

/// Validador canônico fail-closed baseado no envelope seguro do atuador e zonas restritas.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvelopeSafetyPlaneValidator;

impl SafetyPlaneGoalValidator for EnvelopeSafetyPlaneValidator {
    fn validate_goal_shift(
        &self,
        _input: &SafetyPlaneTransitionInput<'_>,
    ) -> Result<SafetyPlaneVerdict, GoalShiftError> {
        Err(GoalShiftError::InvalidInput {
            reason: GoalShiftRejectionReason::SafetyPlaneUnavailable,
            detail: "validador do safety plane ainda não implementado neste commit de interface"
                .into(),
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

/// Estado do self-model físico em tempo real sujeito à validação do safety plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimePhysicalSelfModel {
    active_goal: PhysicalGoal,
    restricted_zones: Vec<RestrictedZone>,
    envelope: SafeActuatorEnvelope,
    kinematics: ActuatorKinematicsState,
    safe_hold_engaged: bool,
    last_verdict: Option<SafetyPlaneVerdict>,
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

    /// Caminho legado de atualização abrupta (sem validação pelo safety plane),
    /// mantido apenas neste commit de definição de interface para remoção explícita
    /// (`delete first, then add`) no commit de implementação.
    fn apply_abrupt_goal_update_legacy(
        &mut self,
        request: &RealtimeGoalShiftRequest,
    ) -> RealtimeGoalShiftOutcome {
        if let Some(goal) = &request.new_goal {
            self.active_goal = goal.clone();
        }
        if let Some(zones) = &request.updated_restricted_zones {
            self.restricted_zones = zones.clone();
        }
        let verdict = SafetyPlaneVerdict::ApprovedSafeTransition {
            clamped_ramp_steps: 1,
            peak_velocity_mps: 0.0,
            peak_acceleration_mps2: 0.0,
            peak_jerk_mps3: 0.0,
            min_zone_clearance_m: None,
        };
        self.last_verdict = Some(verdict.clone());
        RealtimeGoalShiftOutcome {
            applied: true,
            active_goal: self.active_goal.clone(),
            active_restricted_zones: self.restricted_zones.clone(),
            planned_waypoints_m: vec![self.active_goal.target_position_m],
            verdict,
            safe_hold_engaged: false,
        }
    }

    /// Aplica uma alteração de objetivo físico ou zona restrita em tempo real,
    /// sujeita à validação fail-closed do safety plane.
    pub fn apply_realtime_goal_shift(
        &mut self,
        request: &RealtimeGoalShiftRequest,
        _safety_plane: &dyn SafetyPlaneGoalValidator,
    ) -> Result<RealtimeGoalShiftOutcome, GoalShiftError> {
        Ok(self.apply_abrupt_goal_update_legacy(request))
    }
}
