//! Integration between `orchestration/arkhe-runtime` and the bounded
//! `arkhe-cognition-bridge` crate, always enforcing `ContainmentGate`.
//!
//! Under the default `cognition-full` feature:
//! - forwards live `CognitiveProposal` and `TelemetryInput` signals through
//!   `LiveAcalTelemetryAdapter` (`BroadcastToMetacognition` + `AttentionSchemaSelfModel`)
//!   for strictly observational ACAL monitoring with zero execution or signing authority;
//! - mirrors bridged ACAL IPC telemetry (`acal-ipc/v2`) from the Python/Rust bridge
//!   into [`arkhe_metacognition::MetacognitiveGate`] via [`MetacognitiveAcalAdapter`],
//!   without granting execution authority outside `ContainmentGate`.

use std::time::Duration;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::AcalTelemetryIpc;
use arkhe_cognition_bridge::{
    AcalBridgeAdapter, AcalBridgeIngestReport, AcalLesionMode, AcalSchemaError, BridgeError,
    CognitiveProposal, PythonCognitionBridge, TelemetryInput,
};
#[cfg(feature = "cognition-full")]
use arkhe_cognition_sdk::Digest32 as CognitionDigest32;
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::AuthorizationDecision;
#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{
    AccessMarker, AttendedStatus, AttentionProcessObservation, AttentionSchemaSelfModel,
    AttentionSchemaSnapshot, AttentionSchemaStatus, BaselineCalibrationError, BroadcastEvent,
    BroadcastToMetacognition, CompetingSignal, ControlTransition, FalsificationCriteria,
    LiveAcalTelemetryAdapter, LiveTelemetrySignal, MetacognitiveGate, NoiseThresholdBaselineReport,
    ProcessSelfReport, SelfModelScope, TauEpistemicStatus, MIN_BASELINE_SEEDS,
};
use thiserror::Error;

use crate::acal_monitor::AcalMonitorService;
use crate::Runtime;

/// Erro tipado de transporte e protocolo na fronteira fail-closed entre
/// `arkhe-runtime` e `arkhe-cognition-bridge`.
///
/// Falhas de serialização, timeout de parede ou violações `acal-ipc/v2` nunca
/// devem ser mascaradas por fallback silencioso nem promovidas a `CONFIRMADO`.
#[derive(Debug, Error)]
pub enum CognitionBridgeTransportError {
    /// Falha de serialização ou desserialização JSON/IPC (ex.: payload truncado,
    /// resposta vazia ou campos obrigatórios ausentes/não-finitos).
    #[error("falha de serialização IPC da ponte cognitiva (fail-closed): {0}")]
    Serialization(String),
    /// Processo worker ou sidecar excedeu o timeout de parede (`wall_timeout`) configurado.
    #[error("timeout de transporte na ponte cognitiva após {0:?} (fail-closed)")]
    Timeout(Duration),
    /// Violação do contrato de esquema `acal-ipc/v2` ou disciplina epistêmica `τ`.
    #[error("violação de protocolo acal-ipc/v2 (fail-closed): {0}")]
    ProtocolViolation(#[from] AcalSchemaError),
    /// Transporte indisponível (falha de spawn, saída anômala, socket sidecar,
    /// circuit breaker aberto ou falha de tarefa bloqueante).
    #[error("transporte da ponte cognitiva indisponível (fail-closed): {0}")]
    Unavailable(String),
}

impl CognitionBridgeTransportError {
    /// Retorna a referência ao [`AcalSchemaError`] interno quando a falha for uma
    /// violação de protocolo `acal-ipc/v2`.
    pub fn as_acal_schema_error(&self) -> Option<&AcalSchemaError> {
        match self {
            Self::ProtocolViolation(err) => Some(err),
            _ => None,
        }
    }

    /// Indica se o erro decorreu de timeout de transporte.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }

    /// Indica se o erro decorreu de falha de serialização/desserialização IPC.
    pub fn is_serialization(&self) -> bool {
        matches!(self, Self::Serialization(_))
    }
}

impl From<BridgeError> for CognitionBridgeTransportError {
    fn from(err: BridgeError) -> Self {
        match err {
            BridgeError::InvalidResponse(msg) => Self::Serialization(msg),
            BridgeError::Timeout(duration) => Self::Timeout(duration),
            BridgeError::AcalSchema(schema_err) => Self::ProtocolViolation(schema_err),
            BridgeError::SpawnFailed(msg)
            | BridgeError::WorkerFailed(msg)
            | BridgeError::SidecarTransport(msg) => Self::Unavailable(msg),
            BridgeError::CircuitOpen { remaining } => Self::Unavailable(format!(
                "circuit breaker do sidecar aberto (cooldown restante: {remaining:?})"
            )),
            BridgeError::DigestMismatch { expected, observed } => {
                Self::ProtocolViolation(AcalSchemaError::MalformedField(format!(
                    "divergência de digest pós-restauração: esperado {expected:?}, observado {observed:?}"
                )))
            }
        }
    }
}

/// Contrato de transporte fail-closed para solicitação de propostas cognitivas
/// entre `arkhe-runtime` e `arkhe-cognition-bridge`.
///
/// Implementações devem propagar erros reais de serialização, timeout e violação
/// de protocolo sem conceder autorização nem degradar silenciosamente.
pub trait CognitionBridgeTransport: Send + Sync {
    fn propose_fail_closed(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        acal_lesion: Option<AcalLesionMode>,
    ) -> Result<(CognitiveProposal, WorkerExecutionRecord), CognitionBridgeTransportError>;
}

impl CognitionBridgeTransport for PythonCognitionBridge {
    fn propose_fail_closed(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        acal_lesion: Option<AcalLesionMode>,
    ) -> Result<(CognitiveProposal, WorkerExecutionRecord), CognitionBridgeTransportError> {
        self.propose_with_lesion(intent, telemetry, acal_lesion)
            .map_err(CognitionBridgeTransportError::from)
    }
}

/// Adaptador Rust que conecta a telemetria ACAL recebida da ponte IPC ao
/// [`MetacognitiveGate`] canônico, executando `BroadcastToMetacognition` e
/// `AttentionSchemaSelfModel` sobre sinais reais do runtime.
#[cfg(feature = "cognition-full")]
#[derive(Debug, Default)]
pub struct MetacognitiveAcalAdapter {
    gate: MetacognitiveGate,
}

#[cfg(feature = "cognition-full")]
impl MetacognitiveAcalAdapter {
    pub fn new(gate: MetacognitiveGate) -> Self {
        Self { gate }
    }

    pub fn gate(&self) -> &MetacognitiveGate {
        &self.gate
    }

    pub fn gate_mut(&mut self) -> &mut MetacognitiveGate {
        &mut self.gate
    }
}

#[cfg(feature = "cognition-full")]
fn parse_control_transition(raw: &str) -> Result<ControlTransition, AcalSchemaError> {
    match raw {
        "Idle" => Ok(ControlTransition::Idle),
        "Acquire" => Ok(ControlTransition::Acquire),
        "Maintain" => Ok(ControlTransition::Maintain),
        "Shift" => Ok(ControlTransition::Shift),
        "Contested" => Ok(ControlTransition::Contested),
        other => Err(AcalSchemaError::MalformedField(format!(
            "transição de controle ACAL desconhecida: '{other}'"
        ))),
    }
}

#[cfg(feature = "cognition-full")]
fn transition_to_str(transition: ControlTransition) -> &'static str {
    match transition {
        ControlTransition::Idle => "Idle",
        ControlTransition::Acquire => "Acquire",
        ControlTransition::Maintain => "Maintain",
        ControlTransition::Shift => "Shift",
        ControlTransition::Contested => "Contested",
    }
}

#[cfg(feature = "cognition-full")]
fn scope_to_str(scope: SelfModelScope) -> &'static str {
    match scope {
        SelfModelScope::ProcessDynamics => "ProcessDynamics",
        SelfModelScope::StaticParametersOnly => "StaticParametersOnly",
    }
}

#[cfg(feature = "cognition-full")]
fn digest_from_ipc_id(id: &str) -> CognitionDigest32 {
    CognitionDigest32::blake3(b"AKG:ACAL:IPC:SIGNAL:v1\0", id.as_bytes())
}

/// Valida e ingere um envelope `acal-ipc/v2` em um gate ACAL ablatável
/// (`BroadcastToMetacognition + AttentionSchemaSelfModel`) em modo fail-closed.
///
/// Qualquer lesão solicitada pelo envelope cujo relatório indique que o subsistema
/// permaneceu ativo (`active_now || (previous_active && !applied)`) falha fechado
/// com [`AcalSchemaError::MalformedField`] antes de mutar o estado do gate.
#[cfg(feature = "cognition-full")]
pub fn ingest_acal_into_gate<G>(
    gate: &mut G,
    telemetry: &AcalTelemetryIpc,
) -> Result<AcalBridgeIngestReport, AcalSchemaError>
where
    G: BroadcastToMetacognition + AttentionSchemaSelfModel,
{
    // Fail-closed antes de qualquer mutação de estado em `gate`.
    telemetry.validate()?;
    let actual_transition = parse_control_transition(&telemetry.observation.actual_transition)?;
    let _ = parse_control_transition(&telemetry.self_report.reported_transition)?;

    // Espelha lesões explícitas reportadas pelo ciclo Python em `MetacognitiveGate`
    // com verificação fail-closed de `LesionReport` e `AttentionLesionReport`.
    if !telemetry.broadcast_event.broadcast_active {
        let report = gate.lesion_broadcast();
        if report.active_now || (report.previous_active && !report.applied) {
            return Err(AcalSchemaError::MalformedField(
                "lesion_broadcast falhou em desativar o canal de broadcast (fail-closed)".into(),
            ));
        }
    }
    if !telemetry.broadcast_event.metacognition_active {
        let report = gate.lesion_metacognition();
        if report.active_now || (report.previous_active && !report.applied) {
            return Err(AcalSchemaError::MalformedField(
                "lesion_metacognition falhou em desativar o monitor metacognitivo (fail-closed)"
                    .into(),
            ));
        }
    }
    if !telemetry.self_report.schema_active {
        let report = gate.lesion_attention_schema();
        if report.active_now || (report.previous_active && !report.applied) {
            return Err(AcalSchemaError::MalformedField(
                "lesion_attention_schema falhou em desativar o Attention Schema (fail-closed)"
                    .into(),
            ));
        }
    }
    if !telemetry.self_report.process_model_active {
        let report = gate.lesion_process_self_model();
        if report.active_now || (report.previous_active && !report.applied) {
            return Err(AcalSchemaError::MalformedField(
                "lesion_process_self_model falhou em desativar o Self-Model de Processos (fail-closed)"
                    .into(),
            ));
        }
    }

    let broadcast_id = digest_from_ipc_id(&telemetry.broadcast_event.broadcast_id);
    let event = BroadcastEvent {
        broadcast_id,
        source_module: telemetry.broadcast_event.source_module.clone(),
        salience_bps: telemetry.broadcast_event.salience_bps,
        noise_level: telemetry.broadcast_event.noise_level,
        evidence_refs: vec![broadcast_id],
    };
    let marker = gate.on_broadcast(&event);
    let status = gate.attended_status();

    let competing_signals: Vec<CompetingSignal> = telemetry
        .observation
        .competing_signals
        .iter()
        .map(|sig| CompetingSignal {
            signal_id: digest_from_ipc_id(&sig.signal_id),
            label: sig.label.clone(),
            salience_bps: sig.salience_bps,
            noise_level: sig.noise_level,
        })
        .collect();

    let observation = AttentionProcessObservation {
        step_index: telemetry.observation.step_index,
        competing_signals,
        attended_focus_id: digest_from_ipc_id(&telemetry.observation.attended_focus_id),
        actual_focus_share_bps: telemetry.observation.actual_focus_share_bps,
        actual_competition_bps: telemetry.observation.actual_competition_bps,
        actual_transition,
        first_order_task_succeeded: telemetry.observation.first_order_task_succeeded,
    };

    let snapshot = gate.update_attention_schema(&observation);
    let self_report = gate.metacognitive_self_report();

    Ok(AcalBridgeIngestReport {
        provenance: telemetry.provenance.clone(),
        tau_status: telemetry.tau_status,
        modeling_scope: scope_to_str(self_report.modeling_scope).to_string(),
        broadcast_attended: marker.as_ref().is_some_and(|m| m.attended),
        effective_noise: marker
            .as_ref()
            .map_or(status.last_effective_noise, |m| m.effective_noise),
        calibrated_confidence_bps: marker.as_ref().and_then(|m| m.calibrated_confidence_bps),
        exceeds_noise_threshold: marker
            .as_ref()
            .map_or(status.noise_amplified, |m| m.exceeds_noise_threshold),
        actual_focus_share_bps: telemetry.observation.actual_focus_share_bps,
        reported_focus_share_bps: self_report.reported_focus_share_bps,
        reported_competition_bps: self_report.reported_competition_bps,
        reported_transition: transition_to_str(self_report.reported_transition).to_string(),
        process_confidence_bps: self_report.process_confidence_bps,
        schema_active: self_report.schema_active,
        process_model_active: self_report.process_model_active,
        focus_dwell_steps: snapshot.focus_dwell_steps,
        focus_transitions_tracked: snapshot.focus_transitions_tracked,
    })
}

#[cfg(feature = "cognition-full")]
impl AcalBridgeAdapter for MetacognitiveAcalAdapter {
    fn ingest_acal_telemetry(
        &mut self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        ingest_acal_into_gate(&mut self.gate, telemetry)
    }

    fn lesion_metacognition(&mut self) -> bool {
        self.gate.lesion_metacognition().applied
    }

    fn lesion_broadcast(&mut self) -> bool {
        self.gate.lesion_broadcast().applied
    }

    fn lesion_attention_schema(&mut self) -> bool {
        self.gate.lesion_attention_schema().applied
    }

    fn lesion_process_self_model(&mut self) -> bool {
        self.gate.lesion_process_self_model().applied
    }
}

/// Relatório combinado de separação estatística ACAL via teste `t` de Welch
/// (`n >= 20`, `p < 0.05`) cobrindo ruído efetivo (GWT+HOT) e dissociação AST
/// (`process_confidence_bps` e erro de foco).
#[cfg(feature = "cognition-full")]
#[derive(Debug, Clone, PartialEq)]
pub struct BridgedAcalSeparationReport {
    /// Separação estatística de `effective_noise` sob lesão de metacognição.
    pub noise_separation: NoiseThresholdBaselineReport,
    /// Separação estatística da perda de confiança processual (`10_000 - process_confidence_bps`)
    /// sob lesão de Attention Schema (AST).
    pub ast_dissociation: NoiseThresholdBaselineReport,
    /// Separação estatística do erro absoluto de foco (`|actual_focus_share_bps - reported_focus_share_bps|`)
    /// sob lesão de Attention Schema (AST).
    pub ast_focus_error_separation: NoiseThresholdBaselineReport,
    /// Média de `process_confidence_bps` no regime acoplado.
    pub coupled_process_confidence_mean_bps: f64,
    /// Média de `process_confidence_bps` no regime com AST lesionado.
    pub lesioned_ast_process_confidence_mean_bps: f64,
    /// Média do erro absoluto de foco (bps) no regime acoplado.
    pub mean_coupled_focus_error_bps: f64,
    /// Média do erro absoluto de foco (bps) no regime com AST lesionado.
    pub mean_ast_lesioned_focus_error_bps: f64,
}

/// Avalia em modo fail-closed a separação estatística via teste `t` de Welch
/// (`n >= 20` seeds, `p < 0.05`) sobre relatórios ACAL ingeridos da ponte IPC
/// tanto em `effective_noise` (metacognição) quanto em dissociação AST
/// (`process_confidence_bps` e erro de foco), sem mutar qualquer estado em caso de erro.
#[cfg(feature = "cognition-full")]
pub fn verify_bridged_acal_separation(
    coupled_reports: &[AcalBridgeIngestReport],
    lesioned_meta_reports: &[AcalBridgeIngestReport],
    lesioned_ast_reports: &[AcalBridgeIngestReport],
) -> Result<BridgedAcalSeparationReport, BaselineCalibrationError> {
    let min_observed = coupled_reports
        .len()
        .min(lesioned_meta_reports.len())
        .min(lesioned_ast_reports.len());
    if min_observed < MIN_BASELINE_SEEDS {
        return Err(BaselineCalibrationError::InsufficientSeeds {
            observed: min_observed,
            required: MIN_BASELINE_SEEDS,
        });
    }
    let criteria = FalsificationCriteria {
        min_seeds: MIN_BASELINE_SEEDS,
        max_p_value: 0.05,
        require_non_overlapping_margin: false,
    };

    let coupled_noise: Vec<f64> = coupled_reports.iter().map(|r| r.effective_noise).collect();
    let lesioned_noise: Vec<f64> = lesioned_meta_reports
        .iter()
        .map(|r| r.effective_noise)
        .collect();
    let noise_separation = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_noise,
        &lesioned_noise,
        &criteria,
    )?;

    let coupled_conf: Vec<f64> = coupled_reports
        .iter()
        .map(|r| r.process_confidence_bps.map_or(0.0, f64::from))
        .collect();
    let lesioned_ast_conf: Vec<f64> = lesioned_ast_reports
        .iter()
        .map(|r| r.process_confidence_bps.map_or(0.0, f64::from))
        .collect();
    // Perda de confiança processual (0..=10_000 bps): aumenta sob lesão de AST.
    let coupled_ast_loss: Vec<f64> = coupled_conf.iter().map(|c| 10_000.0 - c).collect();
    let lesioned_ast_loss: Vec<f64> = lesioned_ast_conf.iter().map(|c| 10_000.0 - c).collect();
    let ast_dissociation = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_ast_loss,
        &lesioned_ast_loss,
        &criteria,
    )?;

    // Erro absoluto de foco (|actual_focus_share_bps - reported_focus_share_bps|): cresce sob lesão AST.
    let coupled_focus_errors: Vec<f64> = coupled_reports
        .iter()
        .map(|r| {
            f64::from(
                r.actual_focus_share_bps
                    .abs_diff(r.reported_focus_share_bps),
            )
        })
        .collect();
    let lesioned_ast_focus_errors: Vec<f64> = lesioned_ast_reports
        .iter()
        .map(|r| {
            f64::from(
                r.actual_focus_share_bps
                    .abs_diff(r.reported_focus_share_bps),
            )
        })
        .collect();
    let ast_focus_error_separation = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_focus_errors,
        &lesioned_ast_focus_errors,
        &criteria,
    )?;

    let coupled_process_confidence_mean_bps =
        coupled_conf.iter().sum::<f64>() / (coupled_conf.len() as f64);
    let lesioned_ast_process_confidence_mean_bps =
        lesioned_ast_conf.iter().sum::<f64>() / (lesioned_ast_conf.len() as f64);
    let mean_coupled_focus_error_bps =
        coupled_focus_errors.iter().sum::<f64>() / (coupled_focus_errors.len() as f64);
    let mean_ast_lesioned_focus_error_bps =
        lesioned_ast_focus_errors.iter().sum::<f64>() / (lesioned_ast_focus_errors.len() as f64);

    Ok(BridgedAcalSeparationReport {
        noise_separation,
        ast_dissociation,
        ast_focus_error_separation,
        coupled_process_confidence_mean_bps,
        lesioned_ast_process_confidence_mean_bps,
        mean_coupled_focus_error_bps,
        mean_ast_lesioned_focus_error_bps,
    })
}

#[cfg(feature = "cognition-full")]
fn ingest_proposal_acal_fail_closed(
    proposal: &CognitiveProposal,
) -> Result<Option<AcalBridgeIngestReport>, AcalSchemaError> {
    let Some(acal) = proposal.acal_telemetry.as_ref() else {
        return Ok(None);
    };
    let mut adapter = MetacognitiveAcalAdapter::default();
    adapter.ingest_acal_telemetry(acal).map(Some)
}

/// Strictly observational ACAL monitoring trace captured during cognitive
/// proposal evaluation. Carries zero execution or signing authority.
#[cfg(feature = "cognition-full")]
#[derive(Debug, Clone, PartialEq)]
pub struct AcalMonitoringObservation {
    pub access_marker: Option<AccessMarker>,
    pub attended_status: AttendedStatus,
    pub attention_snapshot: AttentionSchemaSnapshot,
    pub process_self_report: ProcessSelfReport,
    pub attention_status: AttentionSchemaStatus,
    pub derived_noise_level: f64,
    pub tau_status: TauEpistemicStatus,
    pub tau_label: String,
    pub criteria_tau_status: TauEpistemicStatus,
}

/// Combined output of cognitive evaluation and `ContainmentGate` enforcement.
#[derive(Debug)]
pub struct CognitiveEvaluation {
    pub proposal: CognitiveProposal,
    pub record: WorkerExecutionRecord,
    pub decision: AuthorizationDecision,
    pub acal_evaluation: Option<AcalBridgeIngestReport>,
    #[cfg(feature = "cognition-full")]
    pub acal_monitoring: AcalMonitoringObservation,
}

#[cfg(feature = "cognition-full")]
fn build_live_acal_inputs(
    intent: &WorkIntent,
    proposal: &CognitiveProposal,
    telemetry: &TelemetryInput,
    step_index: u64,
    previous_focus: Option<Digest32>,
) -> (LiveTelemetrySignal, AttentionProcessObservation) {
    let cpu_ratio = if telemetry.cpu_usage.is_finite() {
        (telemetry.cpu_usage / 100.0).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let lat_ratio = if telemetry.network_latency.is_finite() {
        (telemetry.network_latency / 1_000.0).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let mem_ratio = if telemetry.memory_usage.is_finite() {
        (telemetry.memory_usage / 100.0).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let sat_ratio = if proposal.saturation.is_finite() {
        proposal.saturation.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let pred_err = if proposal.prediction_error.is_finite() {
        proposal.prediction_error.abs().clamp(0.0, 1.0)
    } else {
        1.0
    };

    let proposal_salience_bps =
        ((0.50 * (1.0 - pred_err) + 0.30 * (1.0 - sat_ratio) + 0.20 * (1.0 - cpu_ratio))
            .clamp(0.05, 1.0)
            * 10_000.0)
            .round() as u16;

    let live_signal = LiveTelemetrySignal {
        signal_id: proposal.proposal_digest,
        source_module: "arkhe-runtime/cognition_bridge".into(),
        salience_bps: proposal_salience_bps,
        prediction_error: proposal.prediction_error,
        saturation: proposal.saturation,
        cpu_usage: telemetry.cpu_usage,
        network_latency: telemetry.network_latency,
        memory_usage: telemetry.memory_usage,
        active_connections: telemetry.active_connections,
        evidence_refs: vec![intent.digest(), proposal.proposal_digest],
    };

    let proposal_signal = CompetingSignal {
        signal_id: proposal.proposal_digest,
        label: format!("proposal:{}:{}", proposal.anchor, proposal.action),
        salience_bps: proposal_salience_bps,
        noise_level: pred_err,
    };
    let cpu_signal = CompetingSignal {
        signal_id: Digest32::blake3(
            b"AKG:RUNTIME:ACAL:SIG:CPU:v1\0",
            &telemetry.cpu_usage.to_bits().to_le_bytes(),
        ),
        label: "telemetry:cpu_usage".into(),
        salience_bps: (cpu_ratio * 8_000.0).round().clamp(100.0, 10_000.0) as u16,
        noise_level: (cpu_ratio * 0.25).clamp(0.0, 0.5),
    };
    let latency_signal = CompetingSignal {
        signal_id: Digest32::blake3(
            b"AKG:RUNTIME:ACAL:SIG:LAT:v1\0",
            &telemetry.network_latency.to_bits().to_le_bytes(),
        ),
        label: "telemetry:network_latency".into(),
        salience_bps: (lat_ratio * 8_000.0).round().clamp(100.0, 10_000.0) as u16,
        noise_level: (lat_ratio * 0.25).clamp(0.0, 0.5),
    };
    let memory_signal = CompetingSignal {
        signal_id: Digest32::blake3(
            b"AKG:RUNTIME:ACAL:SIG:MEM:v1\0",
            &telemetry.memory_usage.to_bits().to_le_bytes(),
        ),
        label: "telemetry:memory_usage".into(),
        salience_bps: (mem_ratio * 7_500.0).round().clamp(100.0, 10_000.0) as u16,
        noise_level: (mem_ratio * 0.20).clamp(0.0, 0.5),
    };

    let competing_signals = vec![proposal_signal, cpu_signal, latency_signal, memory_signal];
    let mut scored: Vec<(&CompetingSignal, f64)> = competing_signals
        .iter()
        .map(|sig| {
            let penalty = if sig.noise_level.is_finite() && sig.noise_level >= 0.0 {
                sig.noise_level.clamp(0.0, 0.5)
            } else {
                0.5
            };
            let score = (f64::from(sig.salience_bps.min(10_000)) * (1.0 - penalty)).max(1.0);
            (sig, score)
        })
        .collect();
    scored.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| a.0.signal_id.0.cmp(&b.0.signal_id.0))
    });

    let (winner, winner_score) = scored[0];
    let winner_signal_id = winner.signal_id;
    let runner_up_score = scored.get(1).map_or(0.0, |entry| entry.1);
    let total_score: f64 = scored.iter().map(|entry| entry.1).sum();

    let actual_focus_share_bps = ((winner_score / total_score.max(1.0)) * 10_000.0)
        .round()
        .clamp(0.0, 10_000.0) as u16;
    let actual_competition_bps = ((runner_up_score / winner_score.max(1.0)) * 10_000.0)
        .round()
        .clamp(0.0, 10_000.0) as u16;
    let actual_transition = match previous_focus {
        None => ControlTransition::Acquire,
        Some(prev) if prev != winner_signal_id => ControlTransition::Shift,
        Some(_) if actual_competition_bps >= 7_500 => ControlTransition::Contested,
        Some(_) => ControlTransition::Maintain,
    };

    let observation = AttentionProcessObservation {
        step_index,
        competing_signals,
        attended_focus_id: winner_signal_id,
        actual_focus_share_bps,
        actual_competition_bps,
        actual_transition,
        first_order_task_succeeded: !proposal.action.is_empty(),
    };

    (live_signal, observation)
}

/// Feeds live proposal and telemetry signals into any [`LiveAcalTelemetryAdapter`]
/// (`BroadcastToMetacognition` + `AttentionSchemaSelfModel`) for observational monitoring.
#[cfg(feature = "cognition-full")]
pub fn observe_proposal_with_acal<A: LiveAcalTelemetryAdapter>(
    adapter: &mut A,
    intent: &WorkIntent,
    proposal: &CognitiveProposal,
    telemetry: &TelemetryInput,
    step_index: u64,
    previous_focus: Option<Digest32>,
) -> AcalMonitoringObservation {
    let (live_signal, attention_obs) =
        build_live_acal_inputs(intent, proposal, telemetry, step_index, previous_focus);
    let gwt_trace = adapter.ingest_live_broadcast_signal(&live_signal);
    let ast_trace = adapter.ingest_live_attention_observation(&attention_obs);
    let (tau_status, tau_label) = if ast_trace.tau_status == TauEpistemicStatus::Hold {
        (ast_trace.tau_status, ast_trace.tau_label)
    } else {
        (gwt_trace.tau_status, gwt_trace.tau_label)
    };

    AcalMonitoringObservation {
        access_marker: gwt_trace.access_marker,
        attended_status: gwt_trace.attended_status,
        attention_snapshot: ast_trace.snapshot,
        process_self_report: ast_trace.self_report,
        attention_status: ast_trace.status,
        derived_noise_level: gwt_trace.derived_noise_level,
        tau_status,
        tau_label,
        criteria_tau_status: ast_trace.criteria_tau_status,
    }
}

fn build_fail_closed_rejected_proposal(
    intent: &WorkIntent,
    telemetry: &TelemetryInput,
    reason: &str,
) -> (CognitiveProposal, WorkerExecutionRecord) {
    let repr = format!(
        "FAIL_CLOSED|REJECTED|{:.6}|{reason}|{}",
        telemetry.cpu_usage,
        intent.digest().to_hex()
    );
    let proposal_digest =
        Digest32::blake3(b"AKG:COGNITION_BRIDGE:FAIL_CLOSED:v1\0", repr.as_bytes());
    let proposal = CognitiveProposal {
        anchor: "FAIL_CLOSED".into(),
        action: "REJECTED_FAIL_CLOSED".into(),
        saturation: 1.0,
        goal: "FAIL_CLOSED".into(),
        prediction_error: 1.0,
        horizon: 0,
        fallback_used: false,
        fallback_reason: Some(reason.to_string()),
        env_keys_seen: Vec::new(),
        acal_telemetry: None,
        proposal_digest,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-cognition-bridge".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: intent.digest(),
        output_digest: proposal.proposal_digest,
        evidence_refs: Vec::new(),
        confidence_bps: None,
        uncertainty_note: Some(format!(
            "ponte cognitiva rejeitada em modo fail-closed: {reason}"
        )),
        execution_id: format!(
            "cognition-bridge-fail-closed:{}",
            proposal.proposal_digest.to_hex()
        ),
        formal_invariant_proof: None,
    };
    (proposal, record)
}

fn fail_closed_rejected_evaluation(
    intent: &WorkIntent,
    telemetry: &TelemetryInput,
    err: &CognitionBridgeTransportError,
) -> CognitiveEvaluation {
    let reason = err.to_string();
    let (proposal, record) = build_fail_closed_rejected_proposal(intent, telemetry, &reason);
    #[cfg(feature = "cognition-full")]
    let acal_monitoring = {
        let mut adapter = MetacognitiveAcalAdapter::default();
        observe_proposal_with_acal(adapter.gate_mut(), intent, &proposal, telemetry, 0, None)
    };
    CognitiveEvaluation {
        proposal,
        record,
        decision: AuthorizationDecision::Reject {
            reason: format!("cognition bridge rejected (fail-closed): {reason}"),
        },
        acal_evaluation: None,
        #[cfg(feature = "cognition-full")]
        acal_monitoring,
    }
}

impl<R: PolicyResolver> Runtime<R> {
    /// Solicita uma proposta cognitiva isolada via [`CognitionBridgeTransport`] em modo
    /// fail-closed, encaminha sinais observacionais para [`LiveAcalTelemetryAdapter`] e
    /// valida o `WorkerExecutionRecord` exclusivamente pelo `ContainmentGate`.
    #[cfg(feature = "cognition-full")]
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_cognitive_proposal_with_acal<A, T>(
        &self,
        bridge: &T,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
        adapter: &mut A,
        step_index: u64,
        previous_focus: Option<Digest32>,
    ) -> CognitiveEvaluation
    where
        A: LiveAcalTelemetryAdapter,
        T: CognitionBridgeTransport + ?Sized,
    {
        let (proposal, record) = match bridge.propose_fail_closed(intent, telemetry, None) {
            Ok(result) => result,
            Err(err) => return fail_closed_rejected_evaluation(intent, telemetry, &err),
        };
        let acal_result = ingest_proposal_acal_fail_closed(&proposal);
        let acal_monitoring = observe_proposal_with_acal(
            adapter,
            intent,
            &proposal,
            telemetry,
            step_index,
            previous_focus,
        );
        // ContainmentGate::authorize permanece como única autoridade de execução;
        // erros de esquema ACAL falham fechado sem promover autorização.
        let (acal_evaluation, decision) = match acal_result {
            Ok(report) => (report, self.gate.authorize(intent, Some(&record), policy)),
            Err(err) => (
                None,
                AuthorizationDecision::Reject {
                    reason: format!("acal schema rejected (fail-closed): {err}"),
                },
            ),
        };
        CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
            acal_monitoring,
        }
    }

    /// Executa a avaliação cognitiva síncrona preservando continuidade observacional
    /// (`step_index`, `previous_focus` e `MetacognitiveGate`) no [`AcalMonitorService`]
    /// em modo estritamente fail-closed, propagando [`CognitionBridgeTransportError`]
    /// sem fallback silencioso e mantendo `ContainmentGate` como único portão de autorização.
    pub fn evaluate_cognitive_proposal_with_monitor<T>(
        &self,
        bridge: &T,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
        monitor: &AcalMonitorService,
    ) -> Result<CognitiveEvaluation, CognitionBridgeTransportError>
    where
        T: CognitionBridgeTransport + ?Sized,
    {
        let (proposal, record) = bridge.propose_fail_closed(intent, telemetry, None)?;
        #[cfg(feature = "cognition-full")]
        let (acal_evaluation, acal_monitoring) =
            monitor.observe_proposal(intent, &proposal, telemetry)?;
        #[cfg(not(feature = "cognition-full"))]
        let acal_evaluation = monitor.observe_proposal_minimal(&proposal)?;
        let decision = self.gate.authorize(intent, Some(&record), policy);
        Ok(CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
            #[cfg(feature = "cognition-full")]
            acal_monitoring,
        })
    }

    /// Solicita uma proposta cognitiva isolada em modo fail-closed e valida o
    /// `WorkerExecutionRecord` resultante através de `ContainmentGate`.
    pub fn evaluate_cognitive_proposal<T>(
        &self,
        bridge: &T,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
    ) -> CognitiveEvaluation
    where
        T: CognitionBridgeTransport + ?Sized,
    {
        let monitor = AcalMonitorService::new();
        match self
            .evaluate_cognitive_proposal_with_monitor(bridge, intent, telemetry, policy, &monitor)
        {
            Ok(eval) => eval,
            Err(err) => fail_closed_rejected_evaluation(intent, telemetry, &err),
        }
    }

    /// Solicita uma proposta cognitiva com modo opcional de lesão ACAL somente leitura,
    /// ingere telemetria ACAL em um [`AcalBridgeAdapter`] em modo fail-closed e impõe
    /// `ContainmentGate` como único portão de execução.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_cognitive_proposal_with_bridged_acal<T>(
        &self,
        bridge: &T,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
        acal_lesion: Option<AcalLesionMode>,
        acal_adapter: &mut dyn AcalBridgeAdapter,
    ) -> Result<CognitiveEvaluation, CognitionBridgeTransportError>
    where
        T: CognitionBridgeTransport + ?Sized,
    {
        let (proposal, record) = bridge.propose_fail_closed(intent, telemetry, acal_lesion)?;
        let acal_evaluation = match proposal.acal_telemetry.as_ref() {
            Some(acal) => Some(acal_adapter.ingest_acal_telemetry(acal)?),
            None => None,
        };
        #[cfg(feature = "cognition-full")]
        let acal_monitoring = {
            let monitor = AcalMonitorService::new();
            let (_, obs) = monitor.observe_proposal(intent, &proposal, telemetry)?;
            obs
        };
        let decision = self.gate.authorize(intent, Some(&record), policy);
        Ok(CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
            #[cfg(feature = "cognition-full")]
            acal_monitoring,
        })
    }

    /// Executa a avaliação cognitiva assíncrona via `spawn_blocking` conectada a um
    /// [`AcalMonitorService`] compartilhado, preservando `step_index` e `previous_focus`
    /// entre requisições HTTP consecutivas em modo estritamente fail-closed.
    pub async fn evaluate_cognitive_proposal_async_with_monitor<T>(
        &self,
        bridge: T,
        intent: WorkIntent,
        telemetry: TelemetryInput,
        policy: PolicyBinding,
        monitor: &AcalMonitorService,
    ) -> Result<CognitiveEvaluation, CognitionBridgeTransportError>
    where
        T: CognitionBridgeTransport + 'static,
    {
        let intent_for_worker = intent.clone();
        let telemetry_for_worker = telemetry.clone();
        let (proposal, record) = tokio::task::spawn_blocking(move || {
            bridge.propose_fail_closed(&intent_for_worker, &telemetry_for_worker, None)
        })
        .await
        .map_err(|join_err| {
            CognitionBridgeTransportError::Unavailable(format!(
                "falha na tarefa bloqueante da ponte cognitiva: {join_err}"
            ))
        })??;
        #[cfg(feature = "cognition-full")]
        let (acal_evaluation, acal_monitoring) =
            monitor.observe_proposal(&intent, &proposal, &telemetry)?;
        #[cfg(not(feature = "cognition-full"))]
        let acal_evaluation = monitor.observe_proposal_minimal(&proposal)?;
        let decision = self.gate.authorize(&intent, Some(&record), &policy);
        Ok(CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
            #[cfg(feature = "cognition-full")]
            acal_monitoring,
        })
    }

    /// Wrapper assíncrono não bloqueante que executa a ponte cognitiva em `spawn_blocking`
    /// e falha fechado em qualquer erro de serialização, timeout ou violação `acal-ipc/v2`.
    pub async fn evaluate_cognitive_proposal_async<T>(
        &self,
        bridge: T,
        intent: WorkIntent,
        telemetry: TelemetryInput,
        policy: PolicyBinding,
    ) -> CognitiveEvaluation
    where
        T: CognitionBridgeTransport + 'static,
    {
        let monitor = AcalMonitorService::new();
        match self
            .evaluate_cognitive_proposal_async_with_monitor(
                bridge,
                intent.clone(),
                telemetry.clone(),
                policy,
                &monitor,
            )
            .await
        {
            Ok(eval) => eval,
            Err(err) => fail_closed_rejected_evaluation(&intent, &telemetry, &err),
        }
    }
}
