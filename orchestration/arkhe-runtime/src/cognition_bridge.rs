//! Integration between `orchestration/arkhe-runtime` and the bounded
//! `arkhe-cognition-bridge` crate, always enforcing `ContainmentGate`.
//!
//! Quando a feature `cognition-full` está ativa, também espelha a telemetria
//! ACAL recebida da ponte Python/Rust em [`arkhe_metacognition::MetacognitiveGate`]
//! por meio de [`BroadcastToMetacognition`] e [`AttentionSchemaSelfModel`],
//! sem conceder autoridade de execução fora do `ContainmentGate`.

use arkhe_cognition_bridge::{
    AcalBridgeAdapter, AcalBridgeIngestReport, AcalLesionMode, AcalSchemaError, AcalTelemetryIpc,
    CognitiveProposal, PythonCognitionBridge, TelemetryInput,
};
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::AuthorizationDecision;

use crate::Runtime;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_sdk::Digest32 as CognitionDigest32;
#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{
    AttentionProcessObservation, AttentionSchemaSelfModel, BaselineCalibrationError,
    BroadcastEvent, BroadcastToMetacognition, CompetingSignal, ControlTransition,
    FalsificationCriteria, MetacognitiveGate, NoiseThresholdBaselineReport, SelfModelScope,
    MIN_BASELINE_SEEDS,
};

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

#[cfg(feature = "cognition-full")]
impl AcalBridgeAdapter for MetacognitiveAcalAdapter {
    fn ingest_acal_telemetry(
        &mut self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        // Fail-closed antes de qualquer mutação de estado em `self.gate`.
        telemetry.validate()?;
        let actual_transition = parse_control_transition(&telemetry.observation.actual_transition)?;
        let _ = parse_control_transition(&telemetry.self_report.reported_transition)?;

        // Espelha lesões explícitas reportadas pelo ciclo Python em `MetacognitiveGate`.
        if !telemetry.broadcast_event.broadcast_active {
            let _ = self.gate.lesion_broadcast();
        }
        if !telemetry.broadcast_event.metacognition_active {
            let _ = self.gate.lesion_metacognition();
        }
        if !telemetry.self_report.schema_active {
            let _ = self.gate.lesion_attention_schema();
        }
        if !telemetry.self_report.process_model_active {
            let _ = self.gate.lesion_process_self_model();
        }

        let broadcast_id = digest_from_ipc_id(&telemetry.broadcast_event.broadcast_id);
        let event = BroadcastEvent {
            broadcast_id,
            source_module: telemetry.broadcast_event.source_module.clone(),
            salience_bps: telemetry.broadcast_event.salience_bps,
            noise_level: telemetry.broadcast_event.noise_level,
            evidence_refs: vec![broadcast_id],
        };
        let marker = self.gate.on_broadcast(&event);
        let status = self.gate.attended_status();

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

        let snapshot = self.gate.update_attention_schema(&observation);
        let self_report = self.gate.metacognitive_self_report();

        Ok(AcalBridgeIngestReport {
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

/// Avalia em modo fail-closed a separação estatística via teste `t` de Welch
/// (`n >= 20` seeds, `p < 0.05`) sobre relatórios ACAL ingeridos da ponte IPC
/// nos regimes acoplado e lesionado, sem mutar qualquer estado em caso de erro.
#[cfg(feature = "cognition-full")]
pub fn verify_bridged_acal_separation(
    coupled_reports: &[AcalBridgeIngestReport],
    lesioned_reports: &[AcalBridgeIngestReport],
) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
    if coupled_reports.len() < MIN_BASELINE_SEEDS || lesioned_reports.len() < MIN_BASELINE_SEEDS {
        return Err(BaselineCalibrationError::InsufficientSeeds {
            observed: coupled_reports.len().min(lesioned_reports.len()),
            required: MIN_BASELINE_SEEDS,
        });
    }
    let coupled_noise: Vec<f64> = coupled_reports.iter().map(|r| r.effective_noise).collect();
    let lesioned_noise: Vec<f64> = lesioned_reports.iter().map(|r| r.effective_noise).collect();
    let criteria = FalsificationCriteria {
        min_seeds: MIN_BASELINE_SEEDS,
        max_p_value: 0.05,
        require_non_overlapping_margin: false,
    };
    NoiseThresholdBaselineReport::from_paired_samples(&coupled_noise, &lesioned_noise, &criteria)
}

#[cfg(feature = "cognition-full")]
fn ingest_proposal_acal_default(proposal: &CognitiveProposal) -> Option<AcalBridgeIngestReport> {
    let acal = proposal.acal_telemetry.as_ref()?;
    let mut adapter = MetacognitiveAcalAdapter::default();
    adapter.ingest_acal_telemetry(acal).ok()
}

#[cfg(not(feature = "cognition-full"))]
fn ingest_proposal_acal_default(_proposal: &CognitiveProposal) -> Option<AcalBridgeIngestReport> {
    None
}

/// Combined output of cognitive evaluation and `ContainmentGate` enforcement.
#[derive(Debug)]
pub struct CognitiveEvaluation {
    pub proposal: CognitiveProposal,
    pub record: WorkerExecutionRecord,
    pub decision: AuthorizationDecision,
    pub acal_evaluation: Option<AcalBridgeIngestReport>,
}

impl<R: PolicyResolver> Runtime<R> {
    /// Requests a bounded cognitive proposal from the isolated Rust-Python bridge,
    /// mirrors its ACAL telemetry into `MetacognitiveGate`, and validates the
    /// resulting `WorkerExecutionRecord` through `ContainmentGate`.
    pub fn evaluate_cognitive_proposal(
        &self,
        bridge: &PythonCognitionBridge,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
    ) -> CognitiveEvaluation {
        let (proposal, record) = bridge.propose_or_fallback(intent, telemetry);
        let acal_evaluation = ingest_proposal_acal_default(&proposal);
        let decision = self.gate.authorize(intent, Some(&record), policy);
        CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
        }
    }

    /// Requests a bounded cognitive proposal with an optional read-only ACAL lesion
    /// mode, ingests bridged ACAL telemetry into a caller-supplied [`AcalBridgeAdapter`]
    /// in fail-closed mode, and enforces `ContainmentGate` as the sole execution gate.
    pub fn evaluate_cognitive_proposal_with_acal(
        &self,
        bridge: &PythonCognitionBridge,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
        acal_lesion: Option<AcalLesionMode>,
        acal_adapter: &mut dyn AcalBridgeAdapter,
    ) -> Result<CognitiveEvaluation, AcalSchemaError> {
        let (proposal, record) =
            bridge.propose_or_fallback_with_lesion(intent, telemetry, acal_lesion);
        let acal_evaluation = match proposal.acal_telemetry.as_ref() {
            Some(acal) => Some(acal_adapter.ingest_acal_telemetry(acal)?),
            None => None,
        };
        let decision = self.gate.authorize(intent, Some(&record), policy);
        Ok(CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
        })
    }

    /// Non-blocking tokio wrapper that runs the bounded Python IPC worker on
    /// `spawn_blocking` so Python execution or GIL contention cannot stall async tasks.
    pub async fn evaluate_cognitive_proposal_async(
        &self,
        bridge: PythonCognitionBridge,
        intent: WorkIntent,
        telemetry: TelemetryInput,
        policy: PolicyBinding,
    ) -> CognitiveEvaluation {
        let intent_for_worker = intent.clone();
        let telemetry_for_worker = telemetry.clone();
        let (proposal, record) = tokio::task::spawn_blocking(move || {
            bridge.propose_or_fallback(&intent_for_worker, &telemetry_for_worker)
        })
        .await
        .unwrap_or_else(|join_err| {
            let fallback_bridge_cfg = arkhe_cognition_bridge::BridgeConfig {
                python_bin: std::path::PathBuf::from(format!(
                    "/join-error/{}",
                    join_err.to_string().replace(' ', "_")
                )),
                ..Default::default()
            };
            PythonCognitionBridge::new(fallback_bridge_cfg).propose_or_fallback(&intent, &telemetry)
        });
        let acal_evaluation = ingest_proposal_acal_default(&proposal);
        let decision = self.gate.authorize(&intent, Some(&record), &policy);
        CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_evaluation,
        }
    }
}
