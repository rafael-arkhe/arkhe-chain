//! Integration between `orchestration/arkhe-runtime` and the bounded
//! `arkhe-cognition-bridge` crate, always enforcing `ContainmentGate`.
//!
//! Under the default `cognition-full` feature, forwards live `CognitiveProposal`
//! and `TelemetryInput` signals through `LiveAcalTelemetryAdapter`
//! (`BroadcastToMetacognition` + `AttentionSchemaSelfModel`) for strictly
//! observational ACAL monitoring with zero execution or signing authority.

use arkhe_cognition_bridge::{CognitiveProposal, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord};
#[cfg(feature = "cognition-full")]
use arkhe_core::Digest32;
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::AuthorizationDecision;
#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{
    AccessMarker, AttendedStatus, AttentionProcessObservation, AttentionSchemaSnapshot,
    AttentionSchemaStatus, CompetingSignal, ControlTransition, LiveAcalTelemetryAdapter,
    LiveTelemetrySignal, MetacognitiveGate, ProcessSelfReport, TauEpistemicStatus,
};

use crate::Runtime;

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

    let proposal_salience_bps = ((0.50 * (1.0 - pred_err) + 0.30 * (1.0 - sat_ratio) + 0.20 * (1.0 - cpu_ratio))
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

    AcalMonitoringObservation {
        access_marker: gwt_trace.access_marker,
        attended_status: gwt_trace.attended_status,
        attention_snapshot: ast_trace.snapshot,
        process_self_report: ast_trace.self_report,
        attention_status: ast_trace.status,
        derived_noise_level: gwt_trace.derived_noise_level,
        tau_status: gwt_trace.tau_status,
        tau_label: gwt_trace.tau_label,
        criteria_tau_status: ast_trace.criteria_tau_status,
    }
}

impl<R: PolicyResolver> Runtime<R> {
    /// Requests a bounded cognitive proposal from the isolated Rust-Python bridge,
    /// forwards live proposal and telemetry signals into an explicit
    /// [`LiveAcalTelemetryAdapter`] for observational ACAL monitoring, and validates
    /// the resulting `WorkerExecutionRecord` solely through `ContainmentGate`.
    #[cfg(feature = "cognition-full")]
    pub fn evaluate_cognitive_proposal_with_acal<A: LiveAcalTelemetryAdapter>(
        &self,
        bridge: &PythonCognitionBridge,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
        adapter: &mut A,
        step_index: u64,
        previous_focus: Option<Digest32>,
    ) -> CognitiveEvaluation {
        let (proposal, record) = bridge.propose_or_fallback(intent, telemetry);
        let acal_monitoring = observe_proposal_with_acal(
            adapter,
            intent,
            &proposal,
            telemetry,
            step_index,
            previous_focus,
        );
        // ContainmentGate::authorize remains the sole execution authority.
        let decision = self.gate.authorize(intent, Some(&record), policy);
        CognitiveEvaluation {
            proposal,
            record,
            decision,
            acal_monitoring,
        }
    }

    /// Requests a bounded cognitive proposal from the isolated Rust-Python bridge
    /// and validates the resulting `WorkerExecutionRecord` through `ContainmentGate`.
    pub fn evaluate_cognitive_proposal(
        &self,
        bridge: &PythonCognitionBridge,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
    ) -> CognitiveEvaluation {
        #[cfg(feature = "cognition-full")]
        {
            let mut gate = MetacognitiveGate::default();
            return self.evaluate_cognitive_proposal_with_acal(
                bridge, intent, telemetry, policy, &mut gate, 0, None,
            );
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let (proposal, record) = bridge.propose_or_fallback(intent, telemetry);
            let decision = self.gate.authorize(intent, Some(&record), policy);
            CognitiveEvaluation {
                proposal,
                record,
                decision,
            }
        }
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
        #[cfg(feature = "cognition-full")]
        let acal_monitoring = {
            let mut gate = MetacognitiveGate::default();
            observe_proposal_with_acal(&mut gate, &intent, &proposal, &telemetry, 0, None)
        };
        let decision = self.gate.authorize(&intent, Some(&record), &policy);
        CognitiveEvaluation {
            proposal,
            record,
            decision,
            #[cfg(feature = "cognition-full")]
            acal_monitoring,
        }
    }
}
