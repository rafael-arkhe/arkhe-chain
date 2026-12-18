//! Serviço observacional dedicado para o ciclo de vida ACAL (`AcalMonitorService`).
//!
//! Encapsula o estado atencional e metacognitivo (`MetacognitiveGate`, `step_index`,
//! `previous_focus` e último relatório ingerido) sob um `Mutex`, operando em modo
//! estritamente observacional e fail-closed sem qualquer autoridade de execução ou
//! autorização fora de `ContainmentGate`.

use std::sync::Mutex;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::TelemetryInput;
use arkhe_cognition_bridge::{
    AcalBridgeIngestReport, AcalSchemaError, AcalTelemetryIpc, CognitiveProposal,
};
#[cfg(feature = "cognition-full")]
use arkhe_cognition_sdk::Digest32 as CognitionDigest32;
#[cfg(feature = "cognition-full")]
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{
    AttentionProcessObservation, AttentionSchemaSelfModel, BroadcastEvent,
    BroadcastToMetacognition, CompetingSignal, ControlTransition, MetacognitiveGate,
};

#[cfg(feature = "cognition-full")]
use crate::cognition_bridge::{
    ingest_acal_into_gate, observe_proposal_with_acal, AcalMonitoringObservation,
};

/// Observação ACAL estritamente observacional registrada em cada passo das rotas
/// `/v1/cognition/{simulate,plan,shadow-rsi,rag/ground}`.
///
/// Carrega rótulo epistêmico `τ` explícito (`DERIVADO` em modo determinístico/simulado
/// ou `HIPÓTESE` em controle negativo; jamais `CONFIRMADO` sem atestação real de
/// hardware/runtime) e não confere autoridade fora do `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalRouteObservation {
    /// Rota cognitiva observada (ex.: `/v1/cognition/simulate`).
    pub route: String,
    /// Índice sequencial de passos após registrar esta observação.
    pub step_index: u64,
    /// Total acumulado de avaliações monitoradas após registrar esta observação.
    pub monitored_evaluations: u64,
    /// Digest criptográfico do `WorkerExecutionRecord` produzido pela rota.
    pub record_digest: Digest32,
    /// Ruído efetivo derivado pelo canal GWT+HOT (aumenta sob `lesion_metacognition`).
    pub effective_noise: f64,
    /// Confiança calibrada emitida pelo monitor metacognitivo (`None` sob lesão).
    pub calibrated_confidence_bps: Option<u16>,
    /// Indica se o evento foi atendido pelo canal de broadcast global (GWT).
    pub broadcast_attended: bool,
    /// Fração real de foco atencional derivada da rota (`0..=10_000` bps).
    pub actual_focus_share_bps: u16,
    /// Fração de foco relatada pelo Attention Schema (`0..=10_000` bps).
    pub reported_focus_share_bps: u16,
    /// Confiança processual emitida pelo Attention Schema (`None` sob lesão AST/PSM).
    pub process_confidence_bps: Option<u16>,
    /// Indica se o Attention Schema (AST) estava ativo.
    pub schema_active: bool,
    /// Indica se o Self-Model de Processos estava ativo.
    pub process_model_active: bool,
    /// Indica se o canal de broadcast global (GWT) estava ativo.
    pub broadcast_active: bool,
    /// Indica se o monitor metacognitivo (HOT) estava ativo.
    pub metacognition_active: bool,
    /// Rótulo epistêmico `τ` explícito (`DERIVADO` ou `HIPÓTESE`).
    pub tau_label: String,
    /// Declaração explícita de autoridade exclusivamente observacional.
    pub monitoring_authority: String,
}

/// Snapshot observacional serializável do estado atual do `AcalMonitorService`.
///
/// Não confere autoridade de autorização nem altera decisões do `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalMonitorSnapshot {
    /// Índice sequencial de passos observados pelo serviço.
    pub step_index: u64,
    /// Digest hexadecimal do último foco atencional observado, se houver.
    pub previous_focus: Option<String>,
    /// Total de avaliações monitoradas pelo serviço desde a inicialização.
    pub monitored_evaluations: u64,
    /// Último relatório ACAL ingerido via envelope `acal-ipc/v2`.
    pub last_report: Option<AcalBridgeIngestReport>,
    /// Último nível de ruído derivado observado no monitor local.
    pub last_derived_noise_level: Option<f64>,
    /// Último rótulo epistemológico (`τ`) observado no monitor local.
    pub last_tau_label: Option<String>,
    /// Última observação ACAL registrada a partir de uma rota `/v1/cognition/*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_route_observation: Option<AcalRouteObservation>,
    /// Indica se o Attention Schema (AST) está ativo.
    pub schema_active: bool,
    /// Indica se o Self-Model de Processos está ativo.
    pub process_model_active: bool,
    /// Indica se o canal de broadcast global (GWT) está ativo.
    pub broadcast_active: bool,
    /// Indica se o monitor metacognitivo (HOT) está ativo.
    pub metacognition_active: bool,
    /// Declaração explícita de autoridade exclusivamente observacional.
    pub monitoring_authority: String,
}

/// Contrato observacional ablatável para o serviço de monitoramento ACAL.
///
/// Expõe os quatro hooks explícitos de lesão (`lesion_metacognition`,
/// `lesion_broadcast`, `lesion_attention_schema` e `lesion_process_self_model`),
/// ingestão fail-closed de envelopes `acal-ipc/v2`, observação de rotas cognitivas
/// e leitura de snapshot.
pub trait AcalMonitor: Send + Sync {
    /// Valida e ingere telemetria ACAL (`acal-ipc/v2`) em modo fail-closed.
    /// Em caso de erro, nenhum estado interno pode ser mutado.
    fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError>;

    /// Registra uma observação estritamente observacional de passo executado por
    /// uma rota `/v1/cognition/*`, respeitando a disciplina `τ` (`DERIVADO` em modo
    /// determinístico/simulado e `HIPÓTESE` em controle negativo).
    fn observe_cognitive_route_step(
        &self,
        route: &str,
        record_digest: Digest32,
        confidence_bps: Option<u16>,
    ) -> AcalRouteObservation;

    /// Lê o snapshot observacional corrente do monitor ACAL.
    fn snapshot(&self) -> AcalMonitorSnapshot;

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    fn lesion_metacognition(&self) -> bool;

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    fn lesion_broadcast(&self) -> bool;

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    fn lesion_attention_schema(&self) -> bool;

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    fn lesion_process_self_model(&self) -> bool;
}

/// Estado interno protegido por `Mutex` no `AcalMonitorService`.
#[derive(Debug)]
pub(crate) struct AcalMonitorState {
    #[cfg(feature = "cognition-full")]
    pub(crate) gate: MetacognitiveGate,
    pub(crate) step_index: u64,
    pub(crate) previous_focus: Option<Digest32>,
    pub(crate) monitored_evaluations: u64,
    pub(crate) last_report: Option<AcalBridgeIngestReport>,
    pub(crate) last_derived_noise_level: Option<f64>,
    pub(crate) last_tau_label: Option<String>,
    pub(crate) last_route_observation: Option<AcalRouteObservation>,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) schema_active: bool,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) process_model_active: bool,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) broadcast_active: bool,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) metacognition_active: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for AcalMonitorState {
    fn default() -> Self {
        Self {
            #[cfg(feature = "cognition-full")]
            gate: MetacognitiveGate::default(),
            step_index: 0,
            previous_focus: None,
            monitored_evaluations: 0,
            last_report: None,
            last_derived_noise_level: None,
            last_tau_label: None,
            last_route_observation: None,
            #[cfg(not(feature = "cognition-full"))]
            schema_active: true,
            #[cfg(not(feature = "cognition-full"))]
            process_model_active: true,
            #[cfg(not(feature = "cognition-full"))]
            broadcast_active: true,
            #[cfg(not(feature = "cognition-full"))]
            metacognition_active: true,
        }
    }
}

/// Serviço thread-safe responsável por manter o estado observacional ACAL entre
/// requisições HTTP e avaliações assíncronas do runtime.
#[derive(Debug, Default)]
pub struct AcalMonitorService {
    pub(crate) state: Mutex<AcalMonitorState>,
}

impl AcalMonitorService {
    /// Cria uma nova instância limpa do serviço de monitoramento ACAL.
    pub fn new() -> Self {
        Self::default()
    }

    /// Valida e ingere um envelope `acal-ipc/v2` em modo fail-closed.
    ///
    /// Qualquer violação de versão (`acal-ipc/v1`), proveniência ou rótulo `τ`
    /// é rejeitada antes de adquirir o `Mutex` ou mutar o estado interno.
    pub fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        // Validação fail-closed antes de qualquer aquisição de lock ou mutação de estado.
        telemetry.validate()?;

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        let report = ingest_acal_into_gate(&mut guard.gate, telemetry)?;
        #[cfg(not(feature = "cognition-full"))]
        let report = AcalBridgeIngestReport {
            provenance: telemetry.provenance.clone(),
            tau_status: telemetry.tau_status,
            modeling_scope: if guard.schema_active && guard.process_model_active {
                telemetry.modeling_scope.clone()
            } else {
                "StaticParametersOnly".into()
            },
            broadcast_attended: guard.broadcast_active
                && telemetry.broadcast_event.broadcast_active,
            effective_noise: telemetry.broadcast_event.effective_noise,
            calibrated_confidence_bps: if guard.metacognition_active {
                telemetry.broadcast_event.calibrated_confidence_bps
            } else {
                None
            },
            exceeds_noise_threshold: false,
            actual_focus_share_bps: telemetry.observation.actual_focus_share_bps,
            reported_focus_share_bps: telemetry.self_report.reported_focus_share_bps,
            reported_competition_bps: telemetry.self_report.reported_competition_bps,
            reported_transition: telemetry.self_report.reported_transition.clone(),
            process_confidence_bps: if guard.schema_active && guard.process_model_active {
                telemetry.self_report.process_confidence_bps
            } else {
                None
            },
            schema_active: guard.schema_active && telemetry.self_report.schema_active,
            process_model_active: guard.process_model_active
                && telemetry.self_report.process_model_active,
            focus_dwell_steps: telemetry.focus_dwell_steps,
            focus_transitions_tracked: telemetry.focus_transitions_tracked,
        };

        let focus_digest = Digest32::blake3(
            b"AKG:ACAL:IPC:SIGNAL:v1\0",
            telemetry.observation.attended_focus_id.as_bytes(),
        );
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(focus_digest);
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        guard.last_report = Some(report.clone());
        Ok(report)
    }

    /// Observa uma proposta cognitiva (e sua telemetria IPC `acal-ipc/v2`, se presente),
    /// preservando `step_index`, `previous_focus` e o histórico do `MetacognitiveGate`
    /// entre chamadas consecutivas em modo estritamente observacional.
    #[cfg(feature = "cognition-full")]
    pub fn observe_proposal(
        &self,
        intent: &WorkIntent,
        proposal: &CognitiveProposal,
        telemetry: &TelemetryInput,
    ) -> Result<(Option<AcalBridgeIngestReport>, AcalMonitoringObservation), AcalSchemaError> {
        // Fail-closed antes de qualquer mutação de estado se o envelope IPC for inválido.
        if let Some(acal) = proposal.acal_telemetry.as_ref() {
            acal.validate()?;
        }

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let acal_report = match proposal.acal_telemetry.as_ref() {
            Some(acal) => Some(ingest_acal_into_gate(&mut guard.gate, acal)?),
            None => None,
        };

        let step_index = guard.step_index;
        let previous_focus = guard.previous_focus;
        let monitoring = observe_proposal_with_acal(
            &mut guard.gate,
            intent,
            proposal,
            telemetry,
            step_index,
            previous_focus,
        );

        let next_focus = monitoring
            .attention_snapshot
            .schema_focus_id
            .map(|d| Digest32(d.0))
            .unwrap_or_else(|| Digest32(proposal.proposal_digest.0));
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(next_focus);
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        guard.last_derived_noise_level = Some(monitoring.derived_noise_level);
        guard.last_tau_label = Some(monitoring.tau_label.clone());
        if let Some(ref report) = acal_report {
            guard.last_report = Some(report.clone());
        }

        Ok((acal_report, monitoring))
    }

    /// Versão minimalista (sem `cognition-full`) para observação fail-closed de propostas.
    #[cfg(not(feature = "cognition-full"))]
    pub fn observe_proposal_minimal(
        &self,
        proposal: &CognitiveProposal,
    ) -> Result<Option<AcalBridgeIngestReport>, AcalSchemaError> {
        if let Some(acal) = proposal.acal_telemetry.as_ref() {
            return self.ingest_acal_telemetry(acal).map(Some);
        }
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(Digest32(proposal.proposal_digest.0));
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        Ok(None)
    }

    /// Registra uma observação ACAL estritamente observacional para um passo
    /// executado por uma rota `/v1/cognition/*`, alimentando o `MetacognitiveGate`
    /// compartilhado (GWT+HOT e AST) sem alterar decisões do `ContainmentGate`.
    pub fn observe_cognitive_route_step(
        &self,
        route: &str,
        record_digest: Digest32,
        confidence_bps: Option<u16>,
    ) -> AcalRouteObservation {
        let mut domain_input = Vec::with_capacity(route.len() + 33);
        domain_input.extend_from_slice(route.as_bytes());
        domain_input.push(0);
        domain_input.extend_from_slice(&record_digest.0);
        let step_digest = Digest32::blake3(b"AKG:ACAL:ROUTE:STEP:v1\0", &domain_input);

        let salience_bps = match confidence_bps {
            Some(c) => c.clamp(5_000, 9_500),
            None => 5_500u16.saturating_add(u16::from(step_digest.0[0]) * 14),
        };
        let digest_jitter = (f64::from(step_digest.0[1]) / 255.0) * 0.14;
        let base_noise = match confidence_bps {
            Some(c) => (1.0 - (f64::from(c.min(10_000)) / 10_000.0)) * 0.20,
            None => 0.08,
        };
        let noise_level = (base_noise + digest_jitter).clamp(0.06, 0.28);

        let competitor_salience_bps = 2_000u16.saturating_add(u16::from(step_digest.0[2]) * 15);
        let primary_score = (f64::from(salience_bps) * (1.0 - noise_level)).max(1.0);
        let competitor_score = (f64::from(competitor_salience_bps) * 0.90).max(1.0);
        let actual_focus_share_bps = ((primary_score / (primary_score + competitor_score))
            * 10_000.0)
            .round()
            .clamp(5_200.0, 9_500.0) as u16;
        let actual_competition_bps = ((competitor_score / primary_score.max(1.0)) * 10_000.0)
            .round()
            .clamp(1_000.0, 9_000.0) as u16;

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let current_step_index = guard.step_index;
        let previous_focus = guard.previous_focus;

        #[cfg(feature = "cognition-full")]
        let (
            effective_noise,
            calibrated_confidence_bps,
            broadcast_attended,
            reported_focus_share_bps,
            process_confidence_bps,
            schema_active,
            process_model_active,
            broadcast_active,
            metacognition_active,
        ) = {
            let focus_id = CognitionDigest32(record_digest.0);
            let competitor_id = CognitionDigest32(step_digest.0);
            let event = BroadcastEvent {
                broadcast_id: focus_id,
                source_module: format!("arkhe-runtime:{route}"),
                salience_bps,
                noise_level,
                evidence_refs: vec![focus_id],
            };
            let marker = guard.gate.on_broadcast(&event);
            let gwt_status = guard.gate.attended_status();

            let actual_transition = match previous_focus {
                None => ControlTransition::Acquire,
                Some(prev) if prev != record_digest => ControlTransition::Shift,
                Some(_) if actual_competition_bps >= 7_500 => ControlTransition::Contested,
                Some(_) => ControlTransition::Maintain,
            };
            let observation = AttentionProcessObservation {
                step_index: current_step_index,
                competing_signals: vec![
                    CompetingSignal {
                        signal_id: focus_id,
                        label: format!("route:{route}"),
                        salience_bps,
                        noise_level,
                    },
                    CompetingSignal {
                        signal_id: competitor_id,
                        label: "route:background_competitor".into(),
                        salience_bps: competitor_salience_bps,
                        noise_level: 0.10,
                    },
                ],
                attended_focus_id: focus_id,
                actual_focus_share_bps,
                actual_competition_bps,
                actual_transition,
                first_order_task_succeeded: true,
            };
            let _ast_snapshot = guard.gate.update_attention_schema(&observation);
            let self_report = guard.gate.metacognitive_self_report();

            (
                marker
                    .as_ref()
                    .map_or(gwt_status.last_effective_noise, |m| m.effective_noise),
                marker.as_ref().and_then(|m| m.calibrated_confidence_bps),
                marker.as_ref().is_some_and(|m| m.attended),
                self_report.reported_focus_share_bps,
                self_report.process_confidence_bps,
                self_report.schema_active,
                self_report.process_model_active,
                gwt_status.broadcast_active,
                gwt_status.metacognition_active,
            )
        };

        #[cfg(not(feature = "cognition-full"))]
        let (
            effective_noise,
            calibrated_confidence_bps,
            broadcast_attended,
            reported_focus_share_bps,
            process_confidence_bps,
            schema_active,
            process_model_active,
            broadcast_active,
            metacognition_active,
        ) = {
            let effective_noise = if guard.metacognition_active {
                noise_level * 0.5
            } else {
                noise_level * 3.0
            };
            let calibrated_confidence_bps = if guard.broadcast_active && guard.metacognition_active
            {
                Some(salience_bps)
            } else {
                None
            };
            let reported_focus_share_bps = if guard.schema_active {
                actual_focus_share_bps
            } else {
                0
            };
            let process_confidence_bps = if guard.schema_active && guard.process_model_active {
                Some(actual_focus_share_bps)
            } else {
                None
            };
            (
                effective_noise,
                calibrated_confidence_bps,
                guard.broadcast_active,
                reported_focus_share_bps,
                process_confidence_bps,
                guard.schema_active,
                guard.process_model_active,
                guard.broadcast_active,
                guard.metacognition_active,
            )
        };

        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(record_digest);
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        guard.last_derived_noise_level = Some(effective_noise);
        let tau_label = "DERIVADO".to_string();
        guard.last_tau_label = Some(tau_label.clone());

        let obs = AcalRouteObservation {
            route: route.to_string(),
            step_index: guard.step_index,
            monitored_evaluations: guard.monitored_evaluations,
            record_digest,
            effective_noise,
            calibrated_confidence_bps,
            broadcast_attended,
            actual_focus_share_bps,
            reported_focus_share_bps,
            process_confidence_bps,
            schema_active,
            process_model_active,
            broadcast_active,
            metacognition_active,
            tau_label,
            monitoring_authority: "observational_only".into(),
        };
        guard.last_route_observation = Some(obs.clone());
        obs
    }

    /// Retorna um snapshot observacional consistente do estado atual do serviço.
    pub fn snapshot(&self) -> AcalMonitorSnapshot {
        let guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        let (schema_active, process_model_active, broadcast_active, metacognition_active) = {
            let ast = guard.gate.attention_schema_status();
            let gwt = guard.gate.attended_status();
            (
                ast.attention_schema_active,
                ast.process_self_model_active,
                gwt.broadcast_active,
                gwt.metacognition_active,
            )
        };
        #[cfg(not(feature = "cognition-full"))]
        let (schema_active, process_model_active, broadcast_active, metacognition_active) = (
            guard.schema_active,
            guard.process_model_active,
            guard.broadcast_active,
            guard.metacognition_active,
        );

        AcalMonitorSnapshot {
            step_index: guard.step_index,
            previous_focus: guard.previous_focus.map(|d| d.to_hex()),
            monitored_evaluations: guard.monitored_evaluations,
            last_report: guard.last_report.clone(),
            last_derived_noise_level: guard.last_derived_noise_level,
            last_tau_label: guard.last_tau_label.clone(),
            last_route_observation: guard.last_route_observation.clone(),
            schema_active,
            process_model_active,
            broadcast_active,
            metacognition_active,
            monitoring_authority: "observational_only".into(),
        }
    }

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    pub fn lesion_metacognition(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_metacognition().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.metacognition_active;
            guard.metacognition_active = false;
            prev
        }
    }

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    pub fn lesion_broadcast(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_broadcast().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.broadcast_active;
            guard.broadcast_active = false;
            prev
        }
    }

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    pub fn lesion_attention_schema(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_attention_schema().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.schema_active;
            guard.schema_active = false;
            prev
        }
    }

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    pub fn lesion_process_self_model(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_process_self_model().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.process_model_active;
            guard.process_model_active = false;
            prev
        }
    }
}

impl AcalMonitor for AcalMonitorService {
    fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        AcalMonitorService::ingest_acal_telemetry(self, telemetry)
    }

    fn observe_cognitive_route_step(
        &self,
        route: &str,
        record_digest: Digest32,
        confidence_bps: Option<u16>,
    ) -> AcalRouteObservation {
        AcalMonitorService::observe_cognitive_route_step(self, route, record_digest, confidence_bps)
    }

    fn snapshot(&self) -> AcalMonitorSnapshot {
        AcalMonitorService::snapshot(self)
    }

    fn lesion_metacognition(&self) -> bool {
        AcalMonitorService::lesion_metacognition(self)
    }

    fn lesion_broadcast(&self) -> bool {
        AcalMonitorService::lesion_broadcast(self)
    }

    fn lesion_attention_schema(&self) -> bool {
        AcalMonitorService::lesion_attention_schema(self)
    }

    fn lesion_process_self_model(&self) -> bool {
        AcalMonitorService::lesion_process_self_model(self)
    }
}
