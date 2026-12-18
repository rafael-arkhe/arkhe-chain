//! Serviço observacional dedicado para o ciclo de vida ACAL (`AcalMonitorService`).
//!
//! Encapsula o estado atencional e metacognitivo (`MetacognitiveGate`, `step_index`,
//! `previous_focus` e último relatório ingerido) sob um `RwLock` separado de um
//! snapshot imutável publicado (`RwLock<Arc<AcalMonitorSnapshot>>`), operando em modo
//! estritamente observacional e fail-closed sem qualquer autoridade de execução ou
//! autorização fora de `ContainmentGate`.

use std::sync::{Arc, RwLock};
use std::time::Instant;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::TelemetryInput;
use arkhe_cognition_bridge::{
    AcalBridgeIngestReport, AcalSchemaError, AcalTelemetryIpc, CognitiveProposal,
};
#[cfg(feature = "cognition-full")]
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_observability::{
    record_acal_ablation_state, record_acal_schema_rejection, record_acal_snapshot,
    AcalAblationModule, AcalMetricSnapshot, AcalSchemaRejectionReason, AcalTauDecisionStatus,
};
use serde::{Deserialize, Serialize};

/// Identificador canônico de serviço usado nas séries temporais `arkhe_acal_*`.
pub const ACAL_RUNTIME_SERVICE_NAME: &str = "arkhe-runtime";

/// Classifica um erro `AcalSchemaError` em um rótulo `reason` de cardinalidade fixa.
pub fn classify_acal_schema_error(err: &AcalSchemaError) -> AcalSchemaRejectionReason {
    match err {
        AcalSchemaError::InvalidSchemaVersion { .. } => {
            AcalSchemaRejectionReason::InvalidSchemaVersion
        }
        AcalSchemaError::InvalidProvenanceTau { .. } => {
            AcalSchemaRejectionReason::InvalidProvenanceTau
        }
        AcalSchemaError::MalformedField(_) => AcalSchemaRejectionReason::MalformedField,
    }
}

#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{AttentionSchemaSelfModel, BroadcastToMetacognition, MetacognitiveGate};

#[cfg(feature = "cognition-full")]
use crate::cognition_bridge::{
    ingest_acal_into_gate, observe_proposal_with_acal, AcalMonitoringObservation,
};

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

/// Orçamento explícito de latência (`p95`/`p99`), taxa de rejeição fail-closed
/// e integridade contra ablação inesperada para o monitoramento ACAL sob carga
/// concorrente real do runtime Tokio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalLatencyBudget {
    /// Limite máximo aceitável para o percentil `p95` de leitura de `snapshot()` em microssegundos.
    pub max_snapshot_p95_us: u64,
    /// Limite máximo aceitável para o percentil `p99` de leitura de `snapshot()` em microssegundos.
    pub max_snapshot_p99_us: u64,
    /// Limite máximo aceitável para o percentil `p95` de observação/ingestão em microssegundos.
    pub max_observe_p95_us: u64,
    /// Limite máximo aceitável para o percentil `p99` de observação/ingestão em microssegundos.
    pub max_observe_p99_us: u64,
    /// Taxa mínima obrigatória (em basis points, `0..=10_000`) de rejeição fail-closed
    /// para envelopes ACAL inválidos (`10_000` = 100%).
    pub min_fail_closed_rejection_rate_bps: u16,
    /// Taxa máxima aceitável (em basis points, `0..=10_000`) de ablações/lesões inesperadas
    /// observadas em leituras nominais (`0` = nenhuma ablação espontânea).
    pub max_unexpected_ablation_rate_bps: u16,
}

impl Default for AcalLatencyBudget {
    fn default() -> Self {
        Self {
            max_snapshot_p95_us: 2_000,
            max_snapshot_p99_us: 10_000,
            max_observe_p95_us: 25_000,
            max_observe_p99_us: 100_000,
            min_fail_closed_rejection_rate_bps: 10_000,
            max_unexpected_ablation_rate_bps: 0,
        }
    }
}

/// Resumo determinístico de percentis (`p50`/`p95`/`p99`) de latência em microssegundos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalLatencyPercentiles {
    /// Quantidade de amostras medidas.
    pub sample_count: usize,
    /// Mediana (`p50`) em microssegundos.
    pub p50_us: u64,
    /// Percentil `p95` em microssegundos.
    pub p95_us: u64,
    /// Percentil `p99` em microssegundos.
    pub p99_us: u64,
}

impl AcalLatencyPercentiles {
    /// Calcula os percentis `p50`/`p95`/`p99` por rank mais próximo a partir de amostras em microssegundos.
    /// Retorna `None` quando o conjunto de amostras está vazio (fail-closed).
    pub fn from_samples_us(samples_us: &[u64]) -> Option<Self> {
        if samples_us.is_empty() {
            return None;
        }
        let mut sorted = samples_us.to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        let at_percentile = |pct: usize| -> u64 {
            let idx = (n.saturating_mul(pct))
                .div_ceil(100)
                .saturating_sub(1)
                .min(n - 1);
            sorted[idx]
        };
        Some(Self {
            sample_count: n,
            p50_us: at_percentile(50),
            p95_us: at_percentile(95),
            p99_us: at_percentile(99),
        })
    }
}

impl AcalLatencyBudget {
    /// Valida em modo fail-closed se as latências medidas (`snapshot` e `observe`) e
    /// as taxas de rejeição/ablação sob carga concorrente respeitam o orçamento definido.
    pub fn validate_under_load(
        &self,
        snapshot_latency: &AcalLatencyPercentiles,
        observe_latency: &AcalLatencyPercentiles,
        fail_closed_rejection_rate_bps: u16,
        unexpected_ablation_rate_bps: u16,
    ) -> Result<(), String> {
        if snapshot_latency.sample_count == 0 {
            return Err("amostras de latência de snapshot vazias (fail-closed)".into());
        }
        if observe_latency.sample_count == 0 {
            return Err("amostras de latência de observação vazias (fail-closed)".into());
        }
        if fail_closed_rejection_rate_bps > 10_000 || unexpected_ablation_rate_bps > 10_000 {
            return Err("taxa em basis points fora do intervalo válido 0..=10_000".into());
        }
        if snapshot_latency.p95_us > self.max_snapshot_p95_us {
            return Err(format!(
                "snapshot p95 ({}us) excedeu o orçamento ({}us)",
                snapshot_latency.p95_us, self.max_snapshot_p95_us
            ));
        }
        if snapshot_latency.p99_us > self.max_snapshot_p99_us {
            return Err(format!(
                "snapshot p99 ({}us) excedeu o orçamento ({}us)",
                snapshot_latency.p99_us, self.max_snapshot_p99_us
            ));
        }
        if observe_latency.p95_us > self.max_observe_p95_us {
            return Err(format!(
                "observe p95 ({}us) excedeu o orçamento ({}us)",
                observe_latency.p95_us, self.max_observe_p95_us
            ));
        }
        if observe_latency.p99_us > self.max_observe_p99_us {
            return Err(format!(
                "observe p99 ({}us) excedeu o orçamento ({}us)",
                observe_latency.p99_us, self.max_observe_p99_us
            ));
        }
        if fail_closed_rejection_rate_bps < self.min_fail_closed_rejection_rate_bps {
            return Err(format!(
                "taxa de rejeição fail-closed ({} bps) abaixo do mínimo exigido ({} bps)",
                fail_closed_rejection_rate_bps, self.min_fail_closed_rejection_rate_bps
            ));
        }
        if unexpected_ablation_rate_bps > self.max_unexpected_ablation_rate_bps {
            return Err(format!(
                "taxa de ablação inesperada ({} bps) excedeu o máximo permitido ({} bps)",
                unexpected_ablation_rate_bps, self.max_unexpected_ablation_rate_bps
            ));
        }
        Ok(())
    }
}

/// Contrato observacional ablatável para o serviço de monitoramento ACAL.
///
/// Expõe os quatro hooks explícitos de lesão (`lesion_metacognition`,
/// `lesion_broadcast`, `lesion_attention_schema` e `lesion_process_self_model`),
/// ingestão fail-closed de envelopes `acal-ipc/v2`, leitura de snapshot sem
/// bloqueio de escrita (`snapshot` / `snapshot_shared`) e orçamento explícito
/// de latência (`AcalLatencyBudget`).
pub trait AcalMonitor: Send + Sync {
    /// Valida e ingere telemetria ACAL (`acal-ipc/v2`) em modo fail-closed.
    /// Em caso de erro, nenhum estado interno pode ser mutado.
    fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError>;

    /// Lê o snapshot observacional corrente do monitor ACAL sem exigir bloqueio
    /// exclusivo de escrita sobre o estado de observação.
    fn snapshot(&self) -> AcalMonitorSnapshot;

    /// Lê uma referência compartilhada (`Arc`) ao snapshot observacional publicado
    /// sem bloquear escritores concorrentes em `observe_proposal` ou `ingest_acal_telemetry`.
    fn snapshot_shared(&self) -> Arc<AcalMonitorSnapshot> {
        Arc::new(self.snapshot())
    }

    /// Retorna o orçamento explícito de latência (`p95`/`p99`) e rejeição fail-closed
    /// aplicável a este porto de monitoramento ACAL.
    fn latency_budget(&self) -> AcalLatencyBudget {
        AcalLatencyBudget::default()
    }

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    fn lesion_metacognition(&self) -> bool;

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    fn lesion_broadcast(&self) -> bool;

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    fn lesion_attention_schema(&self) -> bool;

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    fn lesion_process_self_model(&self) -> bool;
}

/// Alias explícito de porta para o contrato observacional [`AcalMonitor`].
pub use AcalMonitor as AcalMonitorPort;

/// Estado interno mutável protegido por `RwLock` no `AcalMonitorService`.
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

fn build_snapshot(state: &AcalMonitorState) -> AcalMonitorSnapshot {
    #[cfg(feature = "cognition-full")]
    let (schema_active, process_model_active, broadcast_active, metacognition_active) = {
        let ast = state.gate.attention_schema_status();
        let gwt = state.gate.attended_status();
        (
            ast.attention_schema_active,
            ast.process_self_model_active,
            gwt.broadcast_active,
            gwt.metacognition_active,
        )
    };
    #[cfg(not(feature = "cognition-full"))]
    let (schema_active, process_model_active, broadcast_active, metacognition_active) = (
        state.schema_active,
        state.process_model_active,
        state.broadcast_active,
        state.metacognition_active,
    );

    AcalMonitorSnapshot {
        step_index: state.step_index,
        previous_focus: state.previous_focus.map(|d| d.to_hex()),
        monitored_evaluations: state.monitored_evaluations,
        last_report: state.last_report.clone(),
        last_derived_noise_level: state.last_derived_noise_level,
        last_tau_label: state.last_tau_label.clone(),
        schema_active,
        process_model_active,
        broadcast_active,
        metacognition_active,
        monitoring_authority: "observational_only".into(),
    }
}

/// Serviço thread-safe responsável por manter o estado observacional ACAL entre
/// requisições HTTP e avaliações assíncronas do runtime.
///
/// Separa o estado mutável (`state: RwLock<AcalMonitorState>`) do snapshot publicado
/// (`published_snapshot: RwLock<Arc<AcalMonitorSnapshot>>`) para que leituras em
/// `snapshot()` / `snapshot_shared()` não bloqueiem `observe_proposal` nem
/// `ingest_acal_telemetry` durante o processamento cognitivo.
#[derive(Debug)]
pub struct AcalMonitorService {
    pub(crate) state: RwLock<AcalMonitorState>,
    published_snapshot: RwLock<Arc<AcalMonitorSnapshot>>,
    started_at: Instant,
}

impl Default for AcalMonitorService {
    fn default() -> Self {
        let initial_state = AcalMonitorState::default();
        let initial_snapshot = Arc::new(build_snapshot(&initial_state));
        Self {
            state: RwLock::new(initial_state),
            published_snapshot: RwLock::new(initial_snapshot),
            started_at: Instant::now(),
        }
    }
}

impl AcalMonitorService {
    /// Cria uma nova instância limpa do serviço de monitoramento ACAL.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publica um novo snapshot imutável após mutação consistente de `state`.
    /// Ordem estrita de locks: `state` (write) -> `published_snapshot` (write), sem deadlock.
    fn publish_snapshot(&self, state: &AcalMonitorState) {
        let next = Arc::new(build_snapshot(state));
        let mut slot = self
            .published_snapshot
            .write()
            .unwrap_or_else(|err| err.into_inner());
        *slot = next;
    }

    /// Tempo monotônico decorrido em milissegundos desde a criação do serviço.
    pub fn monotonic_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Publica o estado atual das quatro flags de ablação em `arkhe_acal_ablation_module_active`.
    pub fn sync_ablation_metrics(&self) {
        let snap = self.snapshot_shared();
        record_acal_ablation_state(
            ACAL_RUNTIME_SERVICE_NAME,
            AcalAblationModule::AttentionSchema,
            snap.schema_active,
        );
        record_acal_ablation_state(
            ACAL_RUNTIME_SERVICE_NAME,
            AcalAblationModule::ProcessSelfModel,
            snap.process_model_active,
        );
        record_acal_ablation_state(
            ACAL_RUNTIME_SERVICE_NAME,
            AcalAblationModule::Broadcast,
            snap.broadcast_active,
        );
        record_acal_ablation_state(
            ACAL_RUNTIME_SERVICE_NAME,
            AcalAblationModule::Metacognition,
            snap.metacognition_active,
        );
    }

    /// Registra uma rejeição fail-closed `ACAL_SCHEMA_INVALID` na métrica canônica e em log estruturado.
    pub fn record_schema_rejection(&self, err: &AcalSchemaError) {
        let reason = classify_acal_schema_error(err);
        record_acal_schema_rejection(ACAL_RUNTIME_SERVICE_NAME, reason);
        tracing::warn!(
            service = ACAL_RUNTIME_SERVICE_NAME,
            error_code = "ACAL_SCHEMA_INVALID",
            rejection_reason = reason.as_str(),
            monotonic_ms = self.monotonic_ms(),
            error = %err,
            "fail-closed: envelope ACAL rejeitado durante validação ou avaliação cognitiva"
        );
    }

    fn emit_evaluation_telemetry(
        &self,
        step_index: u64,
        metric_snapshot: &AcalMetricSnapshot,
        report_present: bool,
    ) {
        record_acal_snapshot(ACAL_RUNTIME_SERVICE_NAME, metric_snapshot);
        let tau_status = metric_snapshot
            .tau_status
            .map_or("UNKNOWN", AcalTauDecisionStatus::as_str);
        tracing::info!(
            service = ACAL_RUNTIME_SERVICE_NAME,
            acal_step_index = step_index,
            acal_tau_status = tau_status,
            acal_calibration_error = metric_snapshot.calibration_error,
            acal_metacognitive_noise = metric_snapshot.metacognitive_noise,
            acal_schema_active = metric_snapshot.schema_active,
            acal_process_model_active = metric_snapshot.process_model_active,
            acal_broadcast_active = metric_snapshot.broadcast_active,
            acal_metacognition_active = metric_snapshot.metacognition_active,
            acal_report_present = report_present,
            monotonic_ms = self.monotonic_ms(),
            "avaliação observacional ACAL registrada em métricas canônicas sem alterar ContainmentGate"
        );
    }

    /// Valida e ingere um envelope `acal-ipc/v2` em modo fail-closed.
    ///
    /// Qualquer violação de versão (`acal-ipc/v1`), proveniência ou rótulo `τ`
    /// é rejeitada antes de adquirir qualquer lock ou mutar o estado interno.
    pub fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        // Validação fail-closed antes de qualquer aquisição de lock ou mutação de estado.
        if let Err(err) = telemetry.validate() {
            self.record_schema_rejection(&err);
            return Err(err);
        }

        let (report, step_index, metric_snapshot) = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
            #[cfg(feature = "cognition-full")]
            let report = match ingest_acal_into_gate(&mut guard.gate, telemetry) {
                Ok(report) => report,
                Err(err) => {
                    drop(guard);
                    self.record_schema_rejection(&err);
                    return Err(err);
                }
            };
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
            let step_index = guard.step_index;
            guard.previous_focus = Some(focus_digest);
            guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
            guard.last_report = Some(report.clone());
            self.publish_snapshot(&guard);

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

            let calibration_error = f64::from(
                report
                    .actual_focus_share_bps
                    .abs_diff(report.reported_focus_share_bps),
            ) / 10_000.0;
            let metric_snapshot = AcalMetricSnapshot {
                calibration_error,
                metacognitive_noise: report.effective_noise,
                schema_active,
                process_model_active,
                broadcast_active,
                metacognition_active,
                tau_status: Some(AcalTauDecisionStatus::from_label(
                    report.tau_status.as_str(),
                )),
            };
            (report, step_index, metric_snapshot)
        };

        self.emit_evaluation_telemetry(step_index, &metric_snapshot, true);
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

        let (acal_report, monitoring, step_index, metric_snapshot) = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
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
            let next_step_index = guard.step_index;
            guard.previous_focus = Some(next_focus);
            guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
            guard.last_derived_noise_level = Some(monitoring.derived_noise_level);
            guard.last_tau_label = Some(monitoring.tau_label.clone());
            if let Some(ref report) = acal_report {
                guard.last_report = Some(report.clone());
            }
            self.publish_snapshot(&guard);

            let ast = guard.gate.attention_schema_status();
            let gwt = guard.gate.attended_status();
            let calibration_error = if let Some(ref report) = acal_report {
                f64::from(
                    report
                        .actual_focus_share_bps
                        .abs_diff(report.reported_focus_share_bps),
                ) / 10_000.0
            } else if proposal.prediction_error.is_finite() {
                proposal.prediction_error.clamp(0.0, 1.0)
            } else {
                1.0
            };
            let metacognitive_noise = acal_report
                .as_ref()
                .map_or(monitoring.derived_noise_level, |r| r.effective_noise);
            let tau_label = acal_report
                .as_ref()
                .map_or(monitoring.tau_label.as_str(), |r| r.tau_status.as_str());
            let metric_snapshot = AcalMetricSnapshot {
                calibration_error,
                metacognitive_noise,
                schema_active: ast.attention_schema_active,
                process_model_active: ast.process_self_model_active,
                broadcast_active: gwt.broadcast_active,
                metacognition_active: gwt.metacognition_active,
                tau_status: Some(AcalTauDecisionStatus::from_label(tau_label)),
            };
            (acal_report, monitoring, next_step_index, metric_snapshot)
        };

        self.emit_evaluation_telemetry(step_index, &metric_snapshot, acal_report.is_some());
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
        let (step_index, metric_snapshot) = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
            guard.step_index = guard.step_index.saturating_add(1);
            guard.previous_focus = Some(Digest32(proposal.proposal_digest.0));
            guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
            self.publish_snapshot(&guard);
            let calibration_error = if proposal.prediction_error.is_finite() {
                proposal.prediction_error.clamp(0.0, 1.0)
            } else {
                1.0
            };
            let metric_snapshot = AcalMetricSnapshot {
                calibration_error,
                metacognitive_noise: 0.0,
                schema_active: guard.schema_active,
                process_model_active: guard.process_model_active,
                broadcast_active: guard.broadcast_active,
                metacognition_active: guard.metacognition_active,
                tau_status: Some(AcalTauDecisionStatus::Derivado),
            };
            (guard.step_index, metric_snapshot)
        };
        self.emit_evaluation_telemetry(step_index, &metric_snapshot, false);
        Ok(None)
    }

    /// Retorna um snapshot observacional consistente do estado atual do serviço
    /// sem adquirir lock exclusivo sobre `state`.
    pub fn snapshot(&self) -> AcalMonitorSnapshot {
        (*self.snapshot_shared()).clone()
    }

    /// Retorna uma referência compartilhada (`Arc`) ao snapshot observacional publicado
    /// via lock compartilhado de leitura (`RwLock::read`), sem bloquear `observe_proposal`
    /// nem `ingest_acal_telemetry`.
    pub fn snapshot_shared(&self) -> Arc<AcalMonitorSnapshot> {
        let guard = self
            .published_snapshot
            .read()
            .unwrap_or_else(|err| err.into_inner());
        Arc::clone(&guard)
    }

    /// Retorna o orçamento explícito de latência (`p95`/`p99`) e rejeição fail-closed.
    pub fn latency_budget(&self) -> AcalLatencyBudget {
        AcalLatencyBudget::default()
    }

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    pub fn lesion_metacognition(&self) -> bool {
        let changed = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
            #[cfg(feature = "cognition-full")]
            let applied = guard.gate.lesion_metacognition().applied;
            #[cfg(not(feature = "cognition-full"))]
            let applied = {
                let prev = guard.metacognition_active;
                guard.metacognition_active = false;
                prev
            };
            self.publish_snapshot(&guard);
            applied
        };
        self.emit_ablation_lesion(AcalAblationModule::Metacognition, changed);
        changed
    }

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    pub fn lesion_broadcast(&self) -> bool {
        let changed = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
            #[cfg(feature = "cognition-full")]
            let applied = guard.gate.lesion_broadcast().applied;
            #[cfg(not(feature = "cognition-full"))]
            let applied = {
                let prev = guard.broadcast_active;
                guard.broadcast_active = false;
                prev
            };
            self.publish_snapshot(&guard);
            applied
        };
        self.emit_ablation_lesion(AcalAblationModule::Broadcast, changed);
        changed
    }

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    pub fn lesion_attention_schema(&self) -> bool {
        let changed = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
            #[cfg(feature = "cognition-full")]
            let applied = guard.gate.lesion_attention_schema().applied;
            #[cfg(not(feature = "cognition-full"))]
            let applied = {
                let prev = guard.schema_active;
                guard.schema_active = false;
                prev
            };
            self.publish_snapshot(&guard);
            applied
        };
        self.emit_ablation_lesion(AcalAblationModule::AttentionSchema, changed);
        changed
    }

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    pub fn lesion_process_self_model(&self) -> bool {
        let changed = {
            let mut guard = self.state.write().unwrap_or_else(|err| err.into_inner());
            #[cfg(feature = "cognition-full")]
            let applied = guard.gate.lesion_process_self_model().applied;
            #[cfg(not(feature = "cognition-full"))]
            let applied = {
                let prev = guard.process_model_active;
                guard.process_model_active = false;
                prev
            };
            self.publish_snapshot(&guard);
            applied
        };
        self.emit_ablation_lesion(AcalAblationModule::ProcessSelfModel, changed);
        changed
    }

    fn emit_ablation_lesion(&self, module: AcalAblationModule, changed: bool) {
        record_acal_ablation_state(ACAL_RUNTIME_SERVICE_NAME, module, false);
        tracing::warn!(
            service = ACAL_RUNTIME_SERVICE_NAME,
            acal_module = module.as_str(),
            active = false,
            changed,
            monotonic_ms = self.monotonic_ms(),
            "módulo cognitivo ACAL lesionado/desativado no monitor observacional"
        );
    }
}

impl AcalMonitor for AcalMonitorService {
    fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        AcalMonitorService::ingest_acal_telemetry(self, telemetry)
    }

    fn snapshot(&self) -> AcalMonitorSnapshot {
        AcalMonitorService::snapshot(self)
    }

    fn snapshot_shared(&self) -> Arc<AcalMonitorSnapshot> {
        AcalMonitorService::snapshot_shared(self)
    }

    fn latency_budget(&self) -> AcalLatencyBudget {
        AcalMonitorService::latency_budget(self)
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
