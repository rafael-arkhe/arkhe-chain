//! Serviço observacional dedicado para o ciclo de vida ACAL (`AcalMonitorService`).
//!
//! Encapsula o estado atencional e metacognitivo (`MetacognitiveGate`, `step_index`,
//! `previous_focus` e último relatório ingerido) sob um `RwLock` separado de um
//! snapshot imutável publicado (`RwLock<Arc<AcalMonitorSnapshot>>`), operando em modo
//! estritamente observacional e fail-closed sem qualquer autoridade de execução ou
//! autorização fora de `ContainmentGate`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::TelemetryInput;
use arkhe_cognition_bridge::{
    AcalBridgeIngestReport, AcalProvenance, AcalSchemaError, AcalTauLabel, AcalTelemetryIpc,
    CognitiveProposal, ContextPolicy,
};
#[cfg(feature = "cognition-full")]
use arkhe_cognition_sdk::Digest32 as CognitionDigest32;
#[cfg(feature = "cognition-full")]
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_federation_proto::{validate_acal_tau_discipline, AcalEpistemicAttestation};
use arkhe_observability::{
    record_acal_ablation_state, record_acal_ood_distance, record_acal_ood_hold,
    record_acal_schema_rejection, record_acal_snapshot, record_acal_tau_decision,
    AcalAblationModule, AcalMetricSnapshot, AcalSchemaRejectionReason, AcalTauDecisionStatus,
    ACAL_OOD_DISTANCE_METRIC, ACAL_OOD_HOLD_TOTAL_METRIC,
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
        AcalSchemaError::InvalidAttestationSignature(_)
        | AcalSchemaError::ReplayDetected { .. }
        | AcalSchemaError::LesionNotApplied { .. }
        | AcalSchemaError::UngroundedSelfReport(_) => AcalSchemaRejectionReason::Other,
    }
}

#[cfg(feature = "cognition-full")]
pub use arkhe_metacognition::MIN_BASELINE_SEEDS;

#[cfg(not(feature = "cognition-full"))]
/// Número mínimo obrigatório de seeds independentes para contraste de ablação ACAL.
pub const MIN_BASELINE_SEEDS: usize = 20;

#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{
    AttentionProcessObservation, AttentionSchemaSelfModel, BroadcastEvent,
    BroadcastToMetacognition, CompetingSignal, ControlTransition, FalsificationCriteria,
    MetacognitiveGate, NoiseThresholdBaselineReport, TauEpistemicStatus,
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

/// Identificador de serviço usado nas séries Prometheus `arkhe_acal_*`.
pub const ACAL_SERVICE_LABEL: &str = "arkhe-runtime";

/// Contador Prometheus de envelopes ACAL rejeitados em modo fail-closed (`ACAL_SCHEMA_INVALID`).
pub const METRIC_ACAL_SCHEMA_INVALID_TOTAL: &str = "arkhe_acal_schema_invalid_total";
/// Contador Prometheus de avaliações observacionais ACAL concluídas, rotulado por `tau_status`.
pub const METRIC_ACAL_EVALUATIONS_TOTAL: &str = "arkhe_acal_evaluations_total";
/// Contador Prometheus de lesões/ablações aplicadas a módulos ACAL.
pub const METRIC_ACAL_LESIONS_TOTAL: &str = "arkhe_acal_lesions_total";
/// Gauge Prometheus (`1` = ativo, `0` = lesionado/ablado) para cada flag de ablação ACAL.
pub const METRIC_ACAL_ABLATION_FLAG: &str = "arkhe_acal_ablation_flag";
/// Gauge Prometheus (`1` = rótulo `τ` corrente, `0` = inativo) para disciplina epistemológica `τ`.
pub const METRIC_ACAL_TAU_STATUS: &str = "arkhe_acal_tau_status";
/// Histograma Prometheus do erro absoluto de calibração de foco (`|actual - reported|` em bps).
pub const METRIC_ACAL_CALIBRATION_ERROR_BPS: &str = "arkhe_acal_calibration_error_bps";
/// Histograma Prometheus do nível de ruído derivado/efetivo observado no monitor ACAL.
pub const METRIC_ACAL_DERIVED_NOISE: &str = "arkhe_acal_derived_noise";
/// Gauge Prometheus da confiança processual reportada em bps (`0` quando ausente/lesionada).
pub const METRIC_ACAL_PROCESS_CONFIDENCE_BPS: &str = "arkhe_acal_process_confidence_bps";
/// Gauge Prometheus do índice sequencial de passos observados pelo `AcalMonitorService`.
pub const METRIC_ACAL_STEP_INDEX: &str = "arkhe_acal_step_index";

/// Rótulo Prometheus de serviço.
pub const LABEL_SERVICE: &str = "service";
/// Rótulo Prometheus do código de erro HTTP/ACAL (`ACAL_SCHEMA_INVALID`).
pub const LABEL_ERROR_CODE: &str = "error_code";
/// Rótulo Prometheus de baixa cardinalidade para a causa de rejeição de esquema.
pub const LABEL_REASON: &str = "reason";
/// Rótulo Prometheus do módulo ablatável ACAL.
pub const LABEL_MODULE: &str = "module";
/// Rótulo Prometheus do status epistemológico `τ`.
pub const LABEL_TAU_STATUS: &str = "tau_status";

/// Valor do rótulo `error_code` para rejeições de esquema ACAL.
pub const ERROR_CODE_ACAL_SCHEMA_INVALID: &str = "ACAL_SCHEMA_INVALID";

/// Rótulo do módulo ablatável Attention Schema (AST).
pub const MODULE_SCHEMA_ACTIVE: &str = "schema_active";
/// Rótulo do módulo ablatável Self-Model de Processos.
pub const MODULE_PROCESS_MODEL_ACTIVE: &str = "process_model_active";
/// Rótulo do módulo ablatável de broadcast global (GWT).
pub const MODULE_BROADCAST_ACTIVE: &str = "broadcast_active";
/// Rótulo do módulo ablatável de metacognição (HOT).
pub const MODULE_METACOGNITION_ACTIVE: &str = "metacognition_active";

const CANONICAL_TAU_LABELS: &[&str] = &[
    "HIPÓTESE",
    "DERIVADO",
    "CONFIRMADO",
    "REPORTADO",
    "NÃO ENCONTRADO",
    "HOLD",
];

/// Normaliza qualquer rótulo `τ` para o conjunto canônico de baixa cardinalidade.
pub fn normalize_tau_status_label(raw: &str) -> &'static str {
    match raw.trim() {
        "HIPÓTESE" | "HIPOTESE" => "HIPÓTESE",
        "DERIVADO" => "DERIVADO",
        "CONFIRMADO" => "CONFIRMADO",
        "REPORTADO" => "REPORTADO",
        "NÃO ENCONTRADO" | "NAO_ENCONTRADO" => "NÃO ENCONTRADO",
        "HOLD" => "HOLD",
        _ => "DESCONHECIDO",
    }
}

/// Mapeia `AcalSchemaError` para um rótulo `reason` de baixa cardinalidade.
pub fn schema_error_reason_label(err: &AcalSchemaError) -> &'static str {
    match err {
        AcalSchemaError::InvalidSchemaVersion { .. } => "invalid_schema_version",
        AcalSchemaError::InvalidProvenanceTau { .. } => "invalid_provenance_tau",
        AcalSchemaError::UngroundedSelfReport(_) => "ungrounded_self_report",
        AcalSchemaError::MalformedField(_) => "malformed_field",
        AcalSchemaError::LesionNotApplied { .. } => "lesion_not_applied",
        AcalSchemaError::InvalidAttestationSignature(_) => "invalid_attestation_signature",
        AcalSchemaError::ReplayDetected { .. } => "replay_detected",
    }
}

/// Contrato de emissão de telemetria ACAL para métricas Prometheus (`arkhe_acal_*`).
pub trait AcalTelemetryRecorder: Send + Sync {
    /// Registra métricas de avaliação, calibração, ruído, ablação e `tau_status`.
    fn record_telemetry(
        &self,
        snapshot: &AcalMonitorSnapshot,
        report: Option<&AcalBridgeIngestReport>,
        derived_noise_level: Option<f64>,
        tau_label: Option<&str>,
    );

    /// Registra uma rejeição fail-closed `ACAL_SCHEMA_INVALID`.
    fn record_schema_invalid(&self, err: &AcalSchemaError);

    /// Sincroniza os gauges `arkhe_acal_ablation_flag` a partir de um snapshot corrente.
    fn record_ablation_flags(&self, snapshot: &AcalMonitorSnapshot);

    /// Registra o efeito de uma lesão/ablação em um módulo ACAL.
    fn record_lesion(&self, module: &'static str, applied: bool);
}

/// Implementação padrão que emite diretamente para a crate `metrics` no recorder
/// Prometheus compartilhado do `arkhe-runtime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PrometheusAcalTelemetryRecorder;

impl AcalTelemetryRecorder for PrometheusAcalTelemetryRecorder {
    fn record_telemetry(
        &self,
        snapshot: &AcalMonitorSnapshot,
        report: Option<&AcalBridgeIngestReport>,
        derived_noise_level: Option<f64>,
        tau_label: Option<&str>,
    ) {
        let _ = arkhe_observability::prometheus_handle();
        let resolved_tau = tau_label
            .or_else(|| report.map(|r| r.tau_status.as_str()))
            .or(snapshot.last_tau_label.as_deref())
            .map(normalize_tau_status_label)
            .unwrap_or("NÃO ENCONTRADO");

        metrics::counter!(
            METRIC_ACAL_EVALUATIONS_TOTAL,
            LABEL_SERVICE => ACAL_SERVICE_LABEL,
            LABEL_TAU_STATUS => resolved_tau,
        )
        .increment(1);

        for &candidate in CANONICAL_TAU_LABELS {
            let active = if candidate == resolved_tau { 1.0 } else { 0.0 };
            metrics::gauge!(
                METRIC_ACAL_TAU_STATUS,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
                LABEL_TAU_STATUS => candidate,
            )
            .set(active);
        }
        if resolved_tau == "DESCONHECIDO" {
            metrics::gauge!(
                METRIC_ACAL_TAU_STATUS,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
                LABEL_TAU_STATUS => resolved_tau,
            )
            .set(1.0);
        }

        metrics::gauge!(
            METRIC_ACAL_STEP_INDEX,
            LABEL_SERVICE => ACAL_SERVICE_LABEL,
        )
        .set(snapshot.step_index as f64);

        self.record_ablation_flags(snapshot);

        let noise_sample = derived_noise_level
            .or_else(|| report.map(|r| r.effective_noise))
            .or(snapshot.last_derived_noise_level);
        if let Some(noise) = noise_sample {
            if noise.is_finite() {
                metrics::histogram!(
                    METRIC_ACAL_DERIVED_NOISE,
                    LABEL_SERVICE => ACAL_SERVICE_LABEL,
                    LABEL_TAU_STATUS => resolved_tau,
                )
                .record(noise);
            }
        }

        if let Some(report) = report {
            let focus_error_bps = f64::from(
                report
                    .actual_focus_share_bps
                    .abs_diff(report.reported_focus_share_bps),
            );
            metrics::histogram!(
                METRIC_ACAL_CALIBRATION_ERROR_BPS,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
                LABEL_TAU_STATUS => resolved_tau,
            )
            .record(focus_error_bps);

            let process_conf = report.process_confidence_bps.map_or(0.0, f64::from);
            metrics::gauge!(
                METRIC_ACAL_PROCESS_CONFIDENCE_BPS,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
            )
            .set(process_conf);
        }
    }

    fn record_schema_invalid(&self, err: &AcalSchemaError) {
        let _ = arkhe_observability::prometheus_handle();
        let reason = schema_error_reason_label(err);
        metrics::counter!(
            METRIC_ACAL_SCHEMA_INVALID_TOTAL,
            LABEL_SERVICE => ACAL_SERVICE_LABEL,
            LABEL_ERROR_CODE => ERROR_CODE_ACAL_SCHEMA_INVALID,
            LABEL_REASON => reason,
        )
        .increment(1);
    }

    fn record_ablation_flags(&self, snapshot: &AcalMonitorSnapshot) {
        let _ = arkhe_observability::prometheus_handle();
        let flags = [
            (MODULE_SCHEMA_ACTIVE, snapshot.schema_active),
            (MODULE_PROCESS_MODEL_ACTIVE, snapshot.process_model_active),
            (MODULE_BROADCAST_ACTIVE, snapshot.broadcast_active),
            (MODULE_METACOGNITION_ACTIVE, snapshot.metacognition_active),
        ];
        for (module, active) in flags {
            metrics::gauge!(
                METRIC_ACAL_ABLATION_FLAG,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
                LABEL_MODULE => module,
            )
            .set(if active { 1.0 } else { 0.0 });
        }
    }

    fn record_lesion(&self, module: &'static str, applied: bool) {
        let _ = arkhe_observability::prometheus_handle();
        metrics::gauge!(
            METRIC_ACAL_ABLATION_FLAG,
            LABEL_SERVICE => ACAL_SERVICE_LABEL,
            LABEL_MODULE => module,
        )
        .set(0.0);
        if applied {
            metrics::counter!(
                METRIC_ACAL_LESIONS_TOTAL,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
                LABEL_MODULE => module,
            )
            .increment(1);
        }
    }
}

/// Registra métricas Prometheus `arkhe_acal_*` para uma avaliação observacional ACAL.
pub fn record_acal_telemetry(
    snapshot: &AcalMonitorSnapshot,
    report: Option<&AcalBridgeIngestReport>,
    derived_noise_level: Option<f64>,
    tau_label: Option<&str>,
) {
    PrometheusAcalTelemetryRecorder.record_telemetry(
        snapshot,
        report,
        derived_noise_level,
        tau_label,
    );
}

/// Registra uma rejeição fail-closed `ACAL_SCHEMA_INVALID` no contador Prometheus.
pub fn record_acal_schema_invalid(err: &AcalSchemaError) {
    PrometheusAcalTelemetryRecorder.record_schema_invalid(err);
}

/// Sincroniza os gauges Prometheus `arkhe_acal_ablation_flag` a partir de um snapshot.
pub fn record_acal_ablation_flags(snapshot: &AcalMonitorSnapshot) {
    PrometheusAcalTelemetryRecorder.record_ablation_flags(snapshot);
}

/// Registra em Prometheus a aplicação de uma lesão/ablação em um módulo ACAL.
pub fn record_acal_lesion(module: &'static str, applied: bool) {
    PrometheusAcalTelemetryRecorder.record_lesion(module, applied);
}

/// Razão padrão de histerese para saída de `HoldOod` e faixa de advertência (`DriftWarning`).
///
/// Em `HoldOod`, a recuperação autônoma para `Nominal` exige `distance <= threshold * hysteresis_ratio`.
/// Em `Nominal`, valores em `(threshold * hysteresis_ratio, threshold]` entram em `DriftWarning`.
pub const DEFAULT_OOD_HYSTERESIS_RATIO: f64 = 0.85;

/// Limiar padrão de distância distribucional OOD acima do qual [`AcalMonitorService::observe_proposal`]
/// rebaixa automaticamente o regime para [`RegimeShiftState::HoldOod`] e `tau_status = "HOLD"`.
pub const DEFAULT_OOD_THRESHOLD: f64 = 0.50;

/// Calcula a distância distribucional OOD de uma proposta cognitiva em modo fail-closed.
///
/// Retorna `f64::NAN` se qualquer entrada (`prediction_error`, `saturation`, `calibration_error`
/// ou `metacognitive_noise`) for não finita ou negativa, forçando transição imediata para
/// [`RegimeShiftState::HoldOod`] em [`AcalMonitorService::evaluate_ood_regime`].
#[must_use]
pub fn compute_proposal_ood_distance(
    proposal: &CognitiveProposal,
    calibration_error: f64,
    metacognitive_noise: f64,
) -> f64 {
    if !proposal.prediction_error.is_finite()
        || proposal.prediction_error < 0.0
        || !proposal.saturation.is_finite()
        || proposal.saturation < 0.0
        || !calibration_error.is_finite()
        || calibration_error < 0.0
        || !metacognitive_noise.is_finite()
        || metacognitive_noise < 0.0
    {
        return f64::NAN;
    }
    proposal
        .prediction_error
        .max(calibration_error)
        .max(metacognitive_noise)
}

/// Estado estruturado do regime distribucional monitorado pelo `AcalMonitorService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RegimeShiftState {
    /// Operação dentro do envelope nominal de distribuição.
    #[default]
    Nominal,
    /// Aproximação do limiar OOD na banda de advertência/histerese sem disparar `HOLD`.
    DriftWarning,
    /// Regime out-of-distribution (OOD) ou entrada não finita (`NaN`/infinito): rebaixamento fail-closed para `HOLD`.
    HoldOod,
}

impl RegimeShiftState {
    /// Retorna o rótulo canônico de baixa cardinalidade do estado de regime OOD.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::DriftWarning => "drift_warning",
            Self::HoldOod => "hold_ood",
        }
    }
}

/// Telemetria estruturada de mudança de regime OOD com rastreio monotônico de `HOLD`
/// e duração de recuperação autônoma.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegimeShiftTelemetry {
    /// Distância distribucional observada em relação ao envelope de referência.
    pub distribution_distance: f64,
    /// Limiar máximo tolerado antes do rebaixamento automático fail-closed para `HOLD`.
    pub threshold: f64,
    /// Estado corrente da máquina de estados de shift OOD.
    pub state: RegimeShiftState,
    /// Instante monotônico (`monotonic_ms()`) em que `HoldOod` foi acionado, se aplicável.
    pub hold_triggered_at_ms: Option<u64>,
    /// Duração monotônica (em milissegundos) decorrida até a recuperação autônoma abaixo da histerese.
    pub recovery_duration_ms: Option<u64>,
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
    /// Telemetria estruturada de mudança de regime OOD, quando avaliada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regime_shift: Option<RegimeShiftTelemetry>,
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

impl AcalMonitorSnapshot {
    /// Avalia em modo fail-closed se o snapshot ACAL satisfaz integridade estrutural
    /// dos módulos ablatáveis e disciplina epistêmica `τ`.
    ///
    /// Este cheque **não** promove telemetria passiva isolada a evidência operacional
    /// ACAL; toda promoção exige avaliação explícita via [`PreregisteredAblationContrast`]
    /// e [`evaluate_ablation_contrast`].
    pub fn validate_epistemic_health(&self) -> Result<(), String> {
        let mut lesioned = Vec::new();
        if !self.schema_active {
            lesioned.push("attention_schema");
        }
        if !self.process_model_active {
            lesioned.push("process_self_model");
        }
        if !self.broadcast_active {
            lesioned.push("broadcast");
        }
        if !self.metacognition_active {
            lesioned.push("metacognition");
        }
        if !lesioned.is_empty() {
            return Err(format!(
                "FAIL_CLOSED: módulos ACAL lesionados sem autorização explícita de experimento: {}",
                lesioned.join(", ")
            ));
        }

        if self
            .regime_shift
            .as_ref()
            .is_some_and(|shift| shift.state == RegimeShiftState::HoldOod)
        {
            return Err(
                "FAIL_CLOSED: shift OOD ativo (RegimeShiftState::HoldOod) — regime rebaixado para HOLD"
                    .into(),
            );
        }

        if let Some(ref label) = self.last_tau_label {
            let trimmed = label.trim();
            let valid_label = matches!(
                trimmed,
                "CONFIRMADO" | "REPORTADO" | "DERIVADO" | "HIPÓTESE"
            );
            if !valid_label {
                return Err(format!(
                    "FAIL_CLOSED: last_tau_label viola disciplina epistêmica τ: '{label}'"
                ));
            }
            if trimmed == "CONFIRMADO" {
                if let Some(ref report) = self.last_report {
                    report
                        .provenance
                        .validate_tau(AcalTauLabel::Confirmado)
                        .map_err(|err| {
                            format!(
                                "FAIL_CLOSED: last_tau_label CONFIRMADO incompatível com proveniência ACAL: {err}"
                            )
                        })?;
                }
            }
        }

        if let Some(ref report) = self.last_report {
            if report.tau_status == AcalTauLabel::NaoEncontrado {
                return Err(
                    "FAIL_CLOSED: último relatório ACAL possui tau_status NÃO ENCONTRADO".into(),
                );
            }
            report
                .provenance
                .validate_tau(report.tau_status)
                .map_err(|err| {
                    format!("FAIL_CLOSED: relatório ACAL viola disciplina epistêmica τ: {err}")
                })?;
        }

        Ok(())
    }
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
/// ingestão fail-closed de envelopes `acal-ipc/v2`, observação de rotas cognitivas,
/// leitura de snapshot sem bloqueio de escrita (`snapshot` / `snapshot_shared`),
/// verificação de saúde epistêmica (`is_epistemically_healthy`) e orçamento
/// explícito de latência (`AcalLatencyBudget`).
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

    /// Verifica em modo fail-closed se nenhum módulo ablatável foi lesionado sem
    /// autorização explícita de experimento e se a disciplina epistêmica `τ` é válida.
    fn is_epistemically_healthy(&self) -> Result<(), String> {
        self.snapshot_shared().validate_epistemic_health()
    }

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    fn lesion_metacognition(&self) -> bool;

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    fn lesion_broadcast(&self) -> bool;

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    fn lesion_attention_schema(&self) -> bool;

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    fn lesion_process_self_model(&self) -> bool;

    /// Emite a atestação epistêmica ACAL (`AcalEpistemicAttestation`) derivada do estado corrente.
    fn epistemic_attestation(&self) -> AcalEpistemicAttestation {
        let snap = self.snapshot();
        attestation_from_snapshot(&snap)
    }

    /// Valida em modo fail-closed se o estado ACAL corrente autoriza a emissão de `AuthorityToken`.
    ///
    /// Rejeita qualquer módulo ablatável lesionado (`!ablation_integrity_ok`), violação de
    /// disciplina `τ` (`CONFIRMADO` sem `hardware_attested`) ou alegação textual de consciência fenomenal.
    fn verify_authority_eligibility(&self) -> Result<AcalEpistemicAttestation, String> {
        let attestation = self.epistemic_attestation();
        verify_acal_attestation_for_authority(&attestation)?;
        Ok(attestation)
    }

    /// Avalia em modo fail-closed um contraste de ablação multi-seed pré-registrado
    /// antes de promover sinais observacionais como evidência operacional ACAL.
    fn evaluate_ablation_contrast(
        &self,
        contrast: &PreregisteredAblationContrast,
    ) -> AblationContrastVerdict {
        evaluate_ablation_contrast(contrast)
    }
}

/// Contrato de contraste de ablação multi-seed pré-registrado exigido antes de
/// promover qualquer conjunto de sinais do [`AcalMonitorService`] como evidência
/// operacional ACAL.
///
/// Telemetria puramente passiva (sem condição ablatada ou com menos de
/// [`MIN_BASELINE_SEEDS`] seeds pareadas) jamais recebe status validado e é
/// rebaixada em modo fail-closed para `HIPÓTESE` ou `HOLD`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreregisteredAblationContrast {
    /// Identificador não vazio do protocolo de ablação pré-registrado.
    pub protocol_id: String,
    /// Módulo ablatável sob intervenção (ex.: `"metacognition"`, `"attention_schema"`).
    pub ablated_module: String,
    /// Nome do indicador funcional observado (proibido alegar `Φ` ou consciência fenomenal).
    pub metric_name: String,
    /// Número mínimo pré-registrado de seeds independentes (imposto como `>= MIN_BASELINE_SEEDS`).
    pub min_seeds: usize,
    /// Limite superior pré-registrado do p-valor de Welch em `(0.0, 1.0)` (padrão `0.05`).
    pub max_p_value: f64,
    /// Quando `true`, exige também margem estritamente não-sobreposta entre os regimes.
    pub require_non_overlapping_margin: bool,
    /// Amostras coletadas no regime acoplado (nominal) ao longo das seeds pré-registradas.
    pub coupled_samples: Vec<f64>,
    /// Amostras pareadas coletadas no regime ablatado (`lesion_*()` aplicado).
    /// `None` representa telemetria puramente passiva sem controle de ablação.
    pub ablated_samples: Option<Vec<f64>>,
}

impl PreregisteredAblationContrast {
    /// Constrói um registro puramente passivo (sem condição de controle ablatado),
    /// que deve ser rejeitado em modo fail-closed com [`AblationContrastVerdict::NoAblationControl`].
    pub fn passive(
        protocol_id: impl Into<String>,
        metric_name: impl Into<String>,
        coupled_samples: Vec<f64>,
    ) -> Self {
        Self {
            protocol_id: protocol_id.into(),
            ablated_module: String::new(),
            metric_name: metric_name.into(),
            min_seeds: MIN_BASELINE_SEEDS,
            max_p_value: 0.05,
            require_non_overlapping_margin: false,
            coupled_samples,
            ablated_samples: None,
        }
    }

    /// Constrói um contraste pareado pré-registrado comparando regime acoplado vs. ablatado.
    pub fn paired(
        protocol_id: impl Into<String>,
        ablated_module: impl Into<String>,
        metric_name: impl Into<String>,
        coupled_samples: Vec<f64>,
        ablated_samples: Vec<f64>,
    ) -> Self {
        Self {
            protocol_id: protocol_id.into(),
            ablated_module: ablated_module.into(),
            metric_name: metric_name.into(),
            min_seeds: MIN_BASELINE_SEEDS,
            max_p_value: 0.05,
            require_non_overlapping_margin: false,
            coupled_samples,
            ablated_samples: Some(ablated_samples),
        }
    }

    /// Constrói um contraste pré-registrado diretamente a partir de observações
    /// de rota emitidas pelo [`AcalMonitorService`], extraindo o sinal funcional
    /// correspondente ao módulo ablatado (`effective_noise` para metacognição/broadcast;
    /// erro absoluto de calibração de foco para Attention Schema/Self-Model).
    pub fn from_route_observations(
        protocol_id: impl Into<String>,
        ablated_module: impl Into<String>,
        coupled: &[AcalRouteObservation],
        ablated: Option<&[AcalRouteObservation]>,
    ) -> Self {
        let module = ablated_module.into();
        let use_focus_error = matches!(
            module.trim(),
            "attention_schema" | "schema_active" | "process_self_model" | "process_model_active"
        );
        let metric_name = if use_focus_error {
            "focus_calibration_error_bps".to_string()
        } else {
            "effective_noise".to_string()
        };
        let extract = |obs: &AcalRouteObservation| -> f64 {
            if use_focus_error {
                f64::from(
                    obs.actual_focus_share_bps
                        .abs_diff(obs.reported_focus_share_bps),
                )
            } else {
                obs.effective_noise
            }
        };
        Self {
            protocol_id: protocol_id.into(),
            ablated_module: module,
            metric_name,
            min_seeds: MIN_BASELINE_SEEDS,
            max_p_value: 0.05,
            require_non_overlapping_margin: false,
            coupled_samples: coupled.iter().map(extract).collect(),
            ablated_samples: ablated.map(|items| items.iter().map(extract).collect()),
        }
    }
}

/// Veredito fail-closed produzido por [`evaluate_ablation_contrast`] para um
/// [`PreregisteredAblationContrast`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AblationContrastVerdict {
    /// Separação estatística real verificada em `>= MIN_BASELINE_SEEDS` seeds pareadas.
    /// Teto epistêmico estrito: `DERIVADO` (jamais `CONFIRMADO` sem atestação externa de hardware).
    SufficientSeparation {
        /// Quantidade de seeds pareadas avaliadas.
        seed_count: usize,
        /// Média amostral no regime acoplado.
        coupled_mean: f64,
        /// Média amostral no regime ablatado.
        ablated_mean: f64,
        /// Estatística `t` de Welch entre os regimes.
        welch_t_statistic: f64,
        /// Graus de liberdade de Welch–Satterthwaite.
        welch_df: f64,
        /// Cota superior conservadora para o p-valor bilateral de Welch.
        p_value_upper_bound: f64,
        /// Margem não-sobreposta observada entre os regimes.
        non_overlapping_margin: f64,
        /// Rótulo epistêmico `τ` resultante (`"DERIVADO"`).
        tau_label: String,
    },
    /// Quantidade de seeds abaixo de [`MIN_BASELINE_SEEDS`] ou desbalanceada entre regimes.
    InsufficientSeeds {
        /// Amostras observadas no regime acoplado.
        observed_coupled: usize,
        /// Amostras observadas no regime ablatado.
        observed_ablated: usize,
        /// Mínimo obrigatório de seeds exigido (`>= MIN_BASELINE_SEEDS`).
        required: usize,
        /// Rótulo epistêmico rebaixado (`"HOLD"`).
        tau_label: String,
        /// Motivo auditável da rejeição fail-closed.
        reason: String,
    },
    /// Telemetria passiva submetida sem condição de controle ablatado pré-registrada.
    NoAblationControl {
        /// Quantidade de observações passivas submetidas.
        observed_coupled: usize,
        /// Rótulo epistêmico rebaixado (`"HIPÓTESE"`).
        tau_label: String,
        /// Motivo auditável da rejeição fail-closed.
        reason: String,
    },
    /// Condição ablatada presente, porém sem separação estatística significativa ou
    /// com violação de protocolo/disciplina `τ`.
    NoSignificantSeparation {
        /// Quantidade de seeds pareadas avaliadas.
        seed_count: usize,
        /// Média amostral no regime acoplado.
        coupled_mean: f64,
        /// Média amostral no regime ablatado.
        ablated_mean: f64,
        /// Estatística `t` de Welch computada (`0.0` se degenerada).
        welch_t_statistic: f64,
        /// Cota superior conservadora para o p-valor bilateral (`1.0` em falha).
        p_value_upper_bound: f64,
        /// Rótulo epistêmico rebaixado (`"HOLD"`).
        tau_label: String,
        /// Motivo auditável da rejeição fail-closed.
        reason: String,
    },
}

impl AblationContrastVerdict {
    /// Retorna o rótulo epistêmico `τ` associado a este veredito.
    pub fn tau_label(&self) -> &str {
        match self {
            Self::SufficientSeparation { tau_label, .. }
            | Self::InsufficientSeeds { tau_label, .. }
            | Self::NoAblationControl { tau_label, .. }
            | Self::NoSignificantSeparation { tau_label, .. } => tau_label.as_str(),
        }
    }

    /// Indica se o veredito autoriza promoção como evidência operacional ACAL (`DERIVADO`).
    pub fn is_operational_evidence(&self) -> bool {
        matches!(self, Self::SufficientSeparation { .. })
    }

    /// Indica se o veredito foi rejeitado/rebaixado em modo fail-closed.
    pub fn is_rejected_fail_closed(&self) -> bool {
        !self.is_operational_evidence()
    }

    /// Converte o veredito em `Result`, falhando fechado para qualquer variante não validada.
    pub fn as_result(&self) -> Result<&Self, String> {
        match self {
            Self::SufficientSeparation { .. } => Ok(self),
            Self::InsufficientSeeds { reason, .. }
            | Self::NoAblationControl { reason, .. }
            | Self::NoSignificantSeparation { reason, .. } => Err(reason.clone()),
        }
    }
}

fn contains_prohibited_phenomenal_claim(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains('φ')
        || lower.contains("integrated information")
        || lower.contains("phenomenal")
        || lower.contains("fenomenal")
        || lower.contains("qualia")
        || lower.contains("sentience")
        || lower.contains("senciência")
        || lower.contains("senciencia")
        || lower.contains("subjective experience")
        || lower.contains("experiência subjetiva")
        || lower.contains("experiencia subjetiva")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| token == "phi")
}

#[cfg(not(feature = "cognition-full"))]
fn fallback_welch_p_upper_bound(abs_t: f64, welch_df: f64) -> f64 {
    if !abs_t.is_finite() || !welch_df.is_finite() || welch_df < 19.0 {
        return 1.0;
    }
    if abs_t >= 6.0 {
        1e-5
    } else if abs_t >= 3.8834 {
        0.001
    } else if abs_t >= 2.8609 {
        0.01
    } else if abs_t >= 2.0930 {
        0.05 - 1e-6
    } else {
        1.0
    }
}

#[cfg(not(feature = "cognition-full"))]
fn evaluate_welch_without_cognition_full(
    low_samples: &[f64],
    high_samples: &[f64],
    max_p_value: f64,
    require_non_overlapping_margin: bool,
) -> Result<(f64, f64, f64, f64, f64, f64), String> {
    let n = low_samples.len() as f64;
    let low_mean = low_samples.iter().sum::<f64>() / n;
    let high_mean = high_samples.iter().sum::<f64>() / n;
    let low_var = low_samples
        .iter()
        .map(|&v| {
            let d = v - low_mean;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    let high_var = high_samples
        .iter()
        .map(|&v| {
            let d = v - high_mean;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    let var_l_over_n = low_var / n;
    let var_h_over_n = high_var / n;
    let se_diff = (var_l_over_n + var_h_over_n).sqrt();
    if !se_diff.is_finite() || se_diff <= 0.0 {
        return Err("variância degenerada entre os regimes impede teste t de Welch".into());
    }
    let welch_t = (high_mean - low_mean) / se_diff;
    let df_num = (var_l_over_n + var_h_over_n).powi(2);
    let df_den = (var_l_over_n.powi(2) / (n - 1.0)) + (var_h_over_n.powi(2) / (n - 1.0));
    let welch_df = if df_den > 0.0 {
        df_num / df_den
    } else {
        n - 1.0
    };
    let p_upper = if welch_t > 0.0 {
        fallback_welch_p_upper_bound(welch_t, welch_df)
    } else {
        1.0
    };
    let low_max = low_samples
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let high_min = high_samples.iter().copied().fold(f64::INFINITY, f64::min);
    let margin = high_min - low_max;
    if !high_mean.is_finite() || !low_mean.is_finite() || high_mean <= low_mean {
        return Err("ausência de separação direcional entre os regimes".into());
    }
    if !p_upper.is_finite() || p_upper >= max_p_value {
        return Err(format!(
            "separação estatística insuficiente: p_upper={p_upper:.6} >= alpha={max_p_value:.6}"
        ));
    }
    if require_non_overlapping_margin && margin <= 0.0 {
        return Err(format!("margem não-sobreposta violada: margin={margin:.6}"));
    }
    Ok((low_mean, high_mean, welch_t, welch_df, p_upper, margin))
}

/// Avalia em modo fail-closed um contrato [`PreregisteredAblationContrast`] antes de
/// promover sinais do [`AcalMonitorService`] como evidência operacional ACAL.
///
/// Regras da disciplina epistêmica `τ`:
/// - Telemetria passiva sem condição ablatada -> [`AblationContrastVerdict::NoAblationControl`] (`HIPÓTESE`).
/// - Menos de [`MIN_BASELINE_SEEDS`] seeds pareadas -> [`AblationContrastVerdict::InsufficientSeeds`] (`HOLD`).
/// - Ausência de separação estatística real -> [`AblationContrastVerdict::NoSignificantSeparation`] (`HOLD`).
/// - Separação estatística real em `>= MIN_BASELINE_SEEDS` seeds -> [`AblationContrastVerdict::SufficientSeparation`] (`DERIVADO`, jamais `CONFIRMADO`).
pub fn evaluate_ablation_contrast(
    contrast: &PreregisteredAblationContrast,
) -> AblationContrastVerdict {
    if contrast.protocol_id.trim().is_empty() || contrast.metric_name.trim().is_empty() {
        return AblationContrastVerdict::NoSignificantSeparation {
            seed_count: contrast.coupled_samples.len(),
            coupled_mean: 0.0,
            ablated_mean: 0.0,
            welch_t_statistic: 0.0,
            p_value_upper_bound: 1.0,
            tau_label: "HOLD".into(),
            reason: "FAIL_CLOSED: protocol_id e metric_name pré-registrados são obrigatórios"
                .into(),
        };
    }

    if contains_prohibited_phenomenal_claim(&contrast.protocol_id)
        || contains_prohibited_phenomenal_claim(&contrast.ablated_module)
        || contains_prohibited_phenomenal_claim(&contrast.metric_name)
    {
        return AblationContrastVerdict::NoSignificantSeparation {
            seed_count: contrast.coupled_samples.len(),
            coupled_mean: 0.0,
            ablated_mean: 0.0,
            welch_t_statistic: 0.0,
            p_value_upper_bound: 1.0,
            tau_label: "HOLD".into(),
            reason:
                "FAIL_CLOSED: disciplina τ proíbe alegações de Φ ou consciência fenomenal em contratos ACAL"
                    .into(),
        };
    }

    let Some(ablated_samples) = contrast.ablated_samples.as_deref() else {
        return AblationContrastVerdict::NoAblationControl {
            observed_coupled: contrast.coupled_samples.len(),
            tau_label: "HIPÓTESE".into(),
            reason:
                "FAIL_CLOSED: telemetria passiva sem condição de controle ablatado pré-registrada não pode ultrapassar HIPÓTESE"
                    .into(),
        };
    };

    if ablated_samples.is_empty() || contrast.ablated_module.trim().is_empty() {
        return AblationContrastVerdict::NoAblationControl {
            observed_coupled: contrast.coupled_samples.len(),
            tau_label: "HIPÓTESE".into(),
            reason:
                "FAIL_CLOSED: condição de controle ablatado vazia ou módulo ablatado não declarado"
                    .into(),
        };
    }

    let required = contrast.min_seeds.max(MIN_BASELINE_SEEDS);
    let observed_coupled = contrast.coupled_samples.len();
    let observed_ablated = ablated_samples.len();
    if observed_coupled < required
        || observed_ablated < required
        || observed_coupled != observed_ablated
    {
        return AblationContrastVerdict::InsufficientSeeds {
            observed_coupled,
            observed_ablated,
            required,
            tau_label: "HOLD".into(),
            reason: format!(
                "FAIL_CLOSED: seeds insuficientes ou desbalanceadas para contraste pré-registrado (coupled={observed_coupled}, ablated={observed_ablated}, mínimo={required})"
            ),
        };
    }

    if !contrast.max_p_value.is_finite()
        || contrast.max_p_value <= 0.0
        || contrast.max_p_value >= 1.0
    {
        return AblationContrastVerdict::NoSignificantSeparation {
            seed_count: observed_coupled,
            coupled_mean: 0.0,
            ablated_mean: 0.0,
            welch_t_statistic: 0.0,
            p_value_upper_bound: 1.0,
            tau_label: "HOLD".into(),
            reason:
                "FAIL_CLOSED: max_p_value pré-registrado deve estar no intervalo aberto (0.0, 1.0)"
                    .into(),
        };
    }

    if contrast
        .coupled_samples
        .iter()
        .chain(ablated_samples.iter())
        .any(|v| !v.is_finite() || *v < 0.0)
    {
        return AblationContrastVerdict::NoSignificantSeparation {
            seed_count: observed_coupled,
            coupled_mean: 0.0,
            ablated_mean: 0.0,
            welch_t_statistic: 0.0,
            p_value_upper_bound: 1.0,
            tau_label: "HOLD".into(),
            reason: "FAIL_CLOSED: amostras não finitas ou negativas detectadas no contraste ACAL"
                .into(),
        };
    }

    let n = observed_coupled as f64;
    let coupled_mean = contrast.coupled_samples.iter().sum::<f64>() / n;
    let ablated_mean = ablated_samples.iter().sum::<f64>() / n;

    #[cfg(feature = "cognition-full")]
    {
        let criteria = FalsificationCriteria {
            min_seeds: required,
            max_p_value: contrast.max_p_value,
            require_non_overlapping_margin: contrast.require_non_overlapping_margin,
        };
        let (report_res, inverted) = if ablated_mean >= coupled_mean {
            (
                NoiseThresholdBaselineReport::from_paired_samples(
                    &contrast.coupled_samples,
                    ablated_samples,
                    &criteria,
                ),
                false,
            )
        } else {
            (
                NoiseThresholdBaselineReport::from_paired_samples(
                    ablated_samples,
                    &contrast.coupled_samples,
                    &criteria,
                ),
                true,
            )
        };
        match report_res {
            Ok(report) => {
                let (c_mean, a_mean, welch_t) = if inverted {
                    (
                        report.lesioned.mean,
                        report.coupled.mean,
                        -report.welch_t_statistic,
                    )
                } else {
                    (
                        report.coupled.mean,
                        report.lesioned.mean,
                        report.welch_t_statistic,
                    )
                };
                AblationContrastVerdict::SufficientSeparation {
                    seed_count: report.seed_count,
                    coupled_mean: c_mean,
                    ablated_mean: a_mean,
                    welch_t_statistic: welch_t,
                    welch_df: report.welch_df,
                    p_value_upper_bound: report.p_value_upper_bound,
                    non_overlapping_margin: report.non_overlapping_margin,
                    // Teto epistêmico estrito: jamais CONFIRMADO sem atestação externa de hardware.
                    tau_label: "DERIVADO".into(),
                }
            }
            Err(err) => AblationContrastVerdict::NoSignificantSeparation {
                seed_count: observed_coupled,
                coupled_mean,
                ablated_mean,
                welch_t_statistic: 0.0,
                p_value_upper_bound: 1.0,
                tau_label: "HOLD".into(),
                reason: format!("FAIL_CLOSED: {err}"),
            },
        }
    }

    #[cfg(not(feature = "cognition-full"))]
    {
        let (res, inverted) = if ablated_mean >= coupled_mean {
            (
                evaluate_welch_without_cognition_full(
                    &contrast.coupled_samples,
                    ablated_samples,
                    contrast.max_p_value,
                    contrast.require_non_overlapping_margin,
                ),
                false,
            )
        } else {
            (
                evaluate_welch_without_cognition_full(
                    ablated_samples,
                    &contrast.coupled_samples,
                    contrast.max_p_value,
                    contrast.require_non_overlapping_margin,
                ),
                true,
            )
        };
        match res {
            Ok((low_mean, high_mean, welch_t, welch_df, p_upper, margin)) => {
                let (c_mean, a_mean, signed_t) = if inverted {
                    (high_mean, low_mean, -welch_t)
                } else {
                    (low_mean, high_mean, welch_t)
                };
                AblationContrastVerdict::SufficientSeparation {
                    seed_count: observed_coupled,
                    coupled_mean: c_mean,
                    ablated_mean: a_mean,
                    welch_t_statistic: signed_t,
                    welch_df,
                    p_value_upper_bound: p_upper,
                    non_overlapping_margin: margin,
                    // Teto epistêmico estrito: jamais CONFIRMADO sem atestação externa de hardware.
                    tau_label: "DERIVADO".into(),
                }
            }
            Err(err) => AblationContrastVerdict::NoSignificantSeparation {
                seed_count: observed_coupled,
                coupled_mean,
                ablated_mean,
                welch_t_statistic: 0.0,
                p_value_upper_bound: 1.0,
                tau_label: "HOLD".into(),
                reason: format!("FAIL_CLOSED: {err}"),
            },
        }
    }
}

/// Deriva uma [`AcalEpistemicAttestation`] canônica a partir de um [`AcalMonitorSnapshot`].
#[must_use]
pub fn attestation_from_snapshot(snap: &AcalMonitorSnapshot) -> AcalEpistemicAttestation {
    let local_modules_ok = snap.schema_active
        && snap.process_model_active
        && snap.broadcast_active
        && snap.metacognition_active;
    let hold_ood_active = snap
        .regime_shift
        .as_ref()
        .is_some_and(|shift| shift.state == RegimeShiftState::HoldOod)
        || snap
            .last_tau_label
            .as_deref()
            .is_some_and(|label| label.trim() == "HOLD");

    if let Some(report) = snap.last_report.as_ref() {
        let attestation_digest = match &report.provenance {
            AcalProvenance::HardwareAttested { attestation_digest } => {
                hex::decode(attestation_digest.trim())
                    .unwrap_or_else(|_| attestation_digest.as_bytes().to_vec())
            }
            AcalProvenance::InMemorySimulation | AcalProvenance::RuntimeHttpObserved => Vec::new(),
        };
        let calibration_error_e6 = u64::from(
            report
                .actual_focus_share_bps
                .abs_diff(report.reported_focus_share_bps),
        )
        .saturating_mul(100);
        let tau_label = if hold_ood_active {
            "HOLD".to_string()
        } else {
            report.tau_status.as_str().to_string()
        };
        AcalEpistemicAttestation {
            tau_label,
            provenance: report.provenance.as_str().to_string(),
            ablation_integrity_ok: local_modules_ok
                && report.schema_active
                && report.process_model_active
                && report.broadcast_attended,
            calibration_error_e6,
            attestation_digest,
        }
    } else {
        let tau_label = if hold_ood_active {
            "HOLD".to_string()
        } else {
            snap.last_tau_label
                .clone()
                .unwrap_or_else(|| "DERIVADO".to_string())
        };
        let calibration_error_e6 = snap
            .last_derived_noise_level
            .map(|n| (n.clamp(0.0, 1.0) * 1_000_000.0) as u64)
            .unwrap_or(0);
        AcalEpistemicAttestation {
            tau_label,
            provenance: "in_memory_simulation".to_string(),
            ablation_integrity_ok: local_modules_ok,
            calibration_error_e6,
            attestation_digest: Vec::new(),
        }
    }
}

/// Valida uma [`AcalEpistemicAttestation`] em modo fail-closed para emissão de `AuthorityToken`.
pub fn verify_acal_attestation_for_authority(
    attestation: &AcalEpistemicAttestation,
) -> Result<(), String> {
    validate_acal_tau_discipline(attestation).map_err(|e| e.to_string())?;
    if !attestation.ablation_integrity_ok {
        return Err(
            "ACAL ablation integrity violated (ablation_integrity_ok=false): AuthorityToken emission blocked fail-closed"
                .into(),
        );
    }
    Ok(())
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
    pub(crate) last_route_observation: Option<AcalRouteObservation>,
    pub(crate) regime_shift: Option<RegimeShiftTelemetry>,
    pub(crate) ood_hysteresis_ratio: f64,
    pub(crate) ood_threshold: f64,
    pub(crate) trusted_signers: HashMap<String, Vec<u8>>,
    pub(crate) last_nonce_by_signer: HashMap<String, u64>,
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
            regime_shift: None,
            ood_hysteresis_ratio: DEFAULT_OOD_HYSTERESIS_RATIO,
            ood_threshold: DEFAULT_OOD_THRESHOLD,
            trusted_signers: HashMap::new(),
            last_nonce_by_signer: HashMap::new(),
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
        last_route_observation: state.last_route_observation.clone(),
        regime_shift: state.regime_shift.clone(),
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
    monitor_corrupted: AtomicBool,
    started_at: Instant,
}

impl Default for AcalMonitorService {
    fn default() -> Self {
        let initial_state = AcalMonitorState::default();
        let initial_snapshot = Arc::new(build_snapshot(&initial_state));
        Self {
            state: RwLock::new(initial_state),
            published_snapshot: RwLock::new(initial_snapshot),
            monitor_corrupted: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }
}

impl AcalMonitorService {
    /// Cria uma nova instância limpa do serviço de monitoramento ACAL.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna `true` se a trava permanente *fail-closed* de corrupção foi acionada
    /// após a detecção de envenenamento (`PoisonError`) em `state` ou `published_snapshot`.
    pub fn is_corrupted_latched(&self) -> bool {
        self.monitor_corrupted.load(Ordering::Acquire)
    }

    fn latch_corrupted(&self, lock_name: &'static str) {
        let was_latched = self.monitor_corrupted.load(Ordering::Acquire);
        self.monitor_corrupted.store(true, Ordering::Release);
        if !was_latched {
            tracing::error!(
                service = ACAL_RUNTIME_SERVICE_NAME,
                lock = lock_name,
                monotonic_ms = self.monotonic_ms(),
                "FAIL_CLOSED: lock do AcalMonitorService envenenado — trava permanente de corrupção ativada"
            );
        }
    }

    #[allow(dead_code)]
    fn lock_state_read(&self) -> Option<RwLockReadGuard<'_, AcalMonitorState>> {
        if self.is_corrupted_latched() {
            return None;
        }
        match self.state.read() {
            Ok(guard) => Some(guard),
            Err(_) => {
                self.latch_corrupted("state.read");
                None
            }
        }
    }

    fn lock_state_write(&self) -> Option<RwLockWriteGuard<'_, AcalMonitorState>> {
        if self.is_corrupted_latched() {
            return None;
        }
        match self.state.write() {
            Ok(guard) => Some(guard),
            Err(_) => {
                self.latch_corrupted("state.write");
                None
            }
        }
    }

    fn lock_snapshot_read(&self) -> Option<RwLockReadGuard<'_, Arc<AcalMonitorSnapshot>>> {
        if self.is_corrupted_latched() {
            return None;
        }
        if self.state.is_poisoned() {
            self.latch_corrupted("state.is_poisoned");
            return None;
        }
        match self.published_snapshot.read() {
            Ok(guard) => Some(guard),
            Err(_) => {
                self.latch_corrupted("published_snapshot.read");
                None
            }
        }
    }

    fn lock_snapshot_write(&self) -> Option<RwLockWriteGuard<'_, Arc<AcalMonitorSnapshot>>> {
        if self.is_corrupted_latched() {
            return None;
        }
        match self.published_snapshot.write() {
            Ok(guard) => Some(guard),
            Err(_) => {
                self.latch_corrupted("published_snapshot.write");
                None
            }
        }
    }

    fn corrupted_snapshot() -> Arc<AcalMonitorSnapshot> {
        Arc::new(AcalMonitorSnapshot {
            step_index: 0,
            previous_focus: None,
            monitored_evaluations: 0,
            last_report: None,
            last_derived_noise_level: None,
            last_tau_label: Some("HOLD".to_string()),
            last_route_observation: None,
            regime_shift: Some(RegimeShiftTelemetry {
                distribution_distance: f64::INFINITY,
                threshold: DEFAULT_OOD_THRESHOLD,
                state: RegimeShiftState::HoldOod,
                hold_triggered_at_ms: None,
                recovery_duration_ms: None,
            }),
            schema_active: false,
            process_model_active: false,
            broadcast_active: false,
            metacognition_active: false,
            monitoring_authority: "observational_only".into(),
        })
    }

    /// Envenena o `RwLock` interno `state` em uma thread dedicada apenas para testes
    /// de invariante *fail-closed*.
    #[doc(hidden)]
    pub fn poison_state_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = self.state.write().unwrap();
                    panic!("simulated poison on AcalMonitorService state");
                })
                .join();
        });
    }

    /// Alias compatível com `poison_state_for_test` para envenenar `state` em testes fail-closed.
    #[doc(hidden)]
    pub fn poison_state_lock_for_test(&self) {
        self.poison_state_for_test();
    }

    /// Envenena o `RwLock` interno `published_snapshot` em uma thread dedicada apenas para testes de invariante fail-closed.
    #[doc(hidden)]
    pub fn poison_published_snapshot_lock_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = self.published_snapshot.write().unwrap();
                    panic!("simulated poison on AcalMonitorService published_snapshot");
                })
                .join();
        });
    }

    /// Registra uma chave pública ML-DSA-65 confiável associada a `signer_key_id`
    /// para autenticação de envelopes `CONFIRMADO`.
    pub fn register_trusted_signer(&self, signer_key_id: impl Into<String>, public_key: Vec<u8>) {
        let Some(mut guard) = self.lock_state_write() else {
            return;
        };
        guard
            .trusted_signers
            .insert(signer_key_id.into(), public_key);
    }

    /// Construtor fluente que registra uma chave pública ML-DSA-65 confiável.
    pub fn with_trusted_signer(
        self,
        signer_key_id: impl Into<String>,
        public_key: Vec<u8>,
    ) -> Self {
        self.register_trusted_signer(signer_key_id, public_key);
        self
    }

    /// Verifica assinatura ML-DSA-65 (`ContextPolicy::Strict`) e monotonicidade de `nonce`
    /// antes de permitir `AcalTauLabel::Confirmado`. Qualquer falha degrada o rótulo
    /// para `AcalTauLabel::Indeterminado` em modo fail-closed sem avançar o nonce.
    fn resolve_verified_telemetry(
        state: &mut AcalMonitorState,
        telemetry: &AcalTelemetryIpc,
    ) -> AcalTelemetryIpc {
        if telemetry.tau_status != AcalTauLabel::Confirmado {
            return telemetry.clone();
        }

        let verified_nonce = (|| -> Option<(String, u64)> {
            let key_id = telemetry
                .signer_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let public_key = state.trusted_signers.get(key_id)?;
            let nonce = telemetry.nonce.filter(|&n| n > 0)?;
            let last_nonce = state.last_nonce_by_signer.get(key_id).copied().unwrap_or(0);
            if nonce <= last_nonce {
                return None;
            }
            telemetry
                .verify_mldsa65(public_key, ContextPolicy::Strict)
                .ok()?;
            Some((key_id.to_string(), nonce))
        })();

        match verified_nonce {
            Some((key_id, nonce)) => {
                state.last_nonce_by_signer.insert(key_id, nonce);
                telemetry.clone()
            }
            None => {
                let mut degraded = telemetry.clone();
                degraded.tau_status = AcalTauLabel::Indeterminado;
                degraded
            }
        }
    }

    /// Publica um novo snapshot imutável após mutação consistente de `state`.
    /// Ordem estrita de locks: `state` (write) -> `published_snapshot` (write), sem deadlock.
    fn publish_snapshot(&self, state: &AcalMonitorState) {
        let next = Arc::new(build_snapshot(state));
        let Some(mut slot) = self.lock_snapshot_write() else {
            return;
        };
        *slot = next;
    }

    /// Tempo monotônico decorrido em milissegundos desde a criação do serviço.
    pub fn monotonic_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Configura a razão de histerese OOD no intervalo `(0.0, 1.0]`.
    /// Valores fora do intervalo ou não finitos caem em fail-closed para [`DEFAULT_OOD_HYSTERESIS_RATIO`].
    pub fn with_ood_hysteresis_ratio(self, ratio: f64) -> Self {
        let sanitized = if ratio.is_finite() && ratio > 0.0 && ratio <= 1.0 {
            ratio
        } else {
            DEFAULT_OOD_HYSTERESIS_RATIO
        };
        if let Some(mut guard) = self.lock_state_write() {
            guard.ood_hysteresis_ratio = sanitized;
        }
        self
    }

    /// Configura o limiar de distância OOD (`> 0.0` e finito) aplicado automaticamente
    /// em [`Self::observe_proposal`]. Valores inválidos caem em fail-closed para
    /// [`DEFAULT_OOD_THRESHOLD`].
    pub fn with_ood_threshold(self, threshold: f64) -> Self {
        let sanitized = if threshold.is_finite() && threshold > 0.0 {
            threshold
        } else {
            DEFAULT_OOD_THRESHOLD
        };
        if let Some(mut guard) = self.lock_state_write() {
            guard.ood_threshold = sanitized;
        }
        self
    }

    /// Avalia a distância distribucional OOD frente a `threshold` com rebaixamento
    /// automático fail-closed para `RegimeShiftState::HoldOod` e `tau_status = "HOLD"`.
    ///
    /// - Quando `distance > threshold` ou qualquer entrada é não finita (`NaN`/infinito)
    ///   ou fora do domínio (`distance < 0.0`, `threshold <= 0.0`), transita imediatamente
    ///   para `RegimeShiftState::HoldOod`, registra `hold_triggered_at_ms` via
    ///   `monotonic_ms()`, força `last_tau_label = Some("HOLD")` no snapshot ACAL e emite
    ///   evento estruturado `tracing::warn!` com `tau_status = "HOLD"`.
    /// - Quando já está em `HoldOod` e a distância cai para `<= threshold * hysteresis_ratio`,
    ///   transita para `RegimeShiftState::Nominal`, registra `recovery_duration_ms` monotônico,
    ///   restaura `last_tau_label = Some("DERIVADO")` e emite evento auditável `tracing::info!`.
    /// - Exporta `arkhe_acal_ood_distance` e `arkhe_acal_ood_hold_total` tanto no Prometheus
    ///   quanto em `AcalOtlpInstruments`.
    pub fn evaluate_ood_regime(&self, distance: f64, threshold: f64) -> RegimeShiftTelemetry {
        let now_ms = self.monotonic_ms();
        let invalid_input =
            !distance.is_finite() || !threshold.is_finite() || threshold <= 0.0 || distance < 0.0;
        let exceeds_threshold = invalid_input || distance > threshold;

        let (telemetry, entered_hold, recovered_from_hold, hysteresis_bound) = {
            let Some(mut guard) = self.lock_state_write() else {
                return RegimeShiftTelemetry {
                    distribution_distance: distance,
                    threshold,
                    state: RegimeShiftState::HoldOod,
                    hold_triggered_at_ms: Some(now_ms),
                    recovery_duration_ms: None,
                };
            };
            let prev_state = guard
                .regime_shift
                .as_ref()
                .map_or(RegimeShiftState::Nominal, |shift| shift.state);
            let prev_hold_at = guard
                .regime_shift
                .as_ref()
                .and_then(|shift| shift.hold_triggered_at_ms);
            let hysteresis_bound = if threshold.is_finite() && threshold > 0.0 {
                threshold * guard.ood_hysteresis_ratio
            } else {
                0.0
            };

            let (next_state, hold_triggered_at_ms, recovery_duration_ms, entered_hold, recovered) =
                if exceeds_threshold {
                    let entered = prev_state != RegimeShiftState::HoldOod;
                    let hold_at = if entered {
                        Some(now_ms)
                    } else {
                        Some(prev_hold_at.unwrap_or(now_ms))
                    };
                    (RegimeShiftState::HoldOod, hold_at, None, entered, false)
                } else if prev_state == RegimeShiftState::HoldOod {
                    if distance <= hysteresis_bound {
                        let duration = prev_hold_at.map(|started| now_ms.saturating_sub(started));
                        (
                            RegimeShiftState::Nominal,
                            prev_hold_at,
                            duration,
                            false,
                            true,
                        )
                    } else {
                        (
                            RegimeShiftState::HoldOod,
                            Some(prev_hold_at.unwrap_or(now_ms)),
                            None,
                            false,
                            false,
                        )
                    }
                } else if distance > hysteresis_bound {
                    (RegimeShiftState::DriftWarning, None, None, false, false)
                } else {
                    (RegimeShiftState::Nominal, None, None, false, false)
                };

            let telemetry = RegimeShiftTelemetry {
                distribution_distance: distance,
                threshold,
                state: next_state,
                hold_triggered_at_ms,
                recovery_duration_ms,
            };

            match next_state {
                RegimeShiftState::HoldOod => {
                    guard.last_tau_label = Some("HOLD".to_string());
                }
                RegimeShiftState::Nominal if recovered => {
                    guard.last_tau_label = Some("DERIVADO".to_string());
                }
                _ => {}
            }

            guard.regime_shift = Some(telemetry.clone());
            self.publish_snapshot(&guard);
            (telemetry, entered_hold, recovered, hysteresis_bound)
        };

        record_acal_ood_distance(ACAL_RUNTIME_SERVICE_NAME, distance);

        match telemetry.state {
            RegimeShiftState::HoldOod => {
                if entered_hold {
                    record_acal_ood_hold(ACAL_RUNTIME_SERVICE_NAME);
                }
                record_acal_tau_decision(ACAL_RUNTIME_SERVICE_NAME, AcalTauDecisionStatus::Hold);
                for &candidate in CANONICAL_TAU_LABELS {
                    let active = if candidate == "HOLD" { 1.0 } else { 0.0 };
                    metrics::gauge!(
                        METRIC_ACAL_TAU_STATUS,
                        LABEL_SERVICE => ACAL_SERVICE_LABEL,
                        LABEL_TAU_STATUS => candidate,
                    )
                    .set(active);
                }
                tracing::warn!(
                    service = ACAL_RUNTIME_SERVICE_NAME,
                    event = "acal_ood_regime_shift",
                    regime_state = telemetry.state.as_str(),
                    tau_status = "HOLD",
                    distribution_distance = distance,
                    threshold = threshold,
                    invalid_input = invalid_input,
                    transitioned_to_hold = entered_hold,
                    hold_triggered_at_ms = telemetry.hold_triggered_at_ms,
                    monotonic_ms = now_ms,
                    "fail-closed: shift OOD detectado — regime rebaixado automaticamente para HOLD"
                );
            }
            RegimeShiftState::Nominal if recovered_from_hold => {
                record_acal_tau_decision(
                    ACAL_RUNTIME_SERVICE_NAME,
                    AcalTauDecisionStatus::Derivado,
                );
                for &candidate in CANONICAL_TAU_LABELS {
                    let active = if candidate == "DERIVADO" { 1.0 } else { 0.0 };
                    metrics::gauge!(
                        METRIC_ACAL_TAU_STATUS,
                        LABEL_SERVICE => ACAL_SERVICE_LABEL,
                        LABEL_TAU_STATUS => candidate,
                    )
                    .set(active);
                }
                tracing::info!(
                    service = ACAL_RUNTIME_SERVICE_NAME,
                    event = "acal_ood_regime_recovered",
                    regime_state = telemetry.state.as_str(),
                    tau_status = "DERIVADO",
                    distribution_distance = distance,
                    threshold = threshold,
                    hysteresis_bound = hysteresis_bound,
                    hold_triggered_at_ms = telemetry.hold_triggered_at_ms,
                    recovery_duration_ms = telemetry.recovery_duration_ms,
                    monotonic_ms = now_ms,
                    "recuperação autônoma de shift OOD concluída abaixo do limiar de histerese"
                );
            }
            RegimeShiftState::DriftWarning => {
                tracing::warn!(
                    service = ACAL_RUNTIME_SERVICE_NAME,
                    event = "acal_ood_drift_warning",
                    regime_state = telemetry.state.as_str(),
                    distribution_distance = distance,
                    threshold = threshold,
                    hysteresis_bound = hysteresis_bound,
                    monotonic_ms = now_ms,
                    "alerta de deriva distribucional OOD na banda de histerese antes de HOLD"
                );
            }
            RegimeShiftState::Nominal => {}
        }

        telemetry
    }

    /// Publica o estado atual das quatro flags de ablação em `arkhe_acal_ablation_module_active`
    /// e pré-registra as séries OOD Prometheus (`arkhe_acal_ood_distance` e `arkhe_acal_ood_hold_total`)
    /// para o serviço `arkhe-runtime` na inicialização do servidor.
    ///
    /// **Contrato epistêmico (`τ`):** enquanto nenhuma avaliação real de [`Self::evaluate_ood_regime`]
    /// tiver ocorrido (`regime_shift.is_none()`), `arkhe_acal_ood_distance` é inicializado em estado
    /// neutro (`f64::NAN` / não avaliado) — jamais fingindo `0.0` validado — e `arkhe_acal_ood_hold_total`
    /// é pré-registrado sem alterar contagens existentes (`increment(0)`). Este pré-registro desbloqueia
    /// apenas o scrape Prometheus em `GET /metrics` e não ativa a proteção fail-closed de OOD `HOLD`
    /// em `POST /v1/work` até que `evaluate_ood_regime` seja conectado ao fluxo HTTP.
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
        let _ = arkhe_observability::prometheus_handle();
        if snap.regime_shift.is_none() {
            metrics::gauge!(
                ACAL_OOD_DISTANCE_METRIC,
                LABEL_SERVICE => ACAL_SERVICE_LABEL,
            )
            .set(f64::NAN);
        }
        metrics::counter!(
            ACAL_OOD_HOLD_TOTAL_METRIC,
            LABEL_SERVICE => ACAL_SERVICE_LABEL,
        )
        .increment(0);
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
    /// Qualquer violação de versão (`acal-ipc/v1`), proveniência ou limites numéricos
    /// é rejeitada antes de adquirir qualquer lock ou mutar o estado interno.
    /// Envelopes `CONFIRMADO` sem assinatura ML-DSA-65 válida (`ContextPolicy::Strict`)
    /// ou com `nonce` repetido/não-monotônico são degradados para `INDETERMINADO`.
    pub fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        // Validação estrutural fail-closed antes de qualquer aquisição de lock ou mutação de estado.
        if let Err(err) = telemetry.validate_structure() {
            self.record_schema_rejection(&err);
            return Err(err);
        }

        let (report, step_index, metric_snapshot) = {
            let Some(mut guard) = self.lock_state_write() else {
                let err = AcalSchemaError::MalformedField(
                    "FAIL_CLOSED: AcalMonitorService lock envenenado — ingestão bloqueada".into(),
                );
                self.record_schema_rejection(&err);
                return Err(err);
            };
            let effective_telemetry = Self::resolve_verified_telemetry(&mut guard, telemetry);
            #[cfg(feature = "cognition-full")]
            let report = match ingest_acal_into_gate(&mut guard.gate, &effective_telemetry) {
                Ok(report) => report,
                Err(err) => {
                    drop(guard);
                    self.record_schema_rejection(&err);
                    return Err(err);
                }
            };
            #[cfg(not(feature = "cognition-full"))]
            let report = AcalBridgeIngestReport {
                provenance: effective_telemetry.provenance.clone(),
                tau_status: effective_telemetry.tau_status,
                modeling_scope: if guard.schema_active && guard.process_model_active {
                    effective_telemetry.modeling_scope.clone()
                } else {
                    "StaticParametersOnly".into()
                },
                broadcast_attended: guard.broadcast_active
                    && effective_telemetry.broadcast_event.broadcast_active,
                effective_noise: effective_telemetry.broadcast_event.effective_noise,
                calibrated_confidence_bps: if guard.metacognition_active {
                    effective_telemetry
                        .broadcast_event
                        .calibrated_confidence_bps
                } else {
                    None
                },
                exceeds_noise_threshold: false,
                actual_focus_share_bps: effective_telemetry.observation.actual_focus_share_bps,
                reported_focus_share_bps: effective_telemetry.self_report.reported_focus_share_bps,
                reported_competition_bps: effective_telemetry.self_report.reported_competition_bps,
                reported_transition: effective_telemetry.self_report.reported_transition.clone(),
                process_confidence_bps: if guard.schema_active && guard.process_model_active {
                    effective_telemetry.self_report.process_confidence_bps
                } else {
                    None
                },
                schema_active: guard.schema_active && effective_telemetry.self_report.schema_active,
                process_model_active: guard.process_model_active
                    && effective_telemetry.self_report.process_model_active,
                focus_dwell_steps: effective_telemetry.focus_dwell_steps,
                focus_transitions_tracked: effective_telemetry.focus_transitions_tracked,
            };

            let focus_digest = Digest32::blake3(
                b"AKG:ACAL:IPC:SIGNAL:v1\0",
                effective_telemetry.observation.attended_focus_id.as_bytes(),
            );
            guard.step_index = guard.step_index.saturating_add(1);
            let step_index = guard.step_index;
            guard.previous_focus = Some(focus_digest);
            guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
            guard.last_tau_label = Some(report.tau_status.as_str().to_string());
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
    ///
    /// # Contrato OOD Fail-Closed
    /// Toda observação de proposta avalia a distância distribucional OOD via
    /// [`Self::evaluate_ood_regime`] usando [`compute_proposal_ood_distance`] frente ao
    /// limiar configurado (`ood_threshold`), exporta `arkhe_acal_ood_distance` (e
    /// `arkhe_acal_ood_hold_total` nas transições para `HoldOod`) e rebaixa `tau_status`
    /// e `tau_label` para `"HOLD"` sempre que o regime estiver em [`RegimeShiftState::HoldOod`].
    #[cfg(feature = "cognition-full")]
    pub fn observe_proposal(
        &self,
        intent: &WorkIntent,
        proposal: &CognitiveProposal,
        telemetry: &TelemetryInput,
    ) -> Result<(Option<AcalBridgeIngestReport>, AcalMonitoringObservation), AcalSchemaError> {
        // Fail-closed antes de qualquer mutação de estado se o envelope IPC for inválido.
        if let Some(acal) = proposal.acal_telemetry.as_ref() {
            acal.validate_structure()?;
        }

        let (
            acal_report,
            mut monitoring,
            step_index,
            mut metric_snapshot,
            ood_distance,
            ood_threshold,
        ) = {
            let Some(mut guard) = self.lock_state_write() else {
                let err = AcalSchemaError::MalformedField(
                    "FAIL_CLOSED: AcalMonitorService lock envenenado — observação bloqueada".into(),
                );
                self.record_schema_rejection(&err);
                return Err(err);
            };
            let acal_report = match proposal.acal_telemetry.as_ref() {
                Some(acal) => {
                    let effective = Self::resolve_verified_telemetry(&mut guard, acal);
                    Some(ingest_acal_into_gate(&mut guard.gate, &effective)?)
                }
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
            let already_in_hold_ood = guard
                .regime_shift
                .as_ref()
                .is_some_and(|shift| shift.state == RegimeShiftState::HoldOod);
            if !already_in_hold_ood {
                guard.last_tau_label = Some(monitoring.tau_label.clone());
            }
            if let Some(ref report) = acal_report {
                guard.last_report = Some(report.clone());
            }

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
            let ood_distance =
                compute_proposal_ood_distance(proposal, calibration_error, metacognitive_noise);
            let ood_threshold = guard.ood_threshold;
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
            (
                acal_report,
                monitoring,
                next_step_index,
                metric_snapshot,
                ood_distance,
                ood_threshold,
            )
        };

        let regime_shift = self.evaluate_ood_regime(ood_distance, ood_threshold);
        if regime_shift.state == RegimeShiftState::HoldOod {
            monitoring.tau_status = TauEpistemicStatus::Hold;
            monitoring.tau_label = "HOLD".to_string();
            metric_snapshot.tau_status = Some(AcalTauDecisionStatus::Hold);
        }

        self.emit_evaluation_telemetry(step_index, &metric_snapshot, acal_report.is_some());
        Ok((acal_report, monitoring))
    }

    /// Versão minimalista (sem `cognition-full`) para observação fail-closed de propostas,
    /// preservando o contrato de avaliação OOD via [`Self::evaluate_ood_regime`].
    #[cfg(not(feature = "cognition-full"))]
    pub fn observe_proposal_minimal(
        &self,
        proposal: &CognitiveProposal,
    ) -> Result<Option<AcalBridgeIngestReport>, AcalSchemaError> {
        if let Some(acal) = proposal.acal_telemetry.as_ref() {
            let report = self.ingest_acal_telemetry(acal)?;
            let calibration_error = f64::from(
                report
                    .actual_focus_share_bps
                    .abs_diff(report.reported_focus_share_bps),
            ) / 10_000.0;
            let ood_distance =
                compute_proposal_ood_distance(proposal, calibration_error, report.effective_noise);
            let ood_threshold = {
                let Some(guard) = self.lock_state_read() else {
                    let err = AcalSchemaError::MalformedField(
                        "FAIL_CLOSED: AcalMonitorService lock envenenado — leitura bloqueada"
                            .into(),
                    );
                    self.record_schema_rejection(&err);
                    return Err(err);
                };
                guard.ood_threshold
            };
            let _ = self.evaluate_ood_regime(ood_distance, ood_threshold);
            return Ok(Some(report));
        }
        let (step_index, mut metric_snapshot, ood_distance, ood_threshold) = {
            let Some(mut guard) = self.lock_state_write() else {
                let err = AcalSchemaError::MalformedField(
                    "FAIL_CLOSED: AcalMonitorService lock envenenado — observação bloqueada".into(),
                );
                self.record_schema_rejection(&err);
                return Err(err);
            };
            guard.step_index = guard.step_index.saturating_add(1);
            guard.previous_focus = Some(Digest32(proposal.proposal_digest.0));
            guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
            let calibration_error = if proposal.prediction_error.is_finite() {
                proposal.prediction_error.clamp(0.0, 1.0)
            } else {
                1.0
            };
            let ood_distance = compute_proposal_ood_distance(proposal, calibration_error, 0.0);
            let ood_threshold = guard.ood_threshold;
            let metric_snapshot = AcalMetricSnapshot {
                calibration_error,
                metacognitive_noise: 0.0,
                schema_active: guard.schema_active,
                process_model_active: guard.process_model_active,
                broadcast_active: guard.broadcast_active,
                metacognition_active: guard.metacognition_active,
                tau_status: Some(AcalTauDecisionStatus::Hipotese),
            };
            (
                guard.step_index,
                metric_snapshot,
                ood_distance,
                ood_threshold,
            )
        };
        let regime_shift = self.evaluate_ood_regime(ood_distance, ood_threshold);
        if regime_shift.state == RegimeShiftState::HoldOod {
            metric_snapshot.tau_status = Some(AcalTauDecisionStatus::Hold);
        }
        self.emit_evaluation_telemetry(step_index, &metric_snapshot, false);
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
        #[cfg(feature = "cognition-full")]
        let actual_competition_bps = ((competitor_score / primary_score.max(1.0)) * 10_000.0)
            .round()
            .clamp(1_000.0, 9_000.0) as u16;

        let Some(mut guard) = self.lock_state_write() else {
            return AcalRouteObservation {
                route: route.to_string(),
                step_index: 0,
                monitored_evaluations: 0,
                record_digest,
                effective_noise: 1.0,
                calibrated_confidence_bps: None,
                broadcast_attended: false,
                actual_focus_share_bps,
                reported_focus_share_bps: 0,
                process_confidence_bps: None,
                schema_active: false,
                process_model_active: false,
                broadcast_active: false,
                metacognition_active: false,
                tau_label: "HOLD".to_string(),
                monitoring_authority: "observational_only".into(),
            };
        };
        #[cfg(feature = "cognition-full")]
        let current_step_index = guard.step_index;
        #[cfg(feature = "cognition-full")]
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
        self.publish_snapshot(&guard);
        obs
    }

    /// Retorna um snapshot observacional consistente do estado atual do serviço
    /// sem adquirir lock exclusivo sobre `state`.
    pub fn snapshot(&self) -> AcalMonitorSnapshot {
        (*self.snapshot_shared()).clone()
    }

    /// Retorna uma referência compartilhada (`Arc`) ao snapshot observacional publicado
    /// via lock compartilhado de leitura (`RwLock::read`), sem bloquear `observe_proposal`
    /// nem `ingest_acal_telemetry`.
    ///
    /// Em caso de envenenamento de `state` ou `published_snapshot`, retorna imediatamente
    /// um snapshot degradado em modo fail-closed (`*_active = false`, `last_tau_label = Some("HOLD")`).
    pub fn snapshot_shared(&self) -> Arc<AcalMonitorSnapshot> {
        match self.lock_snapshot_read() {
            Some(guard) => Arc::clone(&guard),
            None => Self::corrupted_snapshot(),
        }
    }

    /// Retorna o orçamento explícito de latência (`p95`/`p99`) e rejeição fail-closed.
    pub fn latency_budget(&self) -> AcalLatencyBudget {
        AcalLatencyBudget::default()
    }

    /// Verifica em modo fail-closed a integridade dos módulos ablatáveis, a
    /// disciplina epistêmica `τ` do snapshot corrente e a saúde dos locks internos.
    pub fn is_epistemically_healthy(&self) -> Result<(), String> {
        if self.is_corrupted_latched()
            || self.state.is_poisoned()
            || self.published_snapshot.is_poisoned()
        {
            self.latch_corrupted("is_epistemically_healthy");
            return Err(
                "FAIL_CLOSED: AcalMonitorService lock envenenado — trava permanente de corrupção ativada"
                    .into(),
            );
        }
        self.snapshot_shared().validate_epistemic_health()
    }

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    pub fn lesion_metacognition(&self) -> bool {
        let applied = {
            let Some(mut guard) = self.lock_state_write() else {
                return false;
            };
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
        self.emit_ablation_lesion(AcalAblationModule::Metacognition, applied);
        record_acal_lesion(MODULE_METACOGNITION_ACTIVE, applied);
        applied
    }

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    pub fn lesion_broadcast(&self) -> bool {
        let applied = {
            let Some(mut guard) = self.lock_state_write() else {
                return false;
            };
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
        self.emit_ablation_lesion(AcalAblationModule::Broadcast, applied);
        record_acal_lesion(MODULE_BROADCAST_ACTIVE, applied);
        applied
    }

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    pub fn lesion_attention_schema(&self) -> bool {
        let applied = {
            let Some(mut guard) = self.lock_state_write() else {
                return false;
            };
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
        self.emit_ablation_lesion(AcalAblationModule::AttentionSchema, applied);
        record_acal_lesion(MODULE_SCHEMA_ACTIVE, applied);
        applied
    }

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    pub fn lesion_process_self_model(&self) -> bool {
        let applied = {
            let Some(mut guard) = self.lock_state_write() else {
                return false;
            };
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
        self.emit_ablation_lesion(AcalAblationModule::ProcessSelfModel, applied);
        record_acal_lesion(MODULE_PROCESS_MODEL_ACTIVE, applied);
        applied
    }

    /// Avalia em modo fail-closed um contraste de ablação multi-seed pré-registrado
    /// ([`PreregisteredAblationContrast`]) antes de promover sinais observacionais
    /// como evidência operacional ACAL, sem mutar estado interno em caso de rejeição.
    pub fn evaluate_ablation_contrast(
        &self,
        contrast: &PreregisteredAblationContrast,
    ) -> AblationContrastVerdict {
        let verdict = evaluate_ablation_contrast(contrast);
        match &verdict {
            AblationContrastVerdict::SufficientSeparation {
                seed_count,
                welch_t_statistic,
                p_value_upper_bound,
                tau_label,
                ..
            } => {
                tracing::info!(
                    service = ACAL_RUNTIME_SERVICE_NAME,
                    protocol_id = contrast.protocol_id.as_str(),
                    ablated_module = contrast.ablated_module.as_str(),
                    metric_name = contrast.metric_name.as_str(),
                    seed_count = *seed_count,
                    welch_t = *welch_t_statistic,
                    p_upper = *p_value_upper_bound,
                    acal_tau_status = tau_label.as_str(),
                    monotonic_ms = self.monotonic_ms(),
                    "contraste de ablação multi-seed pré-registrado validado até o teto DERIVADO"
                );
            }
            other => {
                tracing::warn!(
                    service = ACAL_RUNTIME_SERVICE_NAME,
                    protocol_id = contrast.protocol_id.as_str(),
                    ablated_module = contrast.ablated_module.as_str(),
                    metric_name = contrast.metric_name.as_str(),
                    acal_tau_status = other.tau_label(),
                    monotonic_ms = self.monotonic_ms(),
                    "fail-closed: contraste de ablação ACAL rejeitado/rebaixado sem mutar estado"
                );
            }
        }
        verdict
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

    fn snapshot_shared(&self) -> Arc<AcalMonitorSnapshot> {
        AcalMonitorService::snapshot_shared(self)
    }

    fn latency_budget(&self) -> AcalLatencyBudget {
        AcalMonitorService::latency_budget(self)
    }

    fn is_epistemically_healthy(&self) -> Result<(), String> {
        AcalMonitorService::is_epistemically_healthy(self)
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

    fn evaluate_ablation_contrast(
        &self,
        contrast: &PreregisteredAblationContrast,
    ) -> AblationContrastVerdict {
        AcalMonitorService::evaluate_ablation_contrast(self, contrast)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_bridge::{
        AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalProcessObservationIpc, AcalProvenance,
        AcalSelfReportIpc, ACAL_IPC_SCHEMA_VERSION,
    };

    fn sample_hw_confirmado() -> AcalTelemetryIpc {
        AcalTelemetryIpc {
            schema_version: ACAL_IPC_SCHEMA_VERSION.into(),
            provenance: AcalProvenance::HardwareAttested {
                attestation_digest:
                    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            },
            tau_status: AcalTauLabel::Confirmado,
            modeling_scope: "ProcessDynamics".into(),
            observation: AcalProcessObservationIpc {
                step_index: 0,
                competing_signals: vec![AcalCompetingSignalIpc {
                    signal_id: "sig-anchor".into(),
                    label: "anchor".into(),
                    salience_bps: 7_500,
                    noise_level: 0.08,
                }],
                attended_focus_id: "sig-anchor".into(),
                actual_focus_share_bps: 10_000,
                actual_competition_bps: 0,
                actual_transition: "Acquire".into(),
                first_order_task_succeeded: true,
            },
            self_report: AcalSelfReportIpc {
                modeling_scope: "ProcessDynamics".into(),
                reported_focus_id: Some("sig-anchor".into()),
                reported_focus_share_bps: 10_000,
                reported_competition_bps: 0,
                reported_transition: "Acquire".into(),
                process_confidence_bps: Some(8_500),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            },
            broadcast_event: AcalBroadcastEventIpc {
                broadcast_id: "sig-anchor".into(),
                source_module: "arkhe-runtime-python".into(),
                salience_bps: 7_500,
                noise_level: 0.08,
                effective_noise: 0.04,
                calibrated_confidence_bps: Some(7_000),
                broadcast_active: true,
                metacognition_active: true,
            },
            focus_dwell_steps: 1,
            focus_transitions_tracked: 0,
            signature_mldsa65: None,
            signer_key_id: None,
            nonce: None,
            fips204_context: None,
        }
    }

    #[test]
    fn unsigned_or_replayed_acal_ipc_never_promotes_to_confirmado() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x5Au8; 32]);
        let service =
            AcalMonitorService::new().with_trusted_signer("tee-signer-1", pk.to_bytes().to_vec());

        // 1. Envelope HardwareAttested sem assinatura ML-DSA-65 degrada para INDETERMINADO.
        let unsigned = sample_hw_confirmado();
        let report_unsigned = service
            .ingest_acal_telemetry(&unsigned)
            .expect("ingestão fail-closed deve degradar sem pânico");
        assert_eq!(report_unsigned.tau_status, AcalTauLabel::Indeterminado);
        assert_eq!(
            service.snapshot().last_tau_label.as_deref(),
            Some("INDETERMINADO")
        );

        // 2. Envelope assinado com contexto FIPS 204 vazio ou incorreto degrada para INDETERMINADO.
        let mut wrong_ctx = sample_hw_confirmado();
        wrong_ctx
            .sign_mldsa65("tee-signer-1", 1, &sk)
            .expect("assinatura válida");
        wrong_ctx.fips204_context = Some(String::new());
        let report_bad_ctx = service
            .ingest_acal_telemetry(&wrong_ctx)
            .expect("contexto vazio deve degradar");
        assert_eq!(report_bad_ctx.tau_status, AcalTauLabel::Indeterminado);

        // 3. Envelope assinado por signer não registrado degrada para INDETERMINADO.
        let (_, other_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0xA5u8; 32]);
        let mut untrusted = sample_hw_confirmado();
        untrusted
            .sign_mldsa65("unknown-signer", 1, &other_sk)
            .expect("assinatura");
        let report_untrusted = service
            .ingest_acal_telemetry(&untrusted)
            .expect("signer desconhecido deve degradar");
        assert_eq!(report_untrusted.tau_status, AcalTauLabel::Indeterminado);

        // 4. Envelope legitimamente assinado com ML-DSA-65 + contexto FIPS 204 + nonce=1 promove para CONFIRMADO.
        let mut signed_n1 = sample_hw_confirmado();
        signed_n1
            .sign_mldsa65("tee-signer-1", 1, &sk)
            .expect("assinatura ML-DSA-65 válida");
        let report_n1 = service
            .ingest_acal_telemetry(&signed_n1)
            .expect("envelope assinado com nonce inédito deve ser aceito");
        assert_eq!(report_n1.tau_status, AcalTauLabel::Confirmado);
        assert_eq!(
            service.snapshot().last_tau_label.as_deref(),
            Some("CONFIRMADO")
        );

        // 5. Replay exato do mesmo envelope (nonce=1) NUNCA promove para CONFIRMADO.
        let report_replay = service
            .ingest_acal_telemetry(&signed_n1)
            .expect("replay deve degradar para INDETERMINADO");
        assert_eq!(report_replay.tau_status, AcalTauLabel::Indeterminado);

        // 6. Payload adulterado com nonce=2 degrada e NÃO consome o nonce=2.
        let mut tampered_n2 = sample_hw_confirmado();
        tampered_n2
            .sign_mldsa65("tee-signer-1", 2, &sk)
            .expect("assinatura");
        tampered_n2.focus_dwell_steps = 999;
        let report_tampered = service
            .ingest_acal_telemetry(&tampered_n2)
            .expect("payload adulterado deve degradar");
        assert_eq!(report_tampered.tau_status, AcalTauLabel::Indeterminado);

        // 7. Envelope legítimo com nonce=2 ainda é aceito como CONFIRMADO.
        let mut signed_n2 = sample_hw_confirmado();
        signed_n2
            .sign_mldsa65("tee-signer-1", 2, &sk)
            .expect("assinatura ML-DSA-65 válida para nonce=2");
        let report_n2 = service
            .ingest_acal_telemetry(&signed_n2)
            .expect("nonce=2 legítimo deve promover para CONFIRMADO");
        assert_eq!(report_n2.tau_status, AcalTauLabel::Confirmado);
    }

    #[test]
    fn sync_ablation_metrics_preregisters_ood_distance_as_nan_until_evaluated() {
        let service = AcalMonitorService::new();
        service.sync_ablation_metrics();

        let rendered_before = arkhe_observability::render_metrics();
        let distance_line = rendered_before
            .lines()
            .find(|line| {
                line.starts_with(ACAL_OOD_DISTANCE_METRIC)
                    && line.contains(&format!("{LABEL_SERVICE}=\"{ACAL_SERVICE_LABEL}\""))
            })
            .expect("arkhe_acal_ood_distance deve estar pré-registrado em GET /metrics");
        let raw_value = distance_line
            .split_whitespace()
            .last()
            .expect("linha Prometheus deve conter valor");
        let parsed: f64 = raw_value
            .parse()
            .expect("valor de arkhe_acal_ood_distance deve ser parseável como f64");
        assert!(
            parsed.is_nan(),
            "arkhe_acal_ood_distance deve iniciar em NaN (não avaliado), jamais fingindo 0.0: linha=`{distance_line}`"
        );

        assert!(
            rendered_before.lines().any(|line| {
                line.starts_with(ACAL_OOD_HOLD_TOTAL_METRIC)
                    && line.contains(&format!("{LABEL_SERVICE}=\"{ACAL_SERVICE_LABEL}\""))
            }),
            "arkhe_acal_ood_hold_total deve estar pré-registrado em GET /metrics:\n{rendered_before}"
        );

        // Após uma avaliação real, uma nova chamada a sync_ablation_metrics não deve sobrescrever com NaN.
        let _ = service.evaluate_ood_regime(0.25, 0.50);
        service.sync_ablation_metrics();
        let rendered_after = arkhe_observability::render_metrics();
        let after_line = rendered_after
            .lines()
            .find(|line| {
                line.starts_with(ACAL_OOD_DISTANCE_METRIC)
                    && line.contains(&format!("{LABEL_SERVICE}=\"{ACAL_SERVICE_LABEL}\""))
            })
            .expect("arkhe_acal_ood_distance deve permanecer presente após evaluate_ood_regime");
        let after_val: f64 = after_line
            .split_whitespace()
            .last()
            .expect("linha Prometheus deve conter valor")
            .parse()
            .expect("valor pós-avaliação deve ser f64");
        assert!(
            (after_val - 0.25).abs() < 1e-9,
            "sync_ablation_metrics não deve sobrescrever distância já avaliada com NaN: linha=`{after_line}`"
        );
    }

    #[test]
    fn poisoned_state_latches_fail_closed_and_blocks_subsequent_mutations() {
        let service = AcalMonitorService::new();
        assert!(!service.is_corrupted_latched());
        assert!(service.is_epistemically_healthy().is_ok());

        service.poison_state_for_test();

        let err = service
            .is_epistemically_healthy()
            .expect_err("envenenamento de state deve falhar fechado");
        assert!(err.starts_with("FAIL_CLOSED:"), "erro inesperado: {err}");
        assert!(service.is_corrupted_latched());

        // Snapshot publicado passa a refletir estado corrompido fail-closed.
        let snap = service.snapshot();
        assert!(!snap.schema_active);
        assert!(!snap.process_model_active);
        assert!(!snap.broadcast_active);
        assert!(!snap.metacognition_active);
        assert_eq!(snap.last_tau_label.as_deref(), Some("HOLD"));
        assert!(snap.validate_epistemic_health().is_err());

        // Mutações subsequentes são bloqueadas sem pânico e preservam a trava permanente.
        assert!(!service.lesion_metacognition());
        assert!(!service.lesion_broadcast());
        assert!(!service.lesion_attention_schema());
        assert!(!service.lesion_process_self_model());
        assert!(service
            .ingest_acal_telemetry(&sample_hw_confirmado())
            .is_err());
        let ood = service.evaluate_ood_regime(0.01, 0.50);
        assert_eq!(ood.state, RegimeShiftState::HoldOod);
        let route_obs = service.observe_cognitive_route_step(
            "/v1/cognition/simulate",
            Digest32([0x11; 32]),
            None,
        );
        assert_eq!(route_obs.tau_label, "HOLD");
        assert!(!route_obs.metacognition_active);
        assert!(service.is_corrupted_latched());
        assert!(service.is_epistemically_healthy().is_err());
    }

    #[test]
    fn poisoned_published_snapshot_latches_fail_closed_and_blocks_state_mutations() {
        let service = AcalMonitorService::new();
        assert!(!service.is_corrupted_latched());
        assert!(service.is_epistemically_healthy().is_ok());

        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = service.published_snapshot.write().unwrap();
                    panic!("simulated poison on AcalMonitorService published_snapshot");
                })
                .join();
        });

        let err = service
            .is_epistemically_healthy()
            .expect_err("envenenamento de published_snapshot deve falhar fechado");
        assert!(err.starts_with("FAIL_CLOSED:"), "erro inesperado: {err}");
        assert!(service.is_corrupted_latched());
        assert!(service.lock_state_read().is_none());
        assert!(service.lock_state_write().is_none());
        assert!(service
            .ingest_acal_telemetry(&sample_hw_confirmado())
            .is_err());
    }
}
