//! Esquema IPC JSON cross-language e trait adaptador ablatável do protocolo ACAL.
//!
//! Define exclusivamente o contrato de interface entre `cognition/arkhe-runtime`
//! (Python) e `orchestration/arkhe-runtime` (Rust) para rastreamento de Attention
//! Schema (AST) e acoplamento GWT+HOT, preservando o `ContainmentGate` como único
//! portão de autorização e mantendo disciplina epistemológica explícita (`τ`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão canônica do esquema IPC JSON para telemetria ACAL entre Python e Rust.
pub const ACAL_IPC_SCHEMA_VERSION: &str = "acal-ipc/v1";

/// Rótulo epistemológico explícito (`τ`) associado a cada telemetria ou métrica ACAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcalTauLabel {
    #[serde(rename = "CONFIRMADO")]
    Confirmado,
    #[serde(rename = "REPORTADO")]
    Reportado,
    #[serde(rename = "DERIVADO")]
    Derivado,
    #[serde(rename = "HIPÓTESE")]
    Hipotese,
    #[serde(rename = "NÃO ENCONTRADO")]
    NaoEncontrado,
}

impl AcalTauLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPÓTESE",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
        }
    }
}

/// Modo de lesão controlada solicitável via ponte IPC somente leitura.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcalLesionMode {
    #[default]
    None,
    Metacognition,
    Broadcast,
    AttentionSchema,
    ProcessSelfModel,
}

impl AcalLesionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Metacognition => "metacognition",
            Self::Broadcast => "broadcast",
            Self::AttentionSchema => "attention_schema",
            Self::ProcessSelfModel => "process_self_model",
        }
    }
}

/// Sinal competidor serializado no payload IPC ACAL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalCompetingSignalIpc {
    pub signal_id: String,
    pub label: String,
    pub salience_bps: u16,
    pub noise_level: f64,
}

/// Observação de primeira ordem do processo atencional exportada pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalProcessObservationIpc {
    pub step_index: u64,
    pub competing_signals: Vec<AcalCompetingSignalIpc>,
    pub attended_focus_id: String,
    pub actual_focus_share_bps: u16,
    pub actual_competition_bps: u16,
    pub actual_transition: String,
    pub first_order_task_succeeded: bool,
}

/// Auto-relato metacognitivo do processo atencional exportado pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalSelfReportIpc {
    pub modeling_scope: String,
    pub reported_focus_id: Option<String>,
    pub reported_focus_share_bps: u16,
    pub reported_competition_bps: u16,
    pub reported_transition: String,
    pub process_confidence_bps: Option<u16>,
    pub schema_active: bool,
    pub process_model_active: bool,
    pub reported_dwell_steps: u64,
}

/// Evento de broadcast GWT+HOT exportado pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalBroadcastEventIpc {
    pub broadcast_id: String,
    pub source_module: String,
    pub salience_bps: u16,
    pub noise_level: f64,
    pub effective_noise: f64,
    pub calibrated_confidence_bps: Option<u16>,
    pub broadcast_active: bool,
    pub metacognition_active: bool,
}

/// Payload IPC estruturado contendo a telemetria ACAL completa de um ciclo cognitivo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalTelemetryIpc {
    pub schema_version: String,
    pub tau_status: AcalTauLabel,
    pub modeling_scope: String,
    pub observation: AcalProcessObservationIpc,
    pub self_report: AcalSelfReportIpc,
    pub broadcast_event: AcalBroadcastEventIpc,
    pub focus_dwell_steps: u64,
    pub focus_transitions_tracked: u64,
}

/// Erro fail-closed ao validar ou ingerir um payload IPC ACAL malformado.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AcalSchemaError {
    #[error("versão de esquema ACAL inválida: esperado '{expected}', observado '{observed}'")]
    InvalidSchemaVersion { expected: String, observed: String },
    #[error("campo ACAL malformado: {0}")]
    MalformedField(String),
}

/// Resumo determinístico da ingestão de telemetria ACAL em um adaptador Rust.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalBridgeIngestReport {
    pub tau_status: AcalTauLabel,
    pub modeling_scope: String,
    pub broadcast_attended: bool,
    pub effective_noise: f64,
    pub calibrated_confidence_bps: Option<u16>,
    pub exceeds_noise_threshold: bool,
    pub reported_focus_share_bps: u16,
    pub reported_competition_bps: u16,
    pub reported_transition: String,
    pub process_confidence_bps: Option<u16>,
    pub schema_active: bool,
    pub process_model_active: bool,
    pub focus_dwell_steps: u64,
    pub focus_transitions_tracked: u64,
}

/// Contrato adaptador Rust ablatável para ingestão de telemetria ACAL via ponte IPC.
///
/// Expõe os quatro hooks explícitos de lesão exigidos pelo protocolo ACAL
/// (`lesion_metacognition`, `lesion_broadcast`, `lesion_attention_schema` e
/// `lesion_process_self_model`) para permitir testes diferenciais e controle
/// negativo em consumidores.
pub trait AcalBridgeAdapter {
    /// Valida e ingere a telemetria ACAL recebida da ponte Python/Rust em modo fail-closed.
    fn ingest_acal_telemetry(
        &mut self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError>;

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    fn lesion_metacognition(&mut self) -> bool;

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    fn lesion_broadcast(&mut self) -> bool;

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    fn lesion_attention_schema(&mut self) -> bool;

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    fn lesion_process_self_model(&mut self) -> bool;
}
