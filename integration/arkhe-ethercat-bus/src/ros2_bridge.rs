//! Contrato de fronteira fail-closed para ponte ROS 2 (`ros2_bridge.rs`):
//! - Publicação estritamente read-only de telemetria (`/joint_states`, `/imu`, `/tf`, `/arkhe/safety_state`).
//! - Bloqueio fail-closed de qualquer comando entrante de tópico ROS 2 que não passe pela
//!   validação criptográfica do `AuthorizedActionExecutor` (`ProceedToken` Ed25519) e pelos
//!   clamps/interlocks do `SafetyPlane33Dof` (rejeitando `NaN`, timestamp obsoleto `> 10 ms`
//!   ou ausência/invalidez de token de autorização).

use crate::actuators::JointCommand;
use crate::mcap_export::{
    FoxgloveImuMessage, FoxgloveJointStatesMessage, FoxgloveQuaternion, FoxgloveTimestamp,
    FoxgloveVector3, SafetyPlaneStateMessage, TelemetrySampleBundle,
};
use arkhe_safety_core::{ClampedJointCommand, WatchdogStage, DOF_COUNT};
use arkhe_safety_mcu::ProceedToken;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Idade máxima permitida para comandos entrantes de tópicos ROS 2 (10 ms em nanossegundos).
pub const MAX_ROS2_COMMAND_AGE_NS: u64 = 10_000_000;

/// Tópico ROS 2 de transformações geométricas (`/tf`).
pub const TOPIC_TF: &str = "/tf";

/// Tópicos ROS 2 publicados em modo estritamente read-only pela ponte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ros2Topic {
    JointStates,
    Imu,
    Tf,
    SafetyState,
}

impl Ros2Topic {
    /// Retorna o nome canônico do tópico ROS 2.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JointStates => "/joint_states",
            Self::Imu => "/imu",
            Self::Tf => "/tf",
            Self::SafetyState => "/arkhe/safety_state",
        }
    }
}

/// Transformação geométrica simplificada publicada no tópico `/tf`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ros2TfTransform {
    pub timestamp: FoxgloveTimestamp,
    pub parent_frame_id: String,
    pub child_frame_id: String,
    pub translation: FoxgloveVector3,
    pub rotation: FoxgloveQuaternion,
}

/// Carga útil tipada publicada em modo read-only pela ponte ROS 2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Ros2TelemetryPayload {
    JointStates(FoxgloveJointStatesMessage),
    Imu(FoxgloveImuMessage),
    Tf(Ros2TfTransform),
    SafetyState(SafetyPlaneStateMessage),
}

/// Quadro de telemetria publicado em modo read-only em um tópico ROS 2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ros2PublishedFrame {
    pub topic: Ros2Topic,
    pub publish_time_ns: u64,
    pub payload: Ros2TelemetryPayload,
}

/// Comando externo recebido de um tópico ROS 2 sujeito à barreira fail-closed.
#[derive(Debug, Clone)]
pub struct IncomingRos2Command {
    /// Tópico de origem do comando ROS 2 (ex.: `"/joint_trajectory_controller/commands"`).
    pub source_topic: String,
    /// Sequência monotônica da mensagem recebida.
    pub sequence: u64,
    /// Carimbo temporal de geração do comando em nanossegundos monotônicos.
    pub timestamp_ns: u64,
    /// Tempo decorrido desde o último heartbeat válido no `SafetyPlane33Dof` (ms).
    pub elapsed_since_heartbeat_ms: u64,
    /// Token Ed25519 emitido pelo `AuthorizedActionExecutor`; obrigatório (fail-closed se `None`).
    pub proceed_token: Option<ProceedToken>,
    /// Vetor de comandos articulares para os 33 DOF.
    pub commands: Vec<JointCommand>,
}

/// Comando validado criptograficamente e submetido aos clamps pré-PWM do [`arkhe_safety_core::SafetyPlane33Dof`].
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedCommand {
    pub source_topic: String,
    pub sequence: u64,
    pub intent_digest: [u8; 32],
    pub token_nonce: u64,
    pub watchdog_stage: WatchdogStage,
    pub clamped_joints_count: usize,
    pub clamped_commands: [ClampedJointCommand; DOF_COUNT],
}

/// Motivo explícito de rejeição fail-closed pela fronteira ROS 2.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BridgeRejectReason {
    #[error("tópico de comando ROS 2 vazio ou inválido")]
    InvalidSourceTopic,
    #[error("esperados exatamente {expected} comandos articulares, recebidos {actual}")]
    InvalidJointCount { expected: usize, actual: usize },
    #[error("comando ROS 2 contém valor não finito (NaN/Inf) na junta de índice {joint_index}")]
    NonFiniteCommand { joint_index: usize },
    #[error("comando ROS 2 obsoleto: idade {age_ns} ns excede o limite de {max_age_ns} ns")]
    StaleTimestamp { age_ns: u64, max_age_ns: u64 },
    #[error("timestamp do comando ROS 2 está no futuro ({command_ns} ns > {now_ns} ns)")]
    FutureTimestamp { command_ns: u64, now_ns: u64 },
    #[error("comando ROS 2 rejeitado fail-closed por ausência de ProceedToken de autorização")]
    MissingAuthorizationToken,
    #[error("intent_digest do ProceedToken diverge do payload do comando ROS 2")]
    IntentDigestMismatch,
    #[error("ProceedToken expirado (now_ms={now_ms}, expires_at_ms={expires_at_ms})")]
    ExpiredAuthorizationToken { now_ms: u64, expires_at_ms: u64 },
    #[error("assinatura Ed25519 do ProceedToken inválida")]
    InvalidAuthorizationToken,
    #[error("nonce {nonce} do ProceedToken já foi consumido (proteção anti-replay)")]
    ReplayedAuthorizationNonce { nonce: u64 },
    #[error("E-stop físico ativo no SafetyPlane33Dof (bloqueio irrevogável)")]
    HardwareEStopActive,
    #[error("SafetyPlane33Dof em estado DeEnergized: atuação bloqueada fail-closed")]
    SafetyPlaneDeEnergized,
    #[error("telemetria inválida para publicação read-only: {detail}")]
    InvalidTelemetrySnapshot { detail: String },
}

/// Contrato da fronteira ROS 2 com publicação read-only e ingestão de comandos fail-closed.
pub trait Ros2BridgeBoundary {
    /// Publica um snapshot de telemetria nos tópicos read-only (`/joint_states`, `/imu`, `/tf`, `/arkhe/safety_state`).
    fn publish_telemetry(
        &mut self,
        sample: &TelemetrySampleBundle,
    ) -> Result<Vec<Ros2PublishedFrame>, BridgeRejectReason>;

    /// Avalia um comando externo de tópico ROS 2 em modo estritamente fail-closed.
    ///
    /// Só retorna `Ok(AuthorizedCommand)` quando o comando é finito, fresco (`<= 10 ms`),
    /// possui `ProceedToken` Ed25519 válido/não-replayed vinculado ao payload e é aprovado
    /// pelo [`arkhe_safety_core::SafetyPlane33Dof`].
    fn ingest_external_command(
        &mut self,
        command: &IncomingRos2Command,
        now_ns: u64,
    ) -> Result<AuthorizedCommand, BridgeRejectReason>;
}
