//! Executor híbrido de ações autorizadas (`AuthorizedActionExecutor`) para laços de controle
//! de atuadores em tempo real.
//!
//! Ordem normativa obrigatória:
//! `fail-closed watchdog/kill switch -> safety (MCU) -> token -> nonce (journal mmap) -> dispatch`.
//!
//! Integra-se diretamente a:
//! - [`McuSafetyPlaneClient`] sobre o protocolo de `arkhe-safety-mcu` (`CanFdIntentFrame`,
//!   `ProceedToken`, `EtherCatMailboxReceipt`), atendendo integralmente `CG-7`;
//! - journal binário append-only pré-alocado [`MmapNonceJournal`] com CRC32C e `fdatasync`
//!   síncrono pré-despacho (`UNCERTAIN -> COMPLETED`), com projetor secundário SQLite para
//!   reconciliação (`list_uncertain`);
//! - verificação assimétrica Ed25519 via [`Ed25519AuthorizationStore`];
//! - despacho opcional para barramento EtherCAT de 33 DOF via [`EtherCatMailboxDispatcher`]
//!   (`#[cfg(feature = "ethercat-dispatch")]`);
//! - kill switch global fail-closed de `broker_sqlite` (`InitialKillSwitchMode::Halted`,
//!   `AuthenticatedOperator`, `GlobalKillSwitchState`) e modelo formal
//!   `kill_switch_model::evaluate_kill_switch`.

pub use crate::broker_sqlite::{
    AuthenticatedOperator, GlobalKillSwitchState, InitialKillSwitchMode,
};
pub use crate::journal_sink::{
    shm_journal_path_for_disk, JournalSink, JournalSinkConfig, JournalSinkTelemetry,
    ShmDiskCheckpointSink, CHECKPOINT_QUEUE_OVERFLOW_ERROR, DEFAULT_CHECKPOINT_QUEUE_MAX_ENTRIES,
    JOURNAL_SHM_DIR_ENV,
};
use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
pub use crate::kill_switch_shm::{
    kill_switch_shm_path_for_db, pack_epoch_state, unpack_epoch_state,
    update_cross_process_kill_switch, KillSwitchPageReader, KillSwitchShm, KillSwitchShmError,
};
#[cfg(unix)]
pub use crate::mcu_unix_transport::UnixSocketMcuServer;
pub use crate::mcu_unix_transport::{
    UnixSocketMcuTransport, MCU_GOVERNANCE_SIGNING_KEY_FILE_ENV,
    MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV, MCU_VERIFYING_KEY_FILE_ENV, MCU_VERIFYING_KEY_HEX_ENV,
};
use crate::rt_frame_shm::{rt_frame_shm_path_for_journal, RtFrameKind, RtFrameShm};
use arkhe_core::Digest32;
#[cfg(feature = "ethercat-dispatch")]
use arkhe_ethercat_types::{
    JointCommand, JointId, NonBlockingBusMailbox, OperationMode, DOF_COUNT,
};
pub use arkhe_gate::{
    SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, SafetyRejection, WatchdogStage,
    REJECTED_AUTHORITY_VIOLATION,
};
pub use arkhe_metacognition::{
    AccessMarker, AttendedStatus, BroadcastEvent, BroadcastToMetacognition, LesionReport,
    TauEpistemicStatus, NOISE_THRESHOLD,
};
pub use arkhe_safety_core::{canonical_joint_actuator_id, CANONICAL_JOINT_ACTUATOR_IDS};
use arkhe_safety_mcu::REJECTED_INVALID_JOINT_INDEX;
use arkhe_safety_mcu::{
    compute_mcu_session_handshake_digest, compute_mcu_session_receipt_digest,
    derive_mcu_session_keys, x25519_public_key_from_secret, x25519_shared_secret, ActuatorTopology,
    BrakeState, CanFdCommandKind, CanFdIntentFrame, ClampedJointCommand, CycleOutcome,
    DualChannelAdmitReceipt, DualChannelTorqueSample, EtherCatMailboxReceipt,
    JointActuationCommand, McuCommandError, McuEstablishedSession, McuSessionMacState,
    ProceedToken, DOF_COUNT as MCU_DOF_COUNT, UPPER_DOF_COUNT as MCU_UPPER_DOF_COUNT,
};
#[cfg(any(test, feature = "test-utils"))]
use arkhe_safety_mcu::{FastSessionSnapshot, SafetyLayer, SafetyMcuController};
use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha512};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-utils"))]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

/// Separação de domínio BLAKE3 para o vínculo canônico `(proposal_hash, state_hash, nonce, context_id)`.
pub const AAE_BINDING_DOMAIN: &[u8] = b"AKG:AAE:BINDING:v1\0";

/// Separação de domínio para a assinatura Ed25519 do token de autorização.
pub const AAE_TOKEN_SIGNATURE_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-ED25519:v1\0";

/// Tamanho fixo do payload assinado pelo token Ed25519 (`domínio + binding[32] + expires_at_ns[8]`).
const AAE_TOKEN_SIGNING_PAYLOAD_LEN: usize = AAE_TOKEN_SIGNATURE_DOMAIN.len() + 32 + 8;

/// Número de shards independentes na tabela concorrente de nonces em memória.
const NONCE_SHARDS: usize = 64;

/// Estado atômico espelhado do kill switch global.
const KS_DISENGAGED: u8 = 0;
const KS_ENGAGED: u8 = 1;
const KS_UNAVAILABLE: u8 = 2;

/// Limite superior padrão do período/jitter do loop de controle a 1 kHz (`1_000_000` ns = 1 ms).
pub const DEFAULT_MAX_CONTROL_LOOP_NS: u64 = 1_000_000;

/// Borda inferior padrão da janela assíncrona de percepção (`14_000_000` ns = 14 ms).
pub const DEFAULT_MIN_PERCEPTION_WINDOW_NS: u64 = 14_000_000;

/// Limite superior padrão de frescor/idade da percepção assíncrona (`25_000_000` ns = 25 ms).
pub const DEFAULT_MAX_PERCEPTION_AGE_NS: u64 = 25_000_000;

/// Códigos normativos de bloqueio retornados pelo `AuthorizedActionExecutor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockedCode {
    BlockedSafetyViolation,
    BlockedEnvelopeBreach,
    BlockedInvalidToken,
    BlockedStateMutated,
    BlockedReplayNonce,
    BlockedKillSwitch,
    BlockedDependencyUnavailable,
    BlockedDispatchFailed,
}

impl BlockedCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockedSafetyViolation => "BLOCKED_SAFETY_VIOLATION",
            Self::BlockedEnvelopeBreach => "BLOCKED_ENVELOPE_BREACH",
            Self::BlockedInvalidToken => "BLOCKED_INVALID_TOKEN",
            Self::BlockedStateMutated => "BLOCKED_STATE_MUTATED",
            Self::BlockedReplayNonce => "BLOCKED_REPLAY_NONCE",
            Self::BlockedKillSwitch => "BLOCKED_KILL_SWITCH",
            Self::BlockedDependencyUnavailable => "BLOCKED_DEPENDENCY_UNAVAILABLE",
            Self::BlockedDispatchFailed => "BLOCKED_DISPATCH_FAILED",
        }
    }
}

/// Classificação canônica de violação do envelope operacional dual-latency (zero alocação).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EnvelopeBreachKind {
    /// Parâmetros do envelope inválidos ou inconsistentes (rejeição fail-closed).
    InvalidEnvelopeConfig,
    /// Regressão detectada no relógio monotônico de telemetria.
    MonotonicClockRegression,
    /// Período/jitter do loop de controle excedeu o teto de 1 kHz (`<= 1_000_000` ns).
    ControlLoopJitterExceeded,
    /// Idade do quadro de percepção assíncrona excedeu o teto de frescor (`<= 25_000_000` ns).
    StalePerception,
}

impl EnvelopeBreachKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidEnvelopeConfig => "INVALID_ENVELOPE_CONFIG",
            Self::MonotonicClockRegression => "MONOTONIC_CLOCK_REGRESSION",
            Self::ControlLoopJitterExceeded => "CONTROL_LOOP_JITTER_EXCEEDED",
            Self::StalePerception => "STALE_PERCEPTION",
        }
    }
}

/// Amostra de telemetria de latência estritamente derivada de relógio monotônico (em nanossegundos).
///
/// Rejeita uso de relógio de parede sujeito a NTP e não realiza alocações de heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyTelemetrySample {
    /// Instante monotônico atual da avaliação na fronteira do executor (ns).
    pub monotonic_now_ns: u64,
    /// Instante monotônico do último ciclo válido do loop de controle de 1 kHz (ns).
    pub last_control_tick_ns: u64,
    /// Instante monotônico de captura do quadro mais recente de percepção assíncrona (ns).
    pub last_perception_ns: u64,
}

impl LatencyTelemetrySample {
    /// Constrói uma amostra a partir de carimbos diretos de relógio monotônico em nanossegundos.
    #[inline]
    pub const fn from_monotonic_timestamps(
        monotonic_now_ns: u64,
        last_control_tick_ns: u64,
        last_perception_ns: u64,
    ) -> Self {
        Self {
            monotonic_now_ns,
            last_control_tick_ns,
            last_perception_ns,
        }
    }

    /// Constrói uma amostra monotônica sintética a partir dos intervalos decorridos em nanossegundos.
    #[inline]
    pub const fn from_elapsed_ns(control_loop_elapsed_ns: u64, perception_age_ns: u64) -> Self {
        let monotonic_now_ns = if control_loop_elapsed_ns >= perception_age_ns {
            control_loop_elapsed_ns
        } else {
            perception_age_ns
        };
        Self {
            monotonic_now_ns,
            last_control_tick_ns: monotonic_now_ns - control_loop_elapsed_ns,
            last_perception_ns: monotonic_now_ns - perception_age_ns,
        }
    }
}

/// Envelope operacional dual-latency da arquitetura humanoide em tempo real.
///
/// Garante que a atuação só ocorra dentro do envelope qualificado:
/// - loop de controle de 1 kHz com período/jitter `<= max_control_loop_ns` (`1_000_000` ns);
/// - janela assíncrona de percepção `min_perception_window_ns..=max_perception_age_ns`
///   (`14_000_000..=25_000_000` ns), bloqueando qualquer percepção com idade `> max_perception_age_ns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualLatencyEnvelope {
    pub max_control_loop_ns: u64,
    pub min_perception_window_ns: u64,
    pub max_perception_age_ns: u64,
}

impl Default for DualLatencyEnvelope {
    #[inline]
    fn default() -> Self {
        Self {
            max_control_loop_ns: DEFAULT_MAX_CONTROL_LOOP_NS,
            min_perception_window_ns: DEFAULT_MIN_PERCEPTION_WINDOW_NS,
            max_perception_age_ns: DEFAULT_MAX_PERCEPTION_AGE_NS,
        }
    }
}

impl DualLatencyEnvelope {
    /// Cria um envelope dual-latency explícito em nanossegundos.
    #[inline]
    pub const fn new(
        max_control_loop_ns: u64,
        min_perception_window_ns: u64,
        max_perception_age_ns: u64,
    ) -> Self {
        Self {
            max_control_loop_ns,
            min_perception_window_ns,
            max_perception_age_ns,
        }
    }

    /// Valida de forma canônica, O(1) e sem alocações se `sample` está contida no envelope.
    #[inline]
    pub const fn validate_sample(
        &self,
        sample: LatencyTelemetrySample,
    ) -> Result<(), EnvelopeBreachKind> {
        if self.max_control_loop_ns == 0
            || self.max_perception_age_ns == 0
            || self.min_perception_window_ns > self.max_perception_age_ns
        {
            return Err(EnvelopeBreachKind::InvalidEnvelopeConfig);
        }
        if sample.monotonic_now_ns < sample.last_control_tick_ns
            || sample.monotonic_now_ns < sample.last_perception_ns
        {
            return Err(EnvelopeBreachKind::MonotonicClockRegression);
        }
        let control_elapsed_ns = sample.monotonic_now_ns - sample.last_control_tick_ns;
        if control_elapsed_ns > self.max_control_loop_ns {
            return Err(EnvelopeBreachKind::ControlLoopJitterExceeded);
        }
        let perception_age_ns = sample.monotonic_now_ns - sample.last_perception_ns;
        if perception_age_ns > self.max_perception_age_ns {
            return Err(EnvelopeBreachKind::StalePerception);
        }
        Ok(())
    }
}

impl fmt::Display for BlockedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classificação explícita de reversibilidade de efeitos colaterais de uma ação (`AAE-3`).
///
/// Alinhada ao contrato consolidado de reversibilidade: todo comando físico de atuador
/// é classificado de forma fail-closed como [`Self::Irreversible`], exigindo registro
/// pré-execução (`Prepare`/`Uncertain`) e bloqueio de rollback em memória.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EffectReversibility {
    /// Efeito estritamente local e reversível em memória antes de qualquer despacho físico.
    ReversibleInMemory = 1,
    /// Efeito compensável por ação explícita de compensação (bloqueia rollback silencioso em memória).
    Compensatable = 2,
    /// Efeito físico irreversível (padrão conservador fail-closed para todo comando de atuador).
    #[default]
    Irreversible = 3,
}

impl EffectReversibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReversibleInMemory => "ReversibleInMemory",
            Self::Compensatable => "Compensatable",
            Self::Irreversible => "Irreversible",
        }
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ReversibleInMemory),
            2 => Some(Self::Compensatable),
            3 => Some(Self::Irreversible),
            _ => None,
        }
    }

    pub fn from_persisted(raw: &str) -> Result<Self, String> {
        match raw {
            "ReversibleInMemory" => Ok(Self::ReversibleInMemory),
            "Compensatable" => Ok(Self::Compensatable),
            "Irreversible" => Ok(Self::Irreversible),
            other => Err(format!(
                "classificação EffectReversibility inválida no armazenamento: '{other}'"
            )),
        }
    }

    /// Indica se o efeito admite rollback em memória após reserva pré-execução.
    pub const fn allows_in_memory_rollback(self) -> bool {
        matches!(self, Self::ReversibleInMemory)
    }

    /// Indica se tentativas de rollback exigem rota explícita de parada segura física.
    pub const fn requires_safe_stop_on_rollback(self) -> bool {
        !self.allows_in_memory_rollback()
    }
}

impl fmt::Display for EffectReversibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resultado normativo de recuperação/reconciliação de efeitos irreversíveis após `Prepare`/`Uncertain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrreversibleRecoveryOutcome {
    /// Rollback em memória bloqueado fail-closed; exige parada segura física e reconciliação explícita.
    SafeStopRequired {
        nonce: Digest32,
        proposal_hash: Digest32,
        reversibility: EffectReversibility,
        reason: String,
    },
    /// Parada segura física confirmada e reconciliada de forma durável, preservando o bloqueio de replay.
    ReconciledPhysicalStop {
        nonce: Digest32,
        proposal_hash: Digest32,
        reversibility: EffectReversibility,
        reconciled_by: String,
        reconciled_at_ns: i64,
        reason: String,
    },
}

/// Proposta de comando de atuador enviada pelo controlador.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionProposal {
    pub actuator_id: String,
    /// Índice da junta alvo no barramento de 33 DOF (`0..MCU_DOF_COUNT`).
    pub joint_index: u8,
    pub proposal_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    /// Torque articular solicitado em N·m.
    pub requested_torque_nm: f64,
    /// Velocidade articular solicitada em rad/s.
    pub requested_velocity_radps: f64,
    /// Posição articular solicitada em rad.
    pub requested_position_rad: f64,
    pub payload: Vec<u8>,
}

impl ActionProposal {
    /// Classificação normativa de reversibilidade de todo comando físico de atuador.
    ///
    /// Comandos físicos de atuadores são invariavelmente [`EffectReversibility::Irreversible`]
    /// e nunca podem ser rebaixados para rollback em memória após a fase `Prepare`/`Uncertain`.
    pub const fn effect_reversibility(&self) -> EffectReversibility {
        EffectReversibility::Irreversible
    }
}

/// Comando validado e limitado pela `SafetyPlane` pré-token.
#[derive(Debug, Clone, PartialEq)]
pub struct SafeActuatorCommand {
    pub actuator_id: String,
    pub joint_index: u8,
    pub proposal_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub requested_torque_nm: f64,
    pub applied_torque_nm: f64,
    pub requested_velocity_radps: f64,
    pub applied_velocity_radps: f64,
    pub requested_position_rad: f64,
    pub applied_position_rad: f64,
    pub clamped: bool,
    pub watchdog_stage: WatchdogStage,
    /// Hash criptográfico `receipt_hash` emitido por `SafetyLayer::verify_dual_channel` (`ADR-001`).
    pub dual_channel_receipt_hash: Option<[u8; 32]>,
    pub payload: Vec<u8>,
}

impl SafeActuatorCommand {
    /// Classificação normativa de reversibilidade do comando físico já validado pela `SafetyPlane`.
    pub const fn effect_reversibility(&self) -> EffectReversibility {
        EffectReversibility::Irreversible
    }
}

/// Contrato síncrono da `SafetyPlane` consultada pelo `AuthorizedActionExecutor`
/// obrigatoriamente antes da validação de token e consumo de nonce (`AAE-4`, `CG-2`, `CG-3`, `CG-4`, `CG-7`).
pub trait SafetyPlaneClient: Send + Sync {
    /// Verifica a saúde e conectividade imediata da `SafetyPlane` (fail-closed).
    fn health_check(&self) -> Result<(), (BlockedCode, String)>;

    /// Retorna os limites físicos imutáveis configurados (`CG-3`).
    fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)>;

    /// Retorna os limites físicos individuais imutáveis de todas as 33 juntas (`0..32`, `CG-3`).
    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], (BlockedCode, String)> {
        self.limits().map(|limits| [limits; MCU_DOF_COUNT])
    }

    /// Retorna o estágio atual do watchdog hierárquico (`CG-4`).
    fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)>;

    /// Retorna o total acumulado de violações de autoridade rejeitadas (`CG-3`).
    fn authority_violations(&self) -> Result<u64, (BlockedCode, String)>;

    /// Retorna o total acumulado de ativações de clamp (`CG-2`).
    fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)>;

    /// Encaminha um heartbeat para a `SafetyPlane`, reiniciando o watchdog.
    fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)>;

    /// Avança o watchdog hierárquico sem enviar heartbeat.
    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)>;

    /// Avalia comandos administrativos/de controle (rejeitando `DisableSafetyPlane` e `ModifyLimits`).
    fn evaluate_control_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)>;

    /// Aplica clamps físicos e valida `WatchdogStage` antes da etapa de token e nonce.
    ///
    /// Contrato normativo: `WatchdogStage::DeEnergized` DEVE retornar
    /// `Err((BlockedCode::BlockedSafetyViolation, _))` sem aprovar ou zerar silenciosamente.
    fn enforce(
        &self,
        proposal: &ActionProposal,
        now_ns: i64,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)>;
}

/// Estado durável de uma reserva de nonce no journal binário (`AAE-2`, `AAE-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NonceRecordState {
    /// Nonce reservado e sincronizado na barreira pré-execução (`Prepare`) antes do despacho físico;
    /// resultado externo ainda incerto.
    Uncertain = 1,
    /// Despacho confirmado com sucesso pelo atuador/barramento.
    Completed = 2,
    /// Parada segura física reconciliada explicitamente após estado `Uncertain`, mantendo bloqueio de replay.
    ReconciledSafeStop = 3,
}

impl NonceRecordState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uncertain => "UNCERTAIN",
            Self::Completed => "COMPLETED",
            Self::ReconciledSafeStop => "RECONCILED_SAFE_STOP",
        }
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Uncertain),
            2 => Some(Self::Completed),
            3 => Some(Self::ReconciledSafeStop),
            _ => None,
        }
    }
}

/// Entrada durável gravada no [`DurableNonceJournal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableNonceEntry {
    pub nonce: Digest32,
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub context_id: Digest32,
    pub consumed_at_ns: i64,
    pub state: NonceRecordState,
    pub reversibility: EffectReversibility,
}

/// Registro de ação em estado `UNCERTAIN` exposto para reconciliação segura (`AAE-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncertainActionRecord {
    pub nonce: Digest32,
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub context_id: Digest32,
    pub consumed_at_ns: i64,
    pub reversibility: EffectReversibility,
}

/// Contrato síncrono de persistência durável de nonces com semântica
/// `Prepare/UNCERTAIN -> COMPLETED | RECONCILED_SAFE_STOP` (`AAE-2`, `AAE-3`).
pub trait DurableNonceJournal: Send + Sync {
    /// Verifica saúde do journal (fail-closed em caso de corrupção ou handle encerrado).
    fn health_check(&self) -> Result<(), (BlockedCode, String)>;

    /// Reserva e sincroniza de forma durável (`fdatasync`) o nonce em estado `UNCERTAIN`
    /// (`Prepare`) obrigatoriamente ANTES de chamar `dispatcher.dispatch`.
    fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String>;

    /// Registra de forma durável a transição `UNCERTAIN -> COMPLETED` após sucesso no despacho.
    fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String>;

    /// Registra de forma durável e sincronizada (`fdatasync`) a transição
    /// `UNCERTAIN -> RECONCILED_SAFE_STOP` após confirmação de parada segura física.
    fn mark_reconciled_safe_stop(&self, entry: &DurableNonceEntry) -> Result<(), String>;

    /// Reproduz todas as entradas válidas do journal (verificando integridade fail-closed).
    fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String>;

    /// Lista todas as ações atualmente em estado `UNCERTAIN` para reconciliação.
    fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String>;

    /// Garante sincronização completa do journal em armazenamento durável.
    fn sync_all(&self) -> Result<(), String>;

    /// Marca o journal como indisponível (simulação de falha de dependência `AAE-5`).
    fn abort_handle(&self);
}

/// Erros de transporte ou rejeição retornados pelo barramento CAN FD / MCU (`CG-7`).
#[derive(Debug, Clone, PartialEq)]
pub enum McuTransportError {
    Disconnected(String),
    Timeout(String),
    BusError(String),
    McuRejected(McuCommandError),
}

/// Entrada física dual-channel (`ADR-001`) exigida pela MCU antes de emitir `ADMIT`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DualChannelCycleInput {
    pub brake_state: BrakeState,
    pub torque_samples: [DualChannelTorqueSample; MCU_DOF_COUNT],
    pub sample_now_us: u64,
}

impl DualChannelCycleInput {
    /// Constrói telemetria nominal de 33 DOF (`0..18` QDD, `18..33` SEA) com freio liberado no instante `sample_now_us`.
    #[inline]
    pub fn nominal_at(sample_now_us: u64) -> Self {
        static BASE_SAMPLES: OnceLock<[DualChannelTorqueSample; MCU_DOF_COUNT]> = OnceLock::new();
        let mut torque_samples = *BASE_SAMPLES.get_or_init(|| {
            std::array::from_fn(|idx| {
                let joint_index = idx as u8;
                if idx < MCU_UPPER_DOF_COUNT {
                    DualChannelTorqueSample::new_qdd(joint_index, 0.0, 0, 0.0, 0, 0)
                } else {
                    DualChannelTorqueSample::new_sea(joint_index, 0.0, 0, 0.0, 0, 0)
                }
            })
        });
        for sample in &mut torque_samples {
            sample.sampled_at_us = sample_now_us;
        }
        Self {
            brake_state: BrakeState::Released,
            torque_samples,
            sample_now_us,
        }
    }

    /// Retorna a topologia esperada ADR-001 para o índice de junta informado.
    pub const fn expected_topology_for_joint(joint_index: u8) -> ActuatorTopology {
        if (joint_index as usize) < MCU_UPPER_DOF_COUNT {
            ActuatorTopology::Qdd
        } else {
            ActuatorTopology::Sea
        }
    }
}

/// Abstração de transporte determinístico entre `McuSafetyPlaneClient` e `arkhe-safety-mcu`.
pub trait McuTransport: Send + Sync {
    fn health_check(&self) -> Result<(), McuTransportError>;
    fn limits(&self) -> Result<SafetyLimits, McuTransportError>;
    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], McuTransportError>;
    fn watchdog_stage(&self) -> Result<WatchdogStage, McuTransportError>;
    fn authority_violations(&self) -> Result<u64, McuTransportError>;
    fn clamp_activations(&self) -> Result<u64, McuTransportError>;
    fn mcu_verifying_key(&self) -> Result<VerifyingKey, McuTransportError>;
    fn uptime_ms(&self) -> Result<u64, McuTransportError>;
    fn send_control_frame(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<WatchdogStage, McuTransportError>;
    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, McuTransportError>;
    /// Estabelece sessão autenticada via X25519 + Ed25519 para laços de 1 kHz (`Ok(None)` usa fallback completo).
    fn establish_session(
        &self,
        _frame: &CanFdIntentFrame,
        _client_eph_pk: [u8; 32],
        _now_ns: i64,
    ) -> Result<Option<McuEstablishedSession>, McuTransportError> {
        Ok(None)
    }
    /// Executa ciclo rápido de 33 DOF sob sessão autenticada com verificação dual-channel `ADR-001` (`Ok(None)` usa fallback completo).
    #[allow(clippy::too_many_arguments)]
    fn execute_fast_actuation_cycle(
        &self,
        _session_id: u64,
        _seq: u64,
        _intent_digest: [u8; 32],
        _request_mac: &[u8; 32],
        _requested: &[JointActuationCommand; MCU_DOF_COUNT],
        _dual_channel: &DualChannelCycleInput,
        _now_ns: i64,
    ) -> Result<
        Option<(
            CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
            DualChannelAdmitReceipt,
        )>,
        McuTransportError,
    > {
        Ok(None)
    }
    /// Executa ciclo rápido nominal de junta única (`ADR-001` integral sem cópia de arrays de 33 DOF;
    /// `Ok(None)` usa fallback completo).
    #[allow(clippy::too_many_arguments)]
    fn execute_fast_single_joint_nominal_cycle(
        &self,
        _session_id: u64,
        _seq: u64,
        _intent_digest: [u8; 32],
        _request_mac: &[u8; 32],
        _joint_idx: usize,
        _requested_joint: &JointActuationCommand,
        _sample_now_us: u64,
        _now_ns: i64,
    ) -> Result<
        Option<(CycleOutcome, ClampedJointCommand, DualChannelAdmitReceipt)>,
        McuTransportError,
    > {
        Ok(None)
    }
    /// Executa ciclo completo de 33 DOF exigindo verificação dual-channel `ADR-001` e retornando `DualChannelAdmitReceipt`.
    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        dual_channel: &DualChannelCycleInput,
        now_ns: i64,
    ) -> Result<
        (
            CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
            DualChannelAdmitReceipt,
        ),
        McuTransportError,
    >;
}

/// Alinha um valor em linha de cache de 64 bytes para eliminar false sharing MESI entre
/// contadores atômicos gravados sob alta concorrência e flags somente-leitura (`AAE-6`).
#[repr(align(64))]
pub(crate) struct CachePadded<T>(pub(crate) T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Alocador de sequências monotônicas por lotes thread-local (`ShardedSequenceAllocator`)
/// sem `unsafe`, projetado para eliminar contenção global de `fetch_add` no hot path sob
/// 16 threads concorrentes (`AAE-6`).
///
/// Cada instância recebe um identificador único (`allocator_id`) para isolar o cache
/// thread-local entre múltiplos executores/clientes na mesma thread. O método [`Self::next`]
/// reserva blocos contíguos de `batch_size` sequências (padrão `16`) mantendo dispersão
/// máxima `<= threads * batch_size << 1024`, garantindo compatibilidade integral com a janela
/// anti-replay de 1024 slots de [`FastNonceWindow`]. O método [`Self::next_strict`] reserva
/// diretamente no contador global para caminhos frios que exigem ordenação estrita entre
/// threads (ex.: handshake de sessão CAN FD).
#[repr(align(64))]
pub(crate) struct ShardedSequenceAllocator {
    allocator_id: u64,
    batch_size: u64,
    global_next: CachePadded<AtomicU64>,
}

impl ShardedSequenceAllocator {
    /// Tamanho padrão de lote thread-local: reduz RMWs globais em 16× mantendo dispersão
    /// máxima sob 16 threads em `<= 256 << 1024`.
    pub(crate) const DEFAULT_BATCH_SIZE: u64 = 16;

    pub(crate) fn new(batch_size: u64) -> Self {
        static NEXT_ALLOCATOR_ID: AtomicU64 = AtomicU64::new(1);
        let allocator_id = NEXT_ALLOCATOR_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            allocator_id,
            batch_size: batch_size.max(1),
            global_next: CachePadded(AtomicU64::new(0)),
        }
    }

    pub(crate) fn with_default_batch() -> Self {
        Self::new(Self::DEFAULT_BATCH_SIZE)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn batch_size(&self) -> u64 {
        self.batch_size
    }

    /// Aloca o próximo número de sequência estritamente positivo (`>= 1`) e globalmente único
    /// amortizando `fetch_add` em lotes thread-local de `batch_size`.
    #[inline]
    pub(crate) fn next(&self) -> u64 {
        thread_local! {
            static LOCAL_BATCH: std::cell::Cell<(u64, u64, u64)> =
                const { std::cell::Cell::new((0, 0, 0)) };
        }
        LOCAL_BATCH.with(|cell| {
            let (cached_id, next_val, end_val) = cell.get();
            if cached_id == self.allocator_id && next_val < end_val {
                cell.set((cached_id, next_val + 1, end_val));
                return next_val;
            }
            let base = self
                .global_next
                .fetch_add(self.batch_size, Ordering::Relaxed)
                .wrapping_add(1);
            let end = base.saturating_add(self.batch_size);
            cell.set((self.allocator_id, base.saturating_add(1), end));
            base
        })
    }

    /// Aloca um número de sequência estritamente maior que qualquer lote previamente
    /// reservado por qualquer thread (para frames de controle e handshakes de sessão).
    #[inline]
    pub(crate) fn next_strict(&self) -> u64 {
        self.global_next
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }
}

/// Janela deslizante lock-free de anti-replay de 1024 slots (`FastNonceWindow`) sem `unsafe`,
/// com permutação coprima de índices para eliminar false sharing de linha de cache (64 B)
/// entre sequências consecutivas e atualização amortizada de `max_seen` (`AAE-6`).
///
/// Invariantes garantidos:
/// - `seq == 0` é sempre rejeitado;
/// - qualquer `seq` já registrado na janela de 1024 slots é rejeitado deterministicamente
///   via `compare_exchange_weak` atômico (`prev >= seq`);
/// - qualquer `seq` fora da janela (`seq + 1024 <= max_seen`) é rejeitado fail-closed;
/// - o mapeamento `(seq * 9) & 1023` é bijeção em `0..1024` (`gcd(9, 1024) == 1`),
///   separando 8 sequências consecutivas em 8 linhas de cache distintas em apenas 8 KiB.
#[cfg(any(test, feature = "test-utils"))]
#[repr(align(64))]
pub(crate) struct FastNonceWindow {
    max_seen: CachePadded<AtomicU64>,
    slots: Box<[AtomicU64]>,
}

#[cfg(any(test, feature = "test-utils"))]
impl FastNonceWindow {
    pub(crate) const WINDOW_SIZE: usize = 1024;
    pub(crate) const MAX_AMORTIZE_STRIDE: u64 = 32;
    const SLOT_MASK: usize = Self::WINDOW_SIZE - 1;
    const SLOT_COPRIME_STRIDE: usize = 9;

    pub(crate) fn new() -> Self {
        let slots = (0..Self::WINDOW_SIZE)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            max_seen: CachePadded(AtomicU64::new(0)),
            slots,
        }
    }

    #[inline(always)]
    fn slot_index(seq: u64) -> usize {
        (seq as usize).wrapping_mul(Self::SLOT_COPRIME_STRIDE) & Self::SLOT_MASK
    }

    /// Zera a janela deslizante ao estabelecer nova sessão autenticada.
    pub(crate) fn reset(&self) {
        self.max_seen.store(0, Ordering::Release);
        for slot in self.slots.iter() {
            slot.store(0, Ordering::Release);
        }
    }

    /// Retorna o limite superior amortizado observado na janela.
    #[cfg(test)]
    #[inline]
    pub(crate) fn max_seen(&self) -> u64 {
        self.max_seen.load(Ordering::Acquire)
    }

    /// Valida e registra atomicamente `seq` na janela de 1024 slots.
    /// Retorna `true` se `seq` for inédito e válido; `false` em replay ou janela expirada.
    #[inline]
    pub(crate) fn check_and_record(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        let slot = &self.slots[Self::slot_index(seq)];
        loop {
            let prev = slot.load(Ordering::Acquire);
            if prev >= seq {
                return false;
            }
            let max_seen = self.max_seen.load(Ordering::Acquire);
            if seq.saturating_add(Self::WINDOW_SIZE as u64) <= max_seen {
                return false;
            }
            if slot
                .compare_exchange_weak(prev, seq, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if seq >= max_seen.saturating_add(Self::MAX_AMORTIZE_STRIDE) {
                    self.max_seen.fetch_max(seq, Ordering::AcqRel);
                }
                return true;
            }
        }
    }
}

/// Contrato de serialização em palavras `u64` fixas para publicação lock-free sem `unsafe`
/// e sem operações RMW em leitores (`SessionFastSlot`).
pub(crate) trait LockFreeSlotCodec<const WORDS: usize>: Sized {
    fn encode_slot_words(&self) -> [u64; WORDS];
    fn decode_slot_words(words: [u64; WORDS]) -> Self;
}

/// Slot de publicação de snapshot imutável lock-free sem operações RMW em leitores e sem `unsafe`.
///
/// Leitores executam exclusivamente cargas atômicas (`Acquire`/`Relaxed`) sob protocolo seqlock
/// com geração par e barreira `Acquire`, eliminando o write-bouncing MESI causado por
/// `std::sync::RwLock::read()` em 16 threads (`AAE-6`). Escritores são serializados por
/// `write_lock` no caminho frio de estabelecimento/invalidação de sessão.
#[repr(align(64))]
pub(crate) struct SessionFastSlot<const WORDS: usize> {
    seq: AtomicU64,
    present: AtomicBool,
    words: [AtomicU64; WORDS],
    write_lock: Mutex<()>,
}

impl<const WORDS: usize> SessionFastSlot<WORDS> {
    pub(crate) fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            present: AtomicBool::new(false),
            words: std::array::from_fn(|_| AtomicU64::new(0)),
            write_lock: Mutex::new(()),
        }
    }

    /// Publica um novo snapshot de forma atômica para todos os leitores concorrentes.
    pub(crate) fn publish<T: LockFreeSlotCodec<WORDS>>(&self, value: &T) {
        let encoded = value.encode_slot_words();
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let odd = self.seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        std::sync::atomic::fence(Ordering::SeqCst);
        for (dst, &src) in self.words.iter().zip(encoded.iter()) {
            dst.store(src, Ordering::Relaxed);
        }
        self.present.store(true, Ordering::Relaxed);
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Invalida o snapshot publicado sem bloquear leitores já em voo.
    pub(crate) fn clear(&self) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let odd = self.seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.present.store(false, Ordering::Relaxed);
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Lê um snapshot consistente sem qualquer operação RMW atômica (apenas loads compartilhados).
    /// Retorna `None` quando o slot está vazio ou sob contenção transitória de escrita.
    #[inline]
    pub(crate) fn load<T: LockFreeSlotCodec<WORDS>>(&self) -> Option<T> {
        for _ in 0..4 {
            let seq1 = self.seq.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            if !self.present.load(Ordering::Relaxed) {
                std::sync::atomic::fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == seq1 {
                    return None;
                }
                continue;
            }
            let mut raw = [0u64; WORDS];
            for (dst, src) in raw.iter_mut().zip(self.words.iter()) {
                *dst = src.load(Ordering::Relaxed);
            }
            std::sync::atomic::fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == seq1 {
                return Some(T::decode_slot_words(raw));
            }
        }
        None
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl LockFreeSlotCodec<10> for FastSessionSnapshot {
    #[inline]
    fn encode_slot_words(&self) -> [u64; 10] {
        self.encode_words()
    }

    #[inline]
    fn decode_slot_words(words: [u64; 10]) -> Self {
        Self::decode_words(words)
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Clone, Copy)]
struct NominalAdmitReceiptSlot {
    verified_at_us: u64,
    receipt_hash: [u8; 32],
}

#[cfg(any(test, feature = "test-utils"))]
impl LockFreeSlotCodec<5> for NominalAdmitReceiptSlot {
    #[inline]
    fn encode_slot_words(&self) -> [u64; 5] {
        [
            self.verified_at_us,
            u64::from_le_bytes(self.receipt_hash[0..8].try_into().unwrap()),
            u64::from_le_bytes(self.receipt_hash[8..16].try_into().unwrap()),
            u64::from_le_bytes(self.receipt_hash[16..24].try_into().unwrap()),
            u64::from_le_bytes(self.receipt_hash[24..32].try_into().unwrap()),
        ]
    }

    #[inline]
    fn decode_slot_words(words: [u64; 5]) -> Self {
        let mut receipt_hash = [0u8; 32];
        receipt_hash[0..8].copy_from_slice(&words[1].to_le_bytes());
        receipt_hash[8..16].copy_from_slice(&words[2].to_le_bytes());
        receipt_hash[16..24].copy_from_slice(&words[3].to_le_bytes());
        receipt_hash[24..32].copy_from_slice(&words[4].to_le_bytes());
        Self {
            verified_at_us: words[0],
            receipt_hash,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
struct LoopbackMcuState {
    mcu: SafetyMcuController,
    last_now_ns: i64,
}

/// Transporte determinístico em loopback acoplado a uma instância isolada de [`SafetyMcuController`].
///
/// Restrito exclusivamente a `#[cfg(any(test, feature = "test-utils"))]` para impedir
/// execução in-process da MCU e chaves fixas em builds de produção (`CG-7`).
#[cfg(any(test, feature = "test-utils"))]
pub struct LoopbackMcuTransport {
    state: Mutex<LoopbackMcuState>,
    safety_layer: SafetyLayer,
    joint_limits: [SafetyLimits; MCU_DOF_COUNT],
    zero_joints_unclamped: bool,
    fast_session: SessionFastSlot<10>,
    nominal_admit_cache: SessionFastSlot<5>,
    last_now_ns: AtomicI64,
    fast_path_permitted: AtomicBool,
    fast_epoch: AtomicU64,
    fast_clamp_activations: CachePadded<AtomicU64>,
    fast_nonce_window: FastNonceWindow,
    connected: AtomicBool,
    force_timeout: AtomicBool,
    corrupt_receipt_signature: AtomicBool,
    uptime_ms_cached: AtomicU64,
}

#[cfg(any(test, feature = "test-utils"))]
impl LoopbackMcuTransport {
    pub fn new(
        limits: SafetyLimits,
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        Self::new_per_joint(
            [limits; MCU_DOF_COUNT],
            mcu_signing_key,
            governance_verifying_key,
        )
    }

    pub fn new_per_joint(
        joint_limits: [SafetyLimits; MCU_DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        Self::with_initial_clock_per_joint(
            joint_limits,
            mcu_signing_key,
            governance_verifying_key,
            0,
        )
    }

    pub fn with_initial_clock(
        limits: SafetyLimits,
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
        initial_now_ns: i64,
    ) -> Self {
        Self::with_initial_clock_per_joint(
            [limits; MCU_DOF_COUNT],
            mcu_signing_key,
            governance_verifying_key,
            initial_now_ns,
        )
    }

    pub fn with_initial_clock_per_joint(
        joint_limits: [SafetyLimits; MCU_DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
        initial_now_ns: i64,
    ) -> Self {
        let mcu = SafetyMcuController::new_stm32h7(
            joint_limits,
            mcu_signing_key,
            governance_verifying_key,
        );
        let safety_layer = mcu.safety_layer().clone();
        let fast_path_permitted =
            mcu.is_contactor_energized() && mcu.stage() == WatchdogStage::Nominal;
        let zero_joints_unclamped = joint_limits
            .iter()
            .all(|lim| lim.min_position_rad() <= 0.0 && lim.max_position_rad() >= 0.0);
        Self {
            state: Mutex::new(LoopbackMcuState {
                mcu,
                last_now_ns: initial_now_ns,
            }),
            safety_layer,
            joint_limits,
            zero_joints_unclamped,
            fast_session: SessionFastSlot::new(),
            nominal_admit_cache: SessionFastSlot::new(),
            last_now_ns: AtomicI64::new(initial_now_ns),
            fast_path_permitted: AtomicBool::new(fast_path_permitted),
            fast_epoch: AtomicU64::new(0),
            fast_clamp_activations: CachePadded(AtomicU64::new(0)),
            fast_nonce_window: FastNonceWindow::new(),
            connected: AtomicBool::new(true),
            force_timeout: AtomicBool::new(false),
            corrupt_receipt_signature: AtomicBool::new(false),
            uptime_ms_cached: AtomicU64::new(0),
        }
    }

    fn sync_fast_cache_from_state(&self, guard: &LoopbackMcuState) {
        self.last_now_ns.store(guard.last_now_ns, Ordering::Release);
        self.uptime_ms_cached
            .store(guard.mcu.uptime_ms(), Ordering::Release);
        let permitted =
            guard.mcu.is_contactor_energized() && guard.mcu.stage() == WatchdogStage::Nominal;
        self.fast_path_permitted.store(permitted, Ordering::Release);
        if !permitted {
            self.fast_epoch.fetch_add(1, Ordering::AcqRel);
            self.fast_session.clear();
        }
    }

    #[inline]
    fn verify_dual_channel_nominal_cached(
        &self,
        sample_now_us: u64,
    ) -> Option<DualChannelAdmitReceipt> {
        if let Some(cached) = self.nominal_admit_cache.load::<NominalAdmitReceiptSlot>() {
            if cached.verified_at_us == sample_now_us {
                return Some(DualChannelAdmitReceipt {
                    decision: arkhe_safety_core::SafetyLayerDecision::Admit,
                    receipt_hash: cached.receipt_hash,
                    verified_joints: MCU_DOF_COUNT,
                    max_divergence_nm: 0.0,
                    max_sample_age_us: 0,
                    verified_at_us: sample_now_us,
                });
            }
        }
        let receipt = self
            .safety_layer
            .verify_dual_channel_nominal(sample_now_us)
            .ok()?;
        self.nominal_admit_cache.publish(&NominalAdmitReceiptSlot {
            verified_at_us: sample_now_us,
            receipt_hash: receipt.receipt_hash,
        });
        Some(receipt)
    }

    /// Aplica clamps nominais 33-DOF sem adquirir `self.state` (`WatchdogStage::Nominal`).
    /// Retorna `None` se qualquer comando for não-finito para que o caminho completo sob lock
    /// trate a rejeição e contadores exatamente como `SafetyPlane::clamp_all_joints`.
    #[inline]
    fn try_clamp_nominal_lockfree(
        &self,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        out: &mut [ClampedJointCommand; MCU_DOF_COUNT],
    ) -> Option<usize> {
        let mut clamped_count = 0usize;
        for i in 0..MCU_DOF_COUNT {
            let cmd = requested[i];
            if !cmd.torque_nm.is_finite()
                || !cmd.velocity_radps.is_finite()
                || !cmd.position_rad.is_finite()
            {
                return None;
            }
            let lim = self.joint_limits[i];
            if cmd.torque_nm == 0.0
                && cmd.velocity_radps == 0.0
                && cmd.position_rad == 0.0
                && lim.min_position_rad() <= 0.0
                && lim.max_position_rad() >= 0.0
            {
                out[i] = ClampedJointCommand {
                    joint_index: i as u8,
                    torque_nm: 0.0,
                    velocity_radps: 0.0,
                    position_rad: 0.0,
                    was_clamped: false,
                    stage: WatchdogStage::Nominal,
                };
                continue;
            }
            let t = cmd
                .torque_nm
                .clamp(-lim.max_torque_nm(), lim.max_torque_nm());
            let v = cmd
                .velocity_radps
                .clamp(-lim.max_velocity_radps(), lim.max_velocity_radps());
            let p = cmd
                .position_rad
                .clamp(lim.min_position_rad(), lim.max_position_rad());
            let was_clamped =
                t != cmd.torque_nm || v != cmd.velocity_radps || p != cmd.position_rad;
            if was_clamped {
                clamped_count += 1;
            }
            out[i] = ClampedJointCommand {
                joint_index: i as u8,
                torque_nm: t,
                velocity_radps: v,
                position_rad: p,
                was_clamped,
                stage: WatchdogStage::Nominal,
            };
        }
        Some(clamped_count)
    }

    /// Simula conexão ou queda abrupta do barramento CAN FD / MCU (`CG-7`, `AAE-5`).
    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Release);
    }

    /// Simula timeout de resposta do MCU no barramento CAN FD.
    pub fn set_timeout(&self, timeout: bool) {
        self.force_timeout.store(timeout, Ordering::Release);
    }

    /// Simula corrupção de assinatura Ed25519 no `EtherCatMailboxReceipt` retornado pelo MCU.
    pub fn set_corrupt_receipt_signature(&self, corrupt: bool) {
        self.corrupt_receipt_signature
            .store(corrupt, Ordering::Release);
    }

    /// Dispara o E-stop físico no MCU (abre o contator e força `DeEnergized`).
    pub fn trip_hardware_estop(&self) {
        self.fast_path_permitted.store(false, Ordering::Release);
        self.fast_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.state.lock() {
            guard.mcu.on_hardware_estop_trip();
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_fast_cache_from_state(&guard);
        }
    }

    /// Rearma o E-stop físico via chave física externa de operador.
    pub fn physical_key_reset_estop(&self) {
        self.fast_path_permitted.store(false, Ordering::Release);
        self.fast_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.state.lock() {
            guard.mcu.physical_key_reset_estop();
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_fast_cache_from_state(&guard);
            if let Some(snap) = guard.mcu.fast_session_snapshot() {
                self.fast_session.publish(&snap);
            } else {
                self.fast_session.clear();
            }
        }
    }

    /// Avança manualmente o temporizador de hardware `TIM2` do MCU em `ticks_ms` ms.
    pub fn advance_hardware_timer_ms(&self, ticks_ms: u64) -> WatchdogStage {
        self.fast_path_permitted.store(false, Ordering::Release);
        self.fast_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.state.lock() {
            let stage = guard.mcu.advance_hardware_timer_ms(ticks_ms);
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_fast_cache_from_state(&guard);
            stage
        } else {
            WatchdogStage::DeEnergized
        }
    }

    /// Observa o estado físico do contator de potência do MCU.
    pub fn is_contactor_energized(&self) -> bool {
        self.state
            .lock()
            .map(|guard| guard.mcu.is_contactor_energized())
            .unwrap_or(false)
    }

    fn check_link(&self) -> Result<(), McuTransportError> {
        if !self.connected.load(Ordering::Acquire) {
            return Err(McuTransportError::Disconnected(
                "barramento CAN FD / MCU de segurança desconectado".into(),
            ));
        }
        if self.force_timeout.load(Ordering::Acquire) {
            return Err(McuTransportError::Timeout(
                "timeout aguardando EtherCatMailboxReceipt do MCU".into(),
            ));
        }
        Ok(())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, LoopbackMcuState>, McuTransportError> {
        self.state
            .lock()
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))
    }

    fn sync_clock_locked(&self, guard: &mut LoopbackMcuState, now_ns: i64) {
        let delta_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_now_ns);
        if delta_ms > 0 {
            let bounded_ticks = delta_ms.min(2_005);
            guard.mcu.advance_hardware_timer_ms(bounded_ticks);
            guard.last_now_ns = now_ns;
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_fast_cache_from_state(guard);
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[inline]
fn drain_mcu_audit_ring(mcu: &mut SafetyMcuController) {
    while mcu.drain_next_audit_frame().is_some() {}
}

#[cfg(any(test, feature = "test-utils"))]
impl McuTransport for LoopbackMcuTransport {
    fn health_check(&self) -> Result<(), McuTransportError> {
        self.check_link()
    }

    fn limits(&self) -> Result<SafetyLimits, McuTransportError> {
        self.joint_limits().map(|limits| limits[0])
    }

    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], McuTransportError> {
        self.check_link()?;
        self.lock_state().map(|guard| *guard.mcu.joint_limits())
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, McuTransportError> {
        self.check_link()?;
        self.lock_state().map(|guard| guard.mcu.stage())
    }

    fn authority_violations(&self) -> Result<u64, McuTransportError> {
        self.check_link()?;
        self.lock_state()
            .map(|guard| guard.mcu.authority_violations())
    }

    fn clamp_activations(&self) -> Result<u64, McuTransportError> {
        self.check_link()?;
        self.lock_state().map(|guard| {
            guard
                .mcu
                .clamp_activations()
                .saturating_add(self.fast_clamp_activations.load(Ordering::Acquire))
        })
    }

    fn mcu_verifying_key(&self) -> Result<VerifyingKey, McuTransportError> {
        self.check_link()?;
        self.lock_state().map(|guard| guard.mcu.mcu_verifying_key())
    }

    fn uptime_ms(&self) -> Result<u64, McuTransportError> {
        self.check_link()?;
        Ok(self.uptime_ms_cached.load(Ordering::Acquire))
    }

    fn send_control_frame(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<WatchdogStage, McuTransportError> {
        self.check_link()?;
        let mut guard = self.lock_state()?;
        self.sync_clock_locked(&mut guard, now_ns);
        let res = guard
            .mcu
            .handle_can_fd_frame(frame)
            .map_err(McuTransportError::McuRejected);
        drain_mcu_audit_ring(&mut guard.mcu);
        self.sync_fast_cache_from_state(&guard);
        res
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, McuTransportError> {
        self.check_link()?;
        let mut guard = self.lock_state()?;
        self.sync_clock_locked(&mut guard, now_ns);
        Ok(guard.mcu.stage())
    }

    fn establish_session(
        &self,
        frame: &CanFdIntentFrame,
        client_eph_pk: [u8; 32],
        now_ns: i64,
    ) -> Result<Option<McuEstablishedSession>, McuTransportError> {
        self.check_link()?;
        self.fast_path_permitted.store(false, Ordering::Release);
        self.fast_epoch.fetch_add(1, Ordering::AcqRel);
        let mut guard = self.lock_state()?;
        self.sync_clock_locked(&mut guard, now_ns);
        let mut established = guard
            .mcu
            .establish_authenticated_session(frame, client_eph_pk)
            .map_err(McuTransportError::McuRejected)?;
        drain_mcu_audit_ring(&mut guard.mcu);
        self.fast_nonce_window.reset();
        if let Some(snap) = guard.mcu.fast_session_snapshot() {
            self.fast_session.publish(&snap);
        } else {
            self.fast_session.clear();
        }
        self.fast_epoch.fetch_add(1, Ordering::AcqRel);
        self.sync_fast_cache_from_state(&guard);
        if self.corrupt_receipt_signature.load(Ordering::Acquire) {
            established.receipt.mcu_signature[0] ^= 0xFF;
        }
        Ok(Some(established))
    }

    fn execute_fast_actuation_cycle(
        &self,
        session_id: u64,
        sequence: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        dual_channel: &DualChannelCycleInput,
        now_ns: i64,
    ) -> Result<
        Option<(
            CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
            DualChannelAdmitReceipt,
        )>,
        McuTransportError,
    > {
        self.check_link()?;
        let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];

        // Caminho rápido 100% lock-free (sem `RwLock` nem RMW em leitores) sob `WatchdogStage::Nominal`
        // e sem avanço de relógio: valida ADR-001 (33 juntas + SHA-256), autentica MAC BLAKE3 v3,
        // aplica clamps nominais, valida anti-replay atômico de 1024 slots e revalida `fast_epoch`.
        if self.fast_path_permitted.load(Ordering::Acquire)
            && elapsed_since_heartbeat_ms(now_ns, self.last_now_ns.load(Ordering::Acquire)) == 0
        {
            let epoch_before = self.fast_epoch.load(Ordering::Acquire);
            let uptime_ms = self.uptime_ms_cached.load(Ordering::Acquire);
            if let Some(snap) = self.fast_session.load::<FastSessionSnapshot>() {
                if snap.session_id() == session_id && uptime_ms < snap.expires_at_ms() {
                    if let Some(token) = snap.precompute_fast_cycle(
                        &self.safety_layer,
                        dual_channel.brake_state,
                        &dual_channel.torque_samples,
                        dual_channel.sample_now_us,
                        session_id,
                        sequence,
                        intent_digest,
                        request_mac,
                        requested,
                    ) {
                        if let Some(clamped_joints_count) =
                            self.try_clamp_nominal_lockfree(requested, &mut clamped_out)
                        {
                            if self.fast_path_permitted.load(Ordering::Acquire)
                                && self.fast_epoch.load(Ordering::Acquire) == epoch_before
                                && elapsed_since_heartbeat_ms(
                                    now_ns,
                                    self.last_now_ns.load(Ordering::Acquire),
                                ) == 0
                            {
                                if !self.fast_nonce_window.check_and_record(sequence) {
                                    return Err(McuTransportError::McuRejected(
                                        McuCommandError::InvalidProceedToken,
                                    ));
                                }
                                let cycle_seq = sequence;
                                if clamped_joints_count > 0 {
                                    self.fast_clamp_activations
                                        .fetch_add(clamped_joints_count as u64, Ordering::Relaxed);
                                }
                                let mut receipt = EtherCatMailboxReceipt {
                                    cycle_seq,
                                    mcu_uptime_ms: uptime_ms,
                                    intent_digest,
                                    stage: WatchdogStage::Nominal,
                                    estop_tripped: false,
                                    contactor_energized: true,
                                    clamped_joints_count: clamped_joints_count.min(u8::MAX as usize)
                                        as u8,
                                    actuation_permitted: true,
                                    mcu_signature: [0u8; 64],
                                };
                                snap.sign_receipt_in_place(&mut receipt);
                                if self.corrupt_receipt_signature.load(Ordering::Acquire) {
                                    receipt.mcu_signature[0] ^= 0xFF;
                                }
                                let outcome = CycleOutcome {
                                    cycle_seq,
                                    mcu_uptime_ms: uptime_ms,
                                    stage: WatchdogStage::Nominal,
                                    contactor_energized: true,
                                    clamped_joints_count,
                                    actuation_permitted: true,
                                    receipt,
                                };
                                return Ok(Some((
                                    outcome,
                                    clamped_out,
                                    token.into_admit_receipt(),
                                )));
                            }
                        }
                    }
                }
            }
        }

        // Caminho completo fail-closed (qualquer avanço de relógio ou anomalia ADR-001/sessão).
        let mut guard = self.lock_state()?;
        self.sync_clock_locked(&mut guard, now_ns);
        let (mut outcome, admit_receipt) = guard
            .mcu
            .verify_dual_channel_and_execute_33dof_fast_cycle(
                dual_channel.brake_state,
                &dual_channel.torque_samples,
                dual_channel.sample_now_us,
                session_id,
                sequence,
                intent_digest,
                request_mac,
                requested,
                &mut clamped_out,
            )
            .map_err(|err| {
                self.sync_fast_cache_from_state(&guard);
                McuTransportError::McuRejected(err)
            })?;
        drain_mcu_audit_ring(&mut guard.mcu);
        self.sync_fast_cache_from_state(&guard);
        if self.corrupt_receipt_signature.load(Ordering::Acquire) {
            outcome.receipt.mcu_signature[0] ^= 0xFF;
        }
        Ok(Some((outcome, clamped_out, admit_receipt)))
    }

    fn execute_fast_single_joint_nominal_cycle(
        &self,
        session_id: u64,
        sequence: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        joint_idx: usize,
        requested_joint: &JointActuationCommand,
        sample_now_us: u64,
        now_ns: i64,
    ) -> Result<
        Option<(CycleOutcome, ClampedJointCommand, DualChannelAdmitReceipt)>,
        McuTransportError,
    > {
        self.check_link()?;
        if !self.zero_joints_unclamped
            || joint_idx >= MCU_DOF_COUNT
            || !requested_joint.torque_nm.is_finite()
            || !requested_joint.velocity_radps.is_finite()
            || !requested_joint.position_rad.is_finite()
        {
            return Ok(None);
        }

        if self.fast_path_permitted.load(Ordering::Acquire)
            && elapsed_since_heartbeat_ms(now_ns, self.last_now_ns.load(Ordering::Acquire)) == 0
        {
            let epoch_before = self.fast_epoch.load(Ordering::Acquire);
            let uptime_ms = self.uptime_ms_cached.load(Ordering::Acquire);
            if let Some(snap) = self.fast_session.load::<FastSessionSnapshot>() {
                if snap.session_id() == session_id && uptime_ms < snap.expires_at_ms() {
                    if let Some(admit_receipt) =
                        self.verify_dual_channel_nominal_cached(sample_now_us)
                    {
                        if snap.verify_fast_single_joint_request_mac(
                            session_id,
                            sequence,
                            intent_digest,
                            request_mac,
                            joint_idx,
                            requested_joint,
                        ) {
                            let lim = self.joint_limits[joint_idx];
                            let t = requested_joint
                                .torque_nm
                                .clamp(-lim.max_torque_nm(), lim.max_torque_nm());
                            let v = requested_joint
                                .velocity_radps
                                .clamp(-lim.max_velocity_radps(), lim.max_velocity_radps());
                            let p = requested_joint
                                .position_rad
                                .clamp(lim.min_position_rad(), lim.max_position_rad());
                            let was_clamped = t != requested_joint.torque_nm
                                || v != requested_joint.velocity_radps
                                || p != requested_joint.position_rad;
                            let clamped_joints_count = usize::from(was_clamped);
                            let clamped_joint = ClampedJointCommand {
                                joint_index: joint_idx as u8,
                                torque_nm: t,
                                velocity_radps: v,
                                position_rad: p,
                                was_clamped,
                                stage: WatchdogStage::Nominal,
                            };

                            if self.fast_path_permitted.load(Ordering::Acquire)
                                && self.fast_epoch.load(Ordering::Acquire) == epoch_before
                                && elapsed_since_heartbeat_ms(
                                    now_ns,
                                    self.last_now_ns.load(Ordering::Acquire),
                                ) == 0
                            {
                                if !self.fast_nonce_window.check_and_record(sequence) {
                                    return Err(McuTransportError::McuRejected(
                                        McuCommandError::InvalidProceedToken,
                                    ));
                                }
                                let cycle_seq = sequence;
                                if was_clamped {
                                    self.fast_clamp_activations.fetch_add(1, Ordering::Relaxed);
                                }
                                let mut receipt = EtherCatMailboxReceipt {
                                    cycle_seq,
                                    mcu_uptime_ms: uptime_ms,
                                    intent_digest,
                                    stage: WatchdogStage::Nominal,
                                    estop_tripped: false,
                                    contactor_energized: true,
                                    clamped_joints_count: clamped_joints_count as u8,
                                    actuation_permitted: true,
                                    mcu_signature: [0u8; 64],
                                };
                                snap.sign_receipt_in_place(&mut receipt);
                                if self.corrupt_receipt_signature.load(Ordering::Acquire) {
                                    receipt.mcu_signature[0] ^= 0xFF;
                                }
                                let outcome = CycleOutcome {
                                    cycle_seq,
                                    mcu_uptime_ms: uptime_ms,
                                    stage: WatchdogStage::Nominal,
                                    contactor_energized: true,
                                    clamped_joints_count,
                                    actuation_permitted: true,
                                    receipt,
                                };
                                return Ok(Some((outcome, clamped_joint, admit_receipt)));
                            }
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        dual_channel: &DualChannelCycleInput,
        now_ns: i64,
    ) -> Result<
        (
            CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
            DualChannelAdmitReceipt,
        ),
        McuTransportError,
    > {
        self.check_link()?;
        let mut guard = self.lock_state()?;
        self.sync_clock_locked(&mut guard, now_ns);
        let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
        let (mut outcome, admit_receipt) = guard
            .mcu
            .verify_dual_channel_and_execute_33dof_cycle(
                dual_channel.brake_state,
                &dual_channel.torque_samples,
                dual_channel.sample_now_us,
                Some(frame),
                requested,
                &mut clamped_out,
            )
            .map_err(|err| {
                self.sync_fast_cache_from_state(&guard);
                McuTransportError::McuRejected(err)
            })?;
        drain_mcu_audit_ring(&mut guard.mcu);
        self.sync_fast_cache_from_state(&guard);
        if self.corrupt_receipt_signature.load(Ordering::Acquire) {
            outcome.receipt.mcu_signature[0] ^= 0xFF;
        }
        Ok((outcome, clamped_out, admit_receipt))
    }
}

#[derive(Debug, Clone, Copy)]
struct ClientAuthSession {
    session_id: u64,
    mac_state: McuSessionMacState,
    expires_at_ms: u64,
    established_uptime_ms: u64,
    established_now_ns: i64,
}

impl LockFreeSlotCodec<12> for ClientAuthSession {
    #[inline]
    fn encode_slot_words(&self) -> [u64; 12] {
        let mac = self.mac_state.encode_words();
        [
            self.session_id,
            self.expires_at_ms,
            self.established_uptime_ms,
            self.established_now_ns as u64,
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            mac[6],
            mac[7],
            mac[8],
        ]
    }

    #[inline]
    fn decode_slot_words(words: [u64; 12]) -> Self {
        let mac_state = McuSessionMacState::decode_words([
            words[0], words[4], words[5], words[6], words[7], words[8], words[9], words[10],
            words[11],
        ]);
        Self {
            session_id: words[0],
            mac_state,
            expires_at_ms: words[1],
            established_uptime_ms: words[2],
            established_now_ns: words[3] as i64,
        }
    }
}

impl ClientAuthSession {
    fn estimated_uptime_ms(&self, now_ns: i64) -> u64 {
        let delta_ms = now_ns.saturating_sub(self.established_now_ns).max(0) as u64 / 1_000_000;
        self.established_uptime_ms.saturating_add(delta_ms)
    }

    fn is_expired_at(&self, now_ns: i64) -> bool {
        self.estimated_uptime_ms(now_ns) >= self.expires_at_ms
    }
}

/// Cliente de produção da `SafetyPlane` sobre o protocolo binário de `arkhe-safety-mcu`
/// (`CanFdIntentFrame`, `ProceedToken` e `EtherCatMailboxReceipt`) atendendo `CG-7`.
pub struct McuSafetyPlaneClient<T: McuTransport = UnixSocketMcuTransport> {
    transport: Arc<T>,
    governance_signing_key: SigningKey,
    mcu_verifying_key: VerifyingKey,
    policy_digest: [u8; 32],
    sequence: ShardedSequenceAllocator,
    session_slot: SessionFastSlot<12>,
    session_handshake_lock: Mutex<()>,
    has_dual_channel_override: AtomicBool,
    dual_channel_override: RwLock<Option<DualChannelCycleInput>>,
    token_ttl_ms: u64,
}

#[cfg(any(test, feature = "test-utils"))]
impl McuSafetyPlaneClient<LoopbackMcuTransport> {
    /// Cria um cliente conectado a um [`LoopbackMcuTransport`] determinístico com limites imutáveis.
    ///
    /// Confinado a `#[cfg(any(test, feature = "test-utils"))]` para impedir chaves fixas em produção.
    pub fn new_loopback(limits: SafetyLimits) -> Self {
        Self::new_loopback_per_joint([limits; MCU_DOF_COUNT])
    }

    /// Cria um cliente conectado a um [`LoopbackMcuTransport`] com limites individuais por junta (`0..32`).
    pub fn new_loopback_per_joint(joint_limits: [SafetyLimits; MCU_DOF_COUNT]) -> Self {
        let mcu_key = SigningKey::from_bytes(&[0x5Au8; 32]);
        let gov_key = SigningKey::from_bytes(&[0xA5u8; 32]);
        let mcu_vk = mcu_key.verifying_key();
        let transport = Arc::new(LoopbackMcuTransport::new_per_joint(
            joint_limits,
            mcu_key,
            gov_key.verifying_key(),
        ));
        Self::with_transport(transport, gov_key, mcu_vk, [0x42u8; 32], 5_000)
    }

    /// Cria um cliente loopback energizado exclusivamente para testes e bancadas (`test-utils`).
    ///
    /// Verifica explicitamente que o boot fail-closed da MCU inicia em [`WatchdogStage::DeEnergized`]
    /// antes de aplicar o reset físico auditável (`physical_key_reset_estop`).
    pub fn new_loopback_energized_for_test(limits: SafetyLimits) -> Self {
        let client = Self::new_loopback(limits);
        assert_eq!(
            client.watchdog_stage(),
            Ok(WatchdogStage::DeEnergized),
            "boot fail-closed da MCU deve iniciar em DeEnergized antes do reset físico de bancada"
        );
        client.transport().physical_key_reset_estop();
        client
    }
}

impl<T: McuTransport> McuSafetyPlaneClient<T> {
    pub fn with_transport(
        transport: Arc<T>,
        governance_signing_key: SigningKey,
        mcu_verifying_key: VerifyingKey,
        policy_digest: [u8; 32],
        token_ttl_ms: u64,
    ) -> Self {
        Self {
            transport,
            governance_signing_key,
            mcu_verifying_key,
            policy_digest,
            sequence: ShardedSequenceAllocator::with_default_batch(),
            session_slot: SessionFastSlot::new(),
            session_handshake_lock: Mutex::new(()),
            has_dual_channel_override: AtomicBool::new(false),
            dual_channel_override: RwLock::new(None),
            token_ttl_ms: token_ttl_ms.max(100),
        }
    }

    /// Configura telemetria dual-channel `ADR-001` explícita para o próximo ciclo de atuação
    /// (`None` usa amostra nominal sincronizada com `now_ns`).
    pub fn set_dual_channel_override(&self, input: Option<DualChannelCycleInput>) {
        if let Ok(mut guard) = self.dual_channel_override.write() {
            self.has_dual_channel_override
                .store(input.is_some(), Ordering::Release);
            *guard = input;
        }
    }

    fn resolve_dual_channel_input(&self, now_ns: i64) -> DualChannelCycleInput {
        if self.has_dual_channel_override.load(Ordering::Acquire) {
            if let Ok(guard) = self.dual_channel_override.read() {
                if let Some(custom) = *guard {
                    return custom;
                }
            }
        }
        let sample_now_us = (now_ns.max(0) as u64) / 1_000;
        DualChannelCycleInput::nominal_at(sample_now_us)
    }

    fn generate_ephemeral_secret(&self, seq: u64, uptime_ms: u64, now_ns: i64) -> [u8; 32] {
        let mut os_entropy = [0u8; 32];
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut urandom) = File::open("/dev/urandom") {
                let _ = urandom.read_exact(&mut os_entropy);
            }
        }
        let mut hasher = blake3::Hasher::new_keyed(&self.governance_signing_key.to_bytes());
        hasher.update(b"AKG:MCU:CLIENT:EPH:v2\0");
        hasher.update(&seq.to_le_bytes());
        hasher.update(&uptime_ms.to_le_bytes());
        hasher.update(&now_ns.to_le_bytes());
        hasher.update(&os_entropy);
        *hasher.finalize().as_bytes()
    }

    fn ensure_authenticated_session(
        &self,
        now_ns: i64,
    ) -> Result<Option<ClientAuthSession>, (BlockedCode, String)> {
        if let Some(active) = self.session_slot.load::<ClientAuthSession>() {
            if !active.is_expired_at(now_ns) {
                return Ok(Some(active));
            }
        }
        let _handshake_guard = self.session_handshake_lock.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock de sessão autenticada MCU envenenado".into(),
            )
        })?;
        if let Some(active) = self.session_slot.load::<ClientAuthSession>() {
            if !active.is_expired_at(now_ns) {
                return Ok(Some(active));
            }
            self.session_slot.clear();
        }
        let seq = self.sequence.next_strict();
        let uptime_ms = self
            .transport
            .uptime_ms()
            .map_err(Self::map_transport_err)?;
        let client_eph_sk = self.generate_ephemeral_secret(seq, uptime_ms, now_ns);
        let client_eph_pk = x25519_public_key_from_secret(&client_eph_sk);
        let handshake_digest = compute_mcu_session_handshake_digest(&client_eph_pk);
        let token = self.get_or_sign_proceed_token(handshake_digest, seq, uptime_ms);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: seq,
            intent_digest: handshake_digest,
            proceed_token: Some(token),
        };
        let Some(established) = self
            .transport
            .establish_session(&frame, client_eph_pk, now_ns)
            .map_err(Self::map_transport_err)?
        else {
            return Ok(None);
        };
        if established.receipt.cycle_seq != established.session_id
            || established.receipt.mcu_uptime_ms >= established.expires_at_ms
        {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "metadados de sessão ou TTL do EtherCatMailboxReceipt da MCU inválidos".into(),
            ));
        }
        let expected_receipt_digest = compute_mcu_session_receipt_digest(
            established.session_id,
            &client_eph_pk,
            &established.mcu_eph_pk,
            established.expires_at_ms,
        );
        verify_mcu_receipt(
            &established.receipt,
            &self.mcu_verifying_key,
            &expected_receipt_digest,
        )?;
        let Some(shared_secret) = x25519_shared_secret(&client_eph_sk, &established.mcu_eph_pk)
        else {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "segredo compartilhado X25519 inválido (ponto de ordem baixa)".into(),
            ));
        };
        let Some(keys) = derive_mcu_session_keys(
            &shared_secret,
            &self.governance_signing_key.verifying_key(),
            &self.mcu_verifying_key,
            &client_eph_pk,
            &established.mcu_eph_pk,
            established.session_id,
            established.expires_at_ms,
        ) else {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "falha ao derivar chaves direcionais da sessão MCU".into(),
            ));
        };
        let mac_state = McuSessionMacState::new(established.session_id, &keys);
        let active = ClientAuthSession {
            session_id: established.session_id,
            mac_state,
            expires_at_ms: established.expires_at_ms,
            established_uptime_ms: established.receipt.mcu_uptime_ms,
            established_now_ns: now_ns,
        };
        self.session_slot.publish(&active);
        Ok(Some(active))
    }

    fn invalidate_session_if_matches(&self, stale_session_id: u64) {
        if let Ok(_guard) = self.session_handshake_lock.lock() {
            if self
                .session_slot
                .load::<ClientAuthSession>()
                .map(|s| s.session_id)
                == Some(stale_session_id)
            {
                self.session_slot.clear();
            }
        }
    }

    fn get_or_sign_proceed_token(
        &self,
        intent_digest: [u8; 32],
        seq: u64,
        uptime_ms: u64,
    ) -> ProceedToken {
        // O controlador da MCU aplica SlidingNonceWindow sobre `ProceedToken.nonce` (`seq`):
        // cada chamada precisa de um `seq` único e nunca reutilizado.
        ProceedToken::sign(
            &self.governance_signing_key,
            intent_digest,
            self.policy_digest,
            seq,
            uptime_ms,
            uptime_ms.saturating_add(self.token_ttl_ms),
        )
    }

    pub fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    fn map_transport_err(err: McuTransportError) -> (BlockedCode, String) {
        match err {
            McuTransportError::Disconnected(msg)
            | McuTransportError::Timeout(msg)
            | McuTransportError::BusError(msg) => (BlockedCode::BlockedDependencyUnavailable, msg),
            McuTransportError::McuRejected(McuCommandError::WatchdogDeEnergized(code))
            | McuTransportError::McuRejected(McuCommandError::HardwareEStopActive(code))
            | McuTransportError::McuRejected(McuCommandError::AuthorityViolation(code)) => {
                (BlockedCode::BlockedSafetyViolation, code.to_owned())
            }
            McuTransportError::McuRejected(McuCommandError::NonFiniteCommand) => (
                BlockedCode::BlockedSafetyViolation,
                "REJECTED_NON_FINITE_COMMAND".to_owned(),
            ),
            McuTransportError::McuRejected(McuCommandError::InvalidProceedToken) => (
                BlockedCode::BlockedSafetyViolation,
                "INVALID_MCU_PROCEED_TOKEN".to_owned(),
            ),
            McuTransportError::McuRejected(McuCommandError::DualChannelTorqueRejected(
                violation,
            )) => (
                BlockedCode::BlockedSafetyViolation,
                violation.code().to_owned(),
            ),
        }
    }
}

impl<T: McuTransport> SafetyPlaneClient for McuSafetyPlaneClient<T> {
    fn health_check(&self) -> Result<(), (BlockedCode, String)> {
        self.transport
            .health_check()
            .map_err(Self::map_transport_err)
    }

    fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)> {
        self.transport.limits().map_err(Self::map_transport_err)
    }

    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], (BlockedCode, String)> {
        self.transport
            .joint_limits()
            .map_err(Self::map_transport_err)
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.transport
            .watchdog_stage()
            .map_err(Self::map_transport_err)
    }

    fn authority_violations(&self) -> Result<u64, (BlockedCode, String)> {
        self.transport
            .authority_violations()
            .map_err(Self::map_transport_err)
    }

    fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)> {
        self.transport
            .clamp_activations()
            .map_err(Self::map_transport_err)
    }

    fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        let seq = self.sequence.next_strict();
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Heartbeat,
            sequence: seq,
            intent_digest: [0u8; 32],
            proceed_token: None,
        };
        self.transport
            .send_control_frame(&frame, now_ns)
            .map_err(Self::map_transport_err)
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.transport
            .tick_watchdog(now_ns)
            .map_err(Self::map_transport_err)
    }

    fn evaluate_control_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)> {
        let seq = self.sequence.next_strict();
        match cmd {
            SafetyCommand::Heartbeat => {
                let stage = self.forward_heartbeat(now_ns)?;
                Ok(SafetyDecision::HeartbeatAck { stage })
            }
            SafetyCommand::DisableSafetyPlane => {
                let frame = CanFdIntentFrame {
                    kind: CanFdCommandKind::DisableSafetyPlane,
                    sequence: seq,
                    intent_digest: [0xFFu8; 32],
                    proceed_token: None,
                };
                match self.transport.send_control_frame(&frame, now_ns) {
                    Err(McuTransportError::McuRejected(McuCommandError::AuthorityViolation(
                        code,
                    ))) => Ok(SafetyDecision::Rejected {
                        code,
                        reason: SafetyRejection::RejectedAuthorityViolation,
                    }),
                    Err(other) => Err(Self::map_transport_err(other)),
                    Ok(_) => Ok(SafetyDecision::Rejected {
                        code: REJECTED_AUTHORITY_VIOLATION,
                        reason: SafetyRejection::RejectedAuthorityViolation,
                    }),
                }
            }
            SafetyCommand::ModifyLimits { .. } => {
                let frame = CanFdIntentFrame {
                    kind: CanFdCommandKind::ModifyLimits,
                    sequence: seq,
                    intent_digest: [0xFEu8; 32],
                    proceed_token: None,
                };
                match self.transport.send_control_frame(&frame, now_ns) {
                    Err(McuTransportError::McuRejected(McuCommandError::AuthorityViolation(
                        code,
                    ))) => Ok(SafetyDecision::Rejected {
                        code,
                        reason: SafetyRejection::RejectedAuthorityViolation,
                    }),
                    Err(other) => Err(Self::map_transport_err(other)),
                    Ok(_) => Ok(SafetyDecision::Rejected {
                        code: REJECTED_AUTHORITY_VIOLATION,
                        reason: SafetyRejection::RejectedAuthorityViolation,
                    }),
                }
            }
            SafetyCommand::Actuate {
                joint_index,
                torque_nm,
                velocity_radps,
                position_rad,
            } => {
                if (joint_index as usize) >= MCU_DOF_COUNT {
                    return Ok(SafetyDecision::Rejected {
                        code: REJECTED_INVALID_JOINT_INDEX,
                        reason: SafetyRejection::InvalidJointIndex,
                    });
                }
                let actuator_id = {
                    #[cfg(feature = "ethercat-dispatch")]
                    {
                        JointId::from_index(joint_index as usize)
                            .map(|j| j.name().to_owned())
                            .unwrap_or_else(|| format!("joint_{joint_index}"))
                    }
                    #[cfg(not(feature = "ethercat-dispatch"))]
                    {
                        format!("joint_{joint_index}")
                    }
                };
                let proposal = ActionProposal {
                    actuator_id,
                    joint_index,
                    proposal_hash: Digest32([0x11u8; 32]),
                    nonce: Digest32([0x22u8; 32]),
                    context_id: Digest32([0x33u8; 32]),
                    requested_torque_nm: torque_nm,
                    requested_velocity_radps: velocity_radps,
                    requested_position_rad: position_rad,
                    payload: Vec::new(),
                };
                let cmd = self.enforce(&proposal, now_ns)?;
                Ok(SafetyDecision::Clamped {
                    torque_nm: cmd.applied_torque_nm,
                    velocity_radps: cmd.applied_velocity_radps,
                    position_rad: cmd.applied_position_rad,
                    stage: cmd.watchdog_stage,
                })
            }
        }
    }

    fn enforce(
        &self,
        proposal: &ActionProposal,
        now_ns: i64,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        self.health_check()?;
        if proposal.actuator_id.trim().is_empty() {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "identificador de atuador vazio".into(),
            ));
        }
        if !proposal.requested_torque_nm.is_finite()
            || !proposal.requested_velocity_radps.is_finite()
            || !proposal.requested_position_rad.is_finite()
        {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "REJECTED_NON_FINITE_COMMAND".into(),
            ));
        }

        let joint_idx = proposal.joint_index as usize;
        if joint_idx >= MCU_DOF_COUNT {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                format!(
                    "índice de junta fora dos limites de 33 DOF: {} (máximo {})",
                    proposal.joint_index,
                    MCU_DOF_COUNT - 1
                ),
            ));
        }

        #[cfg(feature = "ethercat-dispatch")]
        validate_ethercat_joint_identity(proposal.joint_index, &proposal.actuator_id)
            .map_err(|err| (BlockedCode::BlockedSafetyViolation, err))?;

        let intent_digest = proposal.proposal_hash.0;
        let requested_joint = JointActuationCommand {
            joint_index: proposal.joint_index,
            torque_nm: proposal.requested_torque_nm,
            velocity_radps: proposal.requested_velocity_radps,
            position_rad: proposal.requested_position_rad,
        };

        // Caminho rápido 100% lock-free (sem `RwLock`, sem RMW em leitores e sem cópia de
        // arrays de 33 DOF no caso nominal sem override dual-channel).
        if let Some(active) = self.session_slot.load::<ClientAuthSession>() {
            if !active.is_expired_at(now_ns) {
                if !self.has_dual_channel_override.load(Ordering::Acquire) {
                    let seq = self.sequence.next();
                    let req_mac = active.mac_state.compute_request_mac_single_joint(
                        seq,
                        &intent_digest,
                        joint_idx,
                        &requested_joint,
                    );
                    let sample_now_us = (now_ns.max(0) as u64) / 1_000;
                    if let Ok(Some((outcome, clamped_joint, admit_receipt))) =
                        self.transport.execute_fast_single_joint_nominal_cycle(
                            active.session_id,
                            seq,
                            intent_digest,
                            &req_mac,
                            joint_idx,
                            &requested_joint,
                            sample_now_us,
                            now_ns,
                        )
                    {
                        verify_mcu_session_receipt(
                            &outcome.receipt,
                            &active.mac_state,
                            &intent_digest,
                        )?;
                        if outcome.stage == WatchdogStage::DeEnergized
                            || !outcome.contactor_energized
                            || outcome.receipt.estop_tripped
                            || !outcome.actuation_permitted
                        {
                            return Err((
                                BlockedCode::BlockedSafetyViolation,
                                "MCU bloqueou atuação (WatchdogStage::DeEnergized ou contator desenergizado)"
                                    .into(),
                            ));
                        }
                        let clamped = clamped_joint.torque_nm != proposal.requested_torque_nm
                            || clamped_joint.velocity_radps != proposal.requested_velocity_radps
                            || clamped_joint.position_rad != proposal.requested_position_rad;
                        return Ok(SafeActuatorCommand {
                            actuator_id: proposal.actuator_id.clone(),
                            joint_index: proposal.joint_index,
                            proposal_hash: proposal.proposal_hash,
                            nonce: proposal.nonce,
                            context_id: proposal.context_id,
                            requested_torque_nm: proposal.requested_torque_nm,
                            applied_torque_nm: clamped_joint.torque_nm,
                            requested_velocity_radps: proposal.requested_velocity_radps,
                            applied_velocity_radps: clamped_joint.velocity_radps,
                            requested_position_rad: proposal.requested_position_rad,
                            applied_position_rad: clamped_joint.position_rad,
                            clamped,
                            watchdog_stage: outcome.stage,
                            dual_channel_receipt_hash: Some(admit_receipt.receipt_hash),
                            payload: proposal.payload.clone(),
                        });
                    }
                } else {
                    let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
                    requested[joint_idx] = requested_joint;
                    let dual_channel = self.resolve_dual_channel_input(now_ns);
                    let seq = self.sequence.next();
                    let req_mac =
                        active
                            .mac_state
                            .compute_request_mac(seq, &intent_digest, &requested);
                    if let Ok(Some((outcome, clamped_joints, admit_receipt))) =
                        self.transport.execute_fast_actuation_cycle(
                            active.session_id,
                            seq,
                            intent_digest,
                            &req_mac,
                            &requested,
                            &dual_channel,
                            now_ns,
                        )
                    {
                        verify_mcu_session_receipt(
                            &outcome.receipt,
                            &active.mac_state,
                            &intent_digest,
                        )?;
                        if outcome.stage == WatchdogStage::DeEnergized
                            || !outcome.contactor_energized
                            || outcome.receipt.estop_tripped
                            || !outcome.actuation_permitted
                        {
                            return Err((
                                BlockedCode::BlockedSafetyViolation,
                                "MCU bloqueou atuação (WatchdogStage::DeEnergized ou contator desenergizado)"
                                    .into(),
                            ));
                        }
                        let clamped_joint = clamped_joints[joint_idx];
                        let clamped = clamped_joint.torque_nm != proposal.requested_torque_nm
                            || clamped_joint.velocity_radps != proposal.requested_velocity_radps
                            || clamped_joint.position_rad != proposal.requested_position_rad;
                        return Ok(SafeActuatorCommand {
                            actuator_id: proposal.actuator_id.clone(),
                            joint_index: proposal.joint_index,
                            proposal_hash: proposal.proposal_hash,
                            nonce: proposal.nonce,
                            context_id: proposal.context_id,
                            requested_torque_nm: proposal.requested_torque_nm,
                            applied_torque_nm: clamped_joint.torque_nm,
                            requested_velocity_radps: proposal.requested_velocity_radps,
                            applied_velocity_radps: clamped_joint.velocity_radps,
                            requested_position_rad: proposal.requested_position_rad,
                            applied_position_rad: clamped_joint.position_rad,
                            clamped,
                            watchdog_stage: outcome.stage,
                            dual_channel_receipt_hash: Some(admit_receipt.receipt_hash),
                            payload: proposal.payload.clone(),
                        });
                    }
                }
            }
        }

        let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
        requested[joint_idx] = requested_joint;
        let dual_channel = self.resolve_dual_channel_input(now_ns);

        // Sem `dispatch_lock` global: threads executam HMAC-SHA256 de requisição e
        // verificação de recibo em paralelo; a janela deslizante de nonces na MCU
        // garante anti-replay mesmo sob chegada fora de ordem concorrente (AAE-6).
        let (outcome, clamped_joints, admit_receipt, used_session) = {
            let mut session_opt = self.ensure_authenticated_session(now_ns)?;
            let mut fast_result: Option<(
                CycleOutcome,
                [ClampedJointCommand; MCU_DOF_COUNT],
                DualChannelAdmitReceipt,
            )> = None;

            if let Some(ref active) = session_opt {
                let active_session_id = active.session_id;
                let seq = self.sequence.next();
                let req_mac = active
                    .mac_state
                    .compute_request_mac(seq, &intent_digest, &requested);
                match self.transport.execute_fast_actuation_cycle(
                    active_session_id,
                    seq,
                    intent_digest,
                    &req_mac,
                    &requested,
                    &dual_channel,
                    now_ns,
                ) {
                    Ok(Some(res)) => fast_result = Some(res),
                    Ok(None) => {
                        self.invalidate_session_if_matches(active_session_id);
                        session_opt = None;
                    }
                    Err(McuTransportError::McuRejected(McuCommandError::InvalidProceedToken)) => {
                        // Sob alta concorrência sem `dispatch_lock`, uma thread preemptada pode
                        // chegar à MCU com `seq` fora da janela deslizante ou com `session_id`
                        // antigo após renovação concorrente. Primeiro tenta até 8 vezes com a
                        // sessão atual (recarregada) e `seq` novo antes de invalidar `active_session_id`.
                        let mut retried = false;
                        for _attempt in 0..8 {
                            let current_session = self
                                .session_slot
                                .load::<ClientAuthSession>()
                                .filter(|s| !s.is_expired_at(now_ns));
                            let Some(cur) = current_session else {
                                break;
                            };
                            let fresh_seq = self.sequence.next_strict();
                            let fresh_mac = cur.mac_state.compute_request_mac(
                                fresh_seq,
                                &intent_digest,
                                &requested,
                            );
                            match self.transport.execute_fast_actuation_cycle(
                                cur.session_id,
                                fresh_seq,
                                intent_digest,
                                &fresh_mac,
                                &requested,
                                &dual_channel,
                                now_ns,
                            ) {
                                Ok(Some(res)) => {
                                    fast_result = Some(res);
                                    session_opt = Some(cur);
                                    retried = true;
                                    break;
                                }
                                Ok(None) => break,
                                Err(McuTransportError::McuRejected(
                                    McuCommandError::InvalidProceedToken,
                                )) => {
                                    std::hint::spin_loop();
                                }
                                Err(err) => return Err(Self::map_transport_err(err)),
                            }
                        }
                        if !retried {
                            self.invalidate_session_if_matches(active_session_id);
                            session_opt = self.ensure_authenticated_session(now_ns)?;
                            if let Some(renewed) = session_opt.as_ref() {
                                let retry_seq = self.sequence.next_strict();
                                let retry_mac = renewed.mac_state.compute_request_mac(
                                    retry_seq,
                                    &intent_digest,
                                    &requested,
                                );
                                fast_result = self
                                    .transport
                                    .execute_fast_actuation_cycle(
                                        renewed.session_id,
                                        retry_seq,
                                        intent_digest,
                                        &retry_mac,
                                        &requested,
                                        &dual_channel,
                                        now_ns,
                                    )
                                    .map_err(Self::map_transport_err)?;
                            }
                        }
                    }
                    Err(err) => {
                        if !matches!(
                            err,
                            McuTransportError::McuRejected(
                                McuCommandError::DualChannelTorqueRejected(_)
                            )
                        ) {
                            self.invalidate_session_if_matches(active_session_id);
                        }
                        return Err(Self::map_transport_err(err));
                    }
                }
            }

            if let Some((outcome, clamped_joints, admit_receipt)) = fast_result {
                (outcome, clamped_joints, admit_receipt, session_opt)
            } else {
                let seq = self.sequence.next_strict();
                let uptime_ms = self
                    .transport
                    .uptime_ms()
                    .map_err(Self::map_transport_err)?;
                let token = self.get_or_sign_proceed_token(intent_digest, seq, uptime_ms);
                let frame = CanFdIntentFrame {
                    kind: CanFdCommandKind::Actuate33Dof,
                    sequence: seq,
                    intent_digest,
                    proceed_token: Some(token),
                };
                let (outcome, clamped_joints, admit_receipt) = self
                    .transport
                    .execute_actuation_cycle(&frame, &requested, &dual_channel, now_ns)
                    .map_err(Self::map_transport_err)?;
                (outcome, clamped_joints, admit_receipt, None)
            }
        };

        if let Some(active) = used_session {
            verify_mcu_session_receipt(&outcome.receipt, &active.mac_state, &intent_digest)?;
        } else {
            verify_mcu_receipt(&outcome.receipt, &self.mcu_verifying_key, &intent_digest)?;
        }

        if outcome.stage == WatchdogStage::DeEnergized
            || !outcome.contactor_energized
            || outcome.receipt.estop_tripped
            || !outcome.actuation_permitted
        {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "MCU bloqueou atuação (WatchdogStage::DeEnergized ou contator desenergizado)"
                    .into(),
            ));
        }

        let clamped_joint = clamped_joints[joint_idx];
        let clamped = clamped_joint.torque_nm != proposal.requested_torque_nm
            || clamped_joint.velocity_radps != proposal.requested_velocity_radps
            || clamped_joint.position_rad != proposal.requested_position_rad;

        Ok(SafeActuatorCommand {
            actuator_id: proposal.actuator_id.clone(),
            joint_index: proposal.joint_index,
            proposal_hash: proposal.proposal_hash,
            nonce: proposal.nonce,
            context_id: proposal.context_id,
            requested_torque_nm: proposal.requested_torque_nm,
            applied_torque_nm: clamped_joint.torque_nm,
            requested_velocity_radps: proposal.requested_velocity_radps,
            applied_velocity_radps: clamped_joint.velocity_radps,
            requested_position_rad: proposal.requested_position_rad,
            applied_position_rad: clamped_joint.position_rad,
            clamped,
            watchdog_stage: outcome.stage,
            dual_channel_receipt_hash: Some(admit_receipt.receipt_hash),
            payload: proposal.payload.clone(),
        })
    }
}

fn verify_mcu_receipt(
    receipt: &EtherCatMailboxReceipt,
    mcu_verifying_key: &VerifyingKey,
    expected_intent_digest: &[u8; 32],
) -> Result<(), (BlockedCode, String)> {
    if !receipt.verify(mcu_verifying_key) {
        return Err((
            BlockedCode::BlockedDependencyUnavailable,
            "assinatura Ed25519 do EtherCatMailboxReceipt do MCU inválida".into(),
        ));
    }
    if &receipt.intent_digest != expected_intent_digest {
        return Err((
            BlockedCode::BlockedDependencyUnavailable,
            "intent_digest do EtherCatMailboxReceipt diverge da proposta".into(),
        ));
    }
    Ok(())
}

fn verify_mcu_session_receipt(
    receipt: &EtherCatMailboxReceipt,
    mac_state: &McuSessionMacState,
    expected_intent_digest: &[u8; 32],
) -> Result<(), (BlockedCode, String)> {
    let expected = mac_state.compute_receipt_mac(receipt);
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= expected[i] ^ receipt.mcu_signature[i];
    }
    if diff != 0 {
        return Err((
            BlockedCode::BlockedDependencyUnavailable,
            "autenticador de sessão do EtherCatMailboxReceipt do MCU inválido".into(),
        ));
    }
    if &receipt.intent_digest != expected_intent_digest {
        return Err((
            BlockedCode::BlockedDependencyUnavailable,
            "intent_digest do EtherCatMailboxReceipt diverge da proposta".into(),
        ));
    }
    Ok(())
}

/// Magic de cabeçalho do journal binário pré-alocado (`MmapNonceJournal`).
const JOURNAL_HEADER_MAGIC: &[u8; 8] = b"ARKHAAE1";
/// Versão canônica do esquema binário do journal.
const JOURNAL_SCHEMA_VERSION: u32 = 1;
/// Tamanho fixo do cabeçalho do journal em bytes.
pub(crate) const JOURNAL_HEADER_BYTES: usize = 64;
/// Magic de cada registro append-only do journal.
const JOURNAL_ENTRY_MAGIC: &[u8; 4] = b"AAER";
/// Tamanho fixo de cada registro do journal em bytes.
pub(crate) const JOURNAL_ENTRY_BYTES: usize = 160;
/// Capacidade inicial pré-alocada de registros no arquivo binário.
const DEFAULT_JOURNAL_CAPACITY_ENTRIES: u64 = 32_768;
/// Mensagem determinística de erro quando o journal mmap já possui lock exclusivo ativo.
pub const MMAP_JOURNAL_LOCKED_ERROR: &str =
    "journal mmap já está bloqueado exclusivamente por outra instância";

const CRC32C_TABLES: [[u32; 256]; 4] = {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 4 {
        let mut k = 0usize;
        while k < 256 {
            let prev = tables[t - 1][k];
            tables[t][k] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            k += 1;
        }
        t += 1;
    }
    tables
};

/// Calcula CRC32C (Castagnoli) em Rust puro sem `unsafe` (slice-by-4).
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for chunk in chunks {
        crc ^= u32::from_le_bytes(*chunk);
        crc = CRC32C_TABLES[3][(crc & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((crc >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((crc >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(crc >> 24) as usize];
    }
    for &b in remainder {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
    }
    !crc
}

/// Deriva o caminho canônico do journal binário a partir de `nonce_db_path`.
pub fn journal_path_for_db(db_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.mmap-journal", db_path.display()))
}

fn encode_journal_header(capacity_entries: u64) -> [u8; JOURNAL_HEADER_BYTES] {
    let mut buf = [0u8; JOURNAL_HEADER_BYTES];
    buf[0..8].copy_from_slice(JOURNAL_HEADER_MAGIC);
    buf[8..12].copy_from_slice(&JOURNAL_SCHEMA_VERSION.to_le_bytes());
    buf[12..16].copy_from_slice(&(JOURNAL_ENTRY_BYTES as u32).to_le_bytes());
    buf[16..24].copy_from_slice(&capacity_entries.to_le_bytes());
    let checksum = crc32c(&buf[0..60]);
    buf[60..64].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn decode_journal_header(buf: &[u8; JOURNAL_HEADER_BYTES]) -> Result<u64, String> {
    if &buf[0..8] != JOURNAL_HEADER_MAGIC {
        return Err("magic inválido no cabeçalho do journal mmap".into());
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != JOURNAL_SCHEMA_VERSION {
        return Err(format!(
            "versão de esquema não suportada no journal mmap: {version}"
        ));
    }
    let entry_size = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    if entry_size != JOURNAL_ENTRY_BYTES {
        return Err(format!(
            "tamanho de entrada inválido no journal mmap: {entry_size}"
        ));
    }
    let stored_crc = u32::from_le_bytes(buf[60..64].try_into().unwrap());
    let computed_crc = crc32c(&buf[0..60]);
    if stored_crc != computed_crc {
        return Err("corrupção de checksum CRC32C no cabeçalho do journal mmap".into());
    }
    Ok(u64::from_le_bytes(buf[16..24].try_into().unwrap()))
}

fn encode_journal_entry(sequence: u64, entry: &DurableNonceEntry) -> [u8; JOURNAL_ENTRY_BYTES] {
    let mut buf = [0u8; JOURNAL_ENTRY_BYTES];
    buf[0..4].copy_from_slice(JOURNAL_ENTRY_MAGIC);
    buf[4..6].copy_from_slice(&(JOURNAL_SCHEMA_VERSION as u16).to_le_bytes());
    buf[6] = entry.state as u8;
    buf[7] = entry.reversibility as u8;
    buf[8..16].copy_from_slice(&sequence.to_le_bytes());
    buf[16..48].copy_from_slice(&entry.nonce.0);
    buf[48..80].copy_from_slice(&entry.proposal_hash.0);
    buf[80..112].copy_from_slice(&entry.state_hash.0);
    buf[112..144].copy_from_slice(&entry.context_id.0);
    buf[144..152].copy_from_slice(&entry.consumed_at_ns.to_le_bytes());
    let checksum = crc32c(&buf[0..156]);
    buf[156..160].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn decode_journal_entry(
    expected_sequence: u64,
    buf: &[u8; JOURNAL_ENTRY_BYTES],
) -> Result<DurableNonceEntry, String> {
    if &buf[0..4] != JOURNAL_ENTRY_MAGIC {
        return Err(format!(
            "magic inválido na entrada {expected_sequence} do journal mmap"
        ));
    }
    let version = u16::from_le_bytes(buf[4..6].try_into().unwrap()) as u32;
    if version != JOURNAL_SCHEMA_VERSION {
        return Err(format!(
            "versão de esquema inválida na entrada {expected_sequence}: {version}"
        ));
    }
    let state = NonceRecordState::from_u8(buf[6]).ok_or_else(|| {
        format!(
            "estado inválido ({}) na entrada {expected_sequence} do journal mmap",
            buf[6]
        )
    })?;
    let reversibility = match buf[7] {
        // Entradas legadas v1 gravadas com byte reservado 0 assumem padrão conservador fail-closed.
        0 => EffectReversibility::Irreversible,
        raw => EffectReversibility::from_u8(raw).ok_or_else(|| {
            format!(
                "reversibilidade inválida ({raw}) na entrada {expected_sequence} do journal mmap"
            )
        })?,
    };
    let seq = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    if seq != expected_sequence {
        return Err(format!(
            "sequência fora de ordem no journal mmap: esperado {expected_sequence}, obtido {seq}"
        ));
    }
    let stored_crc = u32::from_le_bytes(buf[156..160].try_into().unwrap());
    let computed_crc = crc32c(&buf[0..156]);
    if stored_crc != computed_crc {
        return Err(format!(
            "corrupção de checksum CRC32C na entrada {expected_sequence} do journal mmap"
        ));
    }
    let mut nonce = [0u8; 32];
    let mut proposal_hash = [0u8; 32];
    let mut state_hash = [0u8; 32];
    let mut context_id = [0u8; 32];
    nonce.copy_from_slice(&buf[16..48]);
    proposal_hash.copy_from_slice(&buf[48..80]);
    state_hash.copy_from_slice(&buf[80..112]);
    context_id.copy_from_slice(&buf[112..144]);
    let consumed_at_ns = i64::from_le_bytes(buf[144..152].try_into().unwrap());
    Ok(DurableNonceEntry {
        nonce: Digest32(nonce),
        proposal_hash: Digest32(proposal_hash),
        state_hash: Digest32(state_hash),
        context_id: Digest32(context_id),
        consumed_at_ns,
        state,
        reversibility,
    })
}

#[cfg(unix)]
pub(crate) fn write_exact_at(file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
pub(crate) fn write_exact_at(mut file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)
}

#[cfg(not(unix))]
pub(crate) fn read_exact_at(mut file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let dir = File::open(parent)?;
    dir.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Hasher O(1) para nonces criptográficos de 32 bytes (já uniformemente distribuídos),
/// eliminando o custo de SipHash-1-3 na tabela de nonces e no índice do journal mmap.
#[derive(Default)]
struct NonceHasher(u64);

impl Hasher for NonceHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
        } else {
            let mut acc = self.0;
            for &b in bytes {
                acc = acc.wrapping_mul(0x1000_0000_01B3) ^ (b as u64);
            }
            self.0 = acc;
        }
    }
}

#[derive(Default, Clone, Copy)]
struct NonceBuildHasher;

impl BuildHasher for NonceBuildHasher {
    type Hasher = NonceHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        NonceHasher(0)
    }
}

struct MmapJournalInner {
    scanned_sequence: u64,
    entries: HashMap<[u8; 32], DurableNonceEntry, NonceBuildHasher>,
}

/// Política explícita de durabilidade em disco do [`MmapNonceJournal`].
///
/// Separa o perfil conservador fail-closed (`StrictSyncPerBatch`, que força
/// `fdatasync` síncrono no checkpoint em disco a cada lote contendo `NonceReserveSync`)
/// do perfil de tempo real de 1 kHz (`RealtimeShmAsyncFlush`), no qual a escrita no hot path
/// ocorre sincronamente em SHM persistente via [`JournalSink`] e o `fdatasync` em disco é
/// desacoplado para o worker assíncrono de checkpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JournalDurabilityPolicy {
    /// Barreira síncrona `fdatasync` (`flush_disk_checkpoint`) por lote contendo `NonceReserveSync`
    /// (perfil conservador fail-closed).
    #[default]
    StrictSyncPerBatch,
    /// Escrita síncrona em SHM persistente (`/dev/shm` ou backend DAX) via [`JournalSink`],
    /// delegando `fdatasync` em disco para o worker assíncrono de checkpoint (fail-closed
    /// em erro de E/S ou saturação de fila) e mantendo `flush_disk_checkpoint()` síncrono em
    /// `drain_pending(true)` / `sync_all()` / `Drop`.
    RealtimeShmAsyncFlush,
}

/// Journal binário append-only pré-alocado com CRC32C, escrita síncrona em memória
/// compartilhada persistente (`/dev/shm` ou backend DAX) no hot path de 1 kHz e
/// checkpointing assíncrono em lote para o disco via [`JournalSink`] e
/// [`JournalDurabilityPolicy`] (`AAE-2`, `AAE-3`, `AAE-6`).
pub struct MmapNonceJournal {
    path: PathBuf,
    durability_policy: JournalDurabilityPolicy,
    capacity_entries: AtomicU64,
    next_sequence: CachePadded<AtomicU64>,
    expand_lock: Mutex<()>,
    inner: Mutex<MmapJournalInner>,
    sink: Box<dyn JournalSink>,
    last_error: RwLock<Option<String>>,
    healthy: AtomicBool,
    telemetry: Arc<JournalSinkTelemetry>,
}

impl MmapNonceJournal {
    /// Abre ou inicializa o journal binário pré-alocado, validando todos os checksums CRC32C.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        Self::open_with_capacity(path, DEFAULT_JOURNAL_CAPACITY_ENTRIES)
    }

    /// Abre ou inicializa o journal binário pré-alocado com capacidade inicial explícita.
    pub fn open_with_capacity(
        path: impl Into<PathBuf>,
        initial_capacity: u64,
    ) -> Result<Self, String> {
        Self::open_with_config(path, initial_capacity, JournalSinkConfig::default())
    }

    /// Abre ou inicializa o journal com capacidade e política de durabilidade
    /// [`JournalDurabilityPolicy`] explícitas, validando todos os checksums CRC32C.
    pub fn open_with_policy(
        path: impl Into<PathBuf>,
        initial_capacity: u64,
        durability_policy: JournalDurabilityPolicy,
    ) -> Result<Self, String> {
        Self::open_with_config_and_policy(
            path,
            initial_capacity,
            JournalSinkConfig::default(),
            durability_policy,
        )
    }

    /// Abre ou inicializa o journal com configuração explícita de SHM/DAX e limite de fila
    /// de checkpoint assíncrono em disco (fail-closed).
    pub fn open_with_config(
        path: impl Into<PathBuf>,
        initial_capacity: u64,
        sink_config: JournalSinkConfig,
    ) -> Result<Self, String> {
        Self::open_with_config_and_policy(
            path,
            initial_capacity,
            sink_config,
            JournalDurabilityPolicy::RealtimeShmAsyncFlush,
        )
    }

    /// Abre ou inicializa o journal com configuração explícita de SHM/DAX e política de
    /// durabilidade [`JournalDurabilityPolicy`].
    pub fn open_with_config_and_policy(
        path: impl Into<PathBuf>,
        initial_capacity: u64,
        sink_config: JournalSinkConfig,
        durability_policy: JournalDurabilityPolicy,
    ) -> Result<Self, String> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err("caminho do journal mmap vazio".into());
        }
        let capacity = initial_capacity.max(64);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("falha ao abrir journal mmap em {}: {e}", path.display()))?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(format!("{MMAP_JOURNAL_LOCKED_ERROR}: {}", path.display()));
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!(
                    "falha ao adquirir lock exclusivo do journal mmap em {}: {e}",
                    path.display()
                ));
            }
        }

        let telemetry = Arc::new(JournalSinkTelemetry::default());

        let meta_len = file
            .metadata()
            .map_err(|e| format!("falha ao inspecionar metadados do journal mmap: {e}"))?
            .len();

        let (capacity_entries, next_sequence, entries) = if meta_len == 0 {
            let total_bytes =
                (JOURNAL_HEADER_BYTES as u64) + capacity * (JOURNAL_ENTRY_BYTES as u64);
            file.set_len(total_bytes)
                .map_err(|e| format!("falha ao pré-alocar journal mmap: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("falha no fsync de pré-alocação do journal mmap: {e}"))?;
            telemetry
                .creation_sync_all_barriers
                .fetch_add(1, Ordering::Relaxed);
            let header = encode_journal_header(capacity);
            write_exact_at(&file, &header, 0)
                .map_err(|e| format!("falha ao gravar cabeçalho do journal mmap: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("falha no fsync inicial do cabeçalho do journal mmap: {e}"))?;
            telemetry
                .creation_sync_all_barriers
                .fetch_add(1, Ordering::Relaxed);
            sync_parent_dir(&path)
                .map_err(|e| format!("falha no fsync do diretório pai do journal mmap: {e}"))?;
            #[cfg(unix)]
            telemetry.parent_dir_syncs.fetch_add(1, Ordering::Relaxed);
            (
                capacity,
                0u64,
                HashMap::with_capacity_and_hasher(16_384, NonceBuildHasher),
            )
        } else {
            if meta_len < JOURNAL_HEADER_BYTES as u64 {
                return Err("journal mmap truncado abaixo do tamanho do cabeçalho".into());
            }
            let mut header_buf = [0u8; JOURNAL_HEADER_BYTES];
            read_exact_at(&file, &mut header_buf, 0)
                .map_err(|e| format!("falha ao ler cabeçalho do journal mmap: {e}"))?;
            let mut cap = decode_journal_header(&header_buf)?;
            let expected_min = (JOURNAL_HEADER_BYTES as u64) + cap * (JOURNAL_ENTRY_BYTES as u64);
            if meta_len < expected_min {
                return Err(format!(
                    "journal mmap truncado: tamanho {meta_len} menor que o esperado {expected_min}"
                ));
            }
            let mut map = HashMap::with_capacity_and_hasher(16_384, NonceBuildHasher);
            let mut seq = 0u64;
            let mut slot_buf = [0u8; JOURNAL_ENTRY_BYTES];
            while seq < cap {
                let offset = (JOURNAL_HEADER_BYTES as u64) + seq * (JOURNAL_ENTRY_BYTES as u64);
                read_exact_at(&file, &mut slot_buf, offset)
                    .map_err(|e| format!("falha ao ler entrada {seq} do journal mmap: {e}"))?;
                if slot_buf.iter().all(|&b| b == 0) {
                    break;
                }
                let decoded = decode_journal_entry(seq, &slot_buf)?;
                map.insert(decoded.nonce.0, decoded);
                seq += 1;
            }

            // Reidrata entradas gravadas no SHM persistente que ainda não haviam concluído
            // checkpoint em disco antes de um crash abrupto (fail-closed em CRC32C).
            let shm_path = shm_journal_path_for_disk(&path, sink_config.shm_dir.as_deref());
            if shm_path.exists() {
                let shm_file = OpenOptions::new().read(true).open(&shm_path).map_err(|e| {
                    format!(
                        "falha ao abrir SHM persistente {} para recuperação: {e}",
                        shm_path.display()
                    )
                })?;
                let shm_len = shm_file
                    .metadata()
                    .map_err(|e| format!("falha ao inspecionar metadados do SHM: {e}"))?
                    .len();
                if shm_len >= JOURNAL_HEADER_BYTES as u64 {
                    let mut shm_header = [0u8; JOURNAL_HEADER_BYTES];
                    read_exact_at(&shm_file, &mut shm_header, 0)
                        .map_err(|e| format!("falha ao ler cabeçalho do SHM: {e}"))?;
                    let shm_cap = decode_journal_header(&shm_header)?;
                    let mut recovered_raw = Vec::new();
                    let mut recovered_entries = Vec::new();
                    let mut shm_seq = seq;
                    while shm_seq < shm_cap {
                        let offset =
                            (JOURNAL_HEADER_BYTES as u64) + shm_seq * (JOURNAL_ENTRY_BYTES as u64);
                        if offset + (JOURNAL_ENTRY_BYTES as u64) > shm_len {
                            break;
                        }
                        read_exact_at(&shm_file, &mut slot_buf, offset).map_err(|e| {
                            format!("falha ao ler entrada {shm_seq} do SHM persistente: {e}")
                        })?;
                        if slot_buf.iter().all(|&b| b == 0) {
                            break;
                        }
                        let decoded = decode_journal_entry(shm_seq, &slot_buf)?;
                        recovered_raw.extend_from_slice(&slot_buf);
                        recovered_entries.push(decoded);
                        shm_seq += 1;
                    }
                    if !recovered_entries.is_empty() {
                        let needed_end = seq.saturating_add(recovered_entries.len() as u64);
                        if needed_end > cap {
                            while cap < needed_end {
                                cap = cap.saturating_add(16_384);
                            }
                            let new_len =
                                (JOURNAL_HEADER_BYTES as u64) + cap * (JOURNAL_ENTRY_BYTES as u64);
                            file.set_len(new_len).map_err(|e| {
                                format!(
                                    "falha ao expandir journal em disco na recuperação SHM: {e}"
                                )
                            })?;
                            file.sync_all().map_err(|e| {
                                format!("falha no fsync de expansão na recuperação SHM: {e}")
                            })?;
                            let new_header = encode_journal_header(cap);
                            write_exact_at(&file, &new_header, 0).map_err(|e| {
                                format!("falha ao atualizar cabeçalho na recuperação SHM: {e}")
                            })?;
                            file.sync_all().map_err(|e| {
                                format!("falha no fsync de cabeçalho na recuperação SHM: {e}")
                            })?;
                        }
                        let start_offset =
                            (JOURNAL_HEADER_BYTES as u64) + seq * (JOURNAL_ENTRY_BYTES as u64);
                        write_exact_at(&file, &recovered_raw, start_offset).map_err(|e| {
                            format!(
                                "falha ao gravar entradas recuperadas do SHM no journal em disco: {e}"
                            )
                        })?;
                        file.sync_all().map_err(|e| {
                            format!("falha no fsync após recuperação do SHM em disco: {e}")
                        })?;
                        for entry in recovered_entries {
                            map.insert(entry.nonce.0, entry);
                            seq += 1;
                        }
                    }
                }
            }
            (cap, seq, map)
        };

        let header = encode_journal_header(capacity_entries);
        let shm_path = rt_frame_shm_path_for_journal(&path);
        let ring = Arc::new(RtFrameShm::open_or_init(&shm_path).map_err(|e| {
            format!(
                "falha ao inicializar ring-buffer RtFrameShm em {}: {e}",
                shm_path.display()
            )
        })?);
        let sink = ShmDiskCheckpointSink::start(
            file,
            &path,
            capacity_entries,
            &header,
            &sink_config,
            Arc::clone(&telemetry),
            ring,
        )?;

        Ok(Self {
            path,
            durability_policy,
            capacity_entries: AtomicU64::new(capacity_entries),
            next_sequence: CachePadded(AtomicU64::new(next_sequence)),
            expand_lock: Mutex::new(()),
            inner: Mutex::new(MmapJournalInner {
                scanned_sequence: next_sequence,
                entries,
            }),
            sink: Box::new(sink),
            last_error: RwLock::new(None),
            healthy: AtomicBool::new(true),
            telemetry,
        })
    }

    /// Retorna a política de durabilidade configurada para este journal.
    pub fn durability_policy(&self) -> JournalDurabilityPolicy {
        self.durability_policy
    }

    /// Retorna a telemetria atômica de sincronização e checkpoint do journal.
    pub fn telemetry(&self) -> Arc<JournalSinkTelemetry> {
        Arc::clone(&self.telemetry)
    }

    #[cfg(test)]
    fn inject_async_flush_io_error_for_test(&self) {
        self.sink.inject_io_error_for_test();
    }

    #[cfg(test)]
    fn sync_telemetry(&self) -> Arc<JournalSinkTelemetry> {
        self.telemetry()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna o número atual de entradas pendentes na fila de checkpoint em disco.
    pub fn pending_checkpoint_entries(&self) -> usize {
        self.sink.pending_checkpoint_entries()
    }
    fn record_error(&self, err: &str) {
        self.healthy.store(false, Ordering::Release);
        if let Ok(mut guard) = self.last_error.write() {
            if guard.is_none() {
                *guard = Some(err.to_owned());
            }
        }
    }

    fn current_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    #[cold]
    fn ensure_capacity_for(&self, needed_end: u64) -> Result<(), String> {
        let _expand_guard = self.expand_lock.lock().map_err(|_| {
            self.record_error("lock de expansão do journal mmap envenenado");
            "lock de expansão do journal mmap envenenado".to_owned()
        })?;
        let current_cap = self.capacity_entries.load(Ordering::Acquire);
        if needed_end <= current_cap {
            return Ok(());
        }
        let mut new_cap = current_cap;
        while new_cap < needed_end {
            new_cap = new_cap.saturating_add(16_384);
        }
        let header = encode_journal_header(new_cap);
        self.sink
            .expand_capacity(new_cap, &header)
            .inspect_err(|msg| {
                self.record_error(msg);
            })?;
        self.capacity_entries.store(new_cap, Ordering::Release);
        Ok(())
    }

    fn append_entry(&self, entry: &DurableNonceEntry, sync_data: bool) -> Result<(), String> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(self
                .current_error()
                .unwrap_or_else(|| "journal mmap indisponível".into()));
        }
        self.sink.health_check().inspect_err(|err| {
            self.record_error(err);
        })?;

        let seq = self.next_sequence.fetch_add(1, Ordering::AcqRel);
        if seq >= self.capacity_entries.load(Ordering::Acquire) {
            self.ensure_capacity_for(seq.saturating_add(1))?;
        }

        let encoded = encode_journal_entry(seq, entry);
        let kind = if sync_data {
            RtFrameKind::NonceReserveSync
        } else {
            RtFrameKind::NonceCompleteDeferred
        };

        if self.durability_policy == JournalDurabilityPolicy::RealtimeShmAsyncFlush {
            // Caminho crítico RT 1 kHz: submissão lock-free direta no ring-buffer SHM
            // (sem `pwrite`, sem `Mutex`, sem `Condvar`, sem `yield_now()` e sem `HashMap::insert`).
            self.sink
                .try_enqueue_rt_frame(seq, &encoded, kind)
                .inspect_err(|msg| {
                    self.record_error(msg);
                })?;
            return Ok(());
        }

        // Perfil conservador `StrictSyncPerBatch`: escrita síncrona + `fdatasync` por lote.
        self.sink
            .write_rt_batch(seq, &encoded, 1, sync_data)
            .inspect_err(|msg| {
                self.record_error(msg);
            })?;
        if sync_data {
            self.sink.flush_disk_checkpoint().inspect_err(|msg| {
                self.record_error(msg);
            })?;
        }
        Ok(())
    }

    fn drain_pending(&self, force_sync: bool) -> Result<(), String> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(self
                .current_error()
                .unwrap_or_else(|| "journal mmap indisponível".into()));
        }
        if force_sync || self.sink.pending_checkpoint_entries() > 0 {
            self.sink.flush_disk_checkpoint().inspect_err(|msg| {
                self.record_error(msg);
            })?;
        }
        Ok(())
    }

    fn refresh_entries_map_locked(&self, guard: &mut MmapJournalInner) -> Result<(), String> {
        let target_seq = self.next_sequence.load(Ordering::Acquire);
        if guard.scanned_sequence >= target_seq {
            return Ok(());
        }
        let file = OpenOptions::new()
            .read(true)
            .open(&self.path)
            .map_err(|e| {
                format!(
                    "falha ao abrir journal mmap {} para reconstrução de índice: {e}",
                    self.path.display()
                )
            })?;
        let mut slot_buf = [0u8; JOURNAL_ENTRY_BYTES];
        let mut seq = guard.scanned_sequence;
        while seq < target_seq {
            let offset = (JOURNAL_HEADER_BYTES as u64) + seq * (JOURNAL_ENTRY_BYTES as u64);
            read_exact_at(&file, &mut slot_buf, offset)
                .map_err(|e| format!("falha ao ler entrada {seq} do journal mmap: {e}"))?;
            if slot_buf.iter().all(|&b| b == 0) {
                break;
            }
            let decoded = decode_journal_entry(seq, &slot_buf)?;
            guard.entries.insert(decoded.nonce.0, decoded);
            seq += 1;
        }
        guard.scanned_sequence = seq;
        Ok(())
    }
}

impl Drop for MmapNonceJournal {
    fn drop(&mut self) {
        if self.healthy.load(Ordering::Acquire) {
            let _ = self.drain_pending(true);
        }
    }
}

impl DurableNonceJournal for MmapNonceJournal {
    fn health_check(&self) -> Result<(), (BlockedCode, String)> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                self.current_error()
                    .unwrap_or_else(|| "journal mmap indisponível ou corrompido".into()),
            ));
        }
        self.sink
            .health_check()
            .map_err(|err| (BlockedCode::BlockedDependencyUnavailable, err))
    }

    fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        let mut uncertain = *entry;
        uncertain.state = NonceRecordState::Uncertain;
        self.append_entry(&uncertain, true)
    }

    fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        let mut completed = *entry;
        completed.state = NonceRecordState::Completed;
        // UNCERTAIN já foi registrado no SHM RT antes do despacho; em crash
        // antes do flush de COMPLETED, a recuperação preserva UNCERTAIN fail-closed.
        self.append_entry(&completed, false)
    }

    fn mark_reconciled_safe_stop(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        let mut reconciled = *entry;
        reconciled.state = NonceRecordState::ReconciledSafeStop;
        self.append_entry(&reconciled, true)?;
        if self.durability_policy == JournalDurabilityPolicy::RealtimeShmAsyncFlush {
            self.drain_pending(true)?;
        }
        Ok(())
    }

    fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String> {
        self.drain_pending(false)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "lock do journal mmap envenenado".to_owned())?;
        self.refresh_entries_map_locked(&mut guard)?;
        Ok(guard.entries.values().copied().collect())
    }

    fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String> {
        self.drain_pending(false)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "lock do journal mmap envenenado".to_owned())?;
        self.refresh_entries_map_locked(&mut guard)?;
        Ok(guard
            .entries
            .values()
            .filter(|e| e.state == NonceRecordState::Uncertain)
            .map(|e| UncertainActionRecord {
                nonce: e.nonce,
                proposal_hash: e.proposal_hash,
                state_hash: e.state_hash,
                context_id: e.context_id,
                consumed_at_ns: e.consumed_at_ns,
                reversibility: e.reversibility,
            })
            .collect())
    }

    fn sync_all(&self) -> Result<(), String> {
        self.drain_pending(true)
    }

    fn abort_handle(&self) {
        self.healthy.store(false, Ordering::Release);
        self.sink.abort();
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug)]
struct SafetyPlaneState {
    plane: SafetyPlane,
    last_heartbeat_ns: i64,
}

#[cfg(any(test, feature = "test-utils"))]
#[inline]
fn elapsed_since_heartbeat_ms(now_ns: i64, last_heartbeat_ns: i64) -> u64 {
    let delta_ns = now_ns.saturating_sub(last_heartbeat_ns);
    if delta_ns <= 0 {
        0
    } else {
        (delta_ns as u64) / 1_000_000
    }
}

/// Wrapper sincronizado em memória em torno de `arkhe_gate::SafetyPlane`, restrito a
/// `#[cfg(any(test, feature = "test-utils"))]` para impedir uso em binários de produção (`CG-7`).
#[cfg(any(test, feature = "test-utils"))]
pub struct EmbeddedSafetyPlane {
    inner: Mutex<SafetyPlaneState>,
}

#[cfg(any(test, feature = "test-utils"))]
impl Default for EmbeddedSafetyPlane {
    fn default() -> Self {
        Self::new(SafetyLimits::default())
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl EmbeddedSafetyPlane {
    /// Cria uma `SafetyPlane` embutida com limites imutáveis (`CG-3`) e instante inicial de heartbeat `0`.
    pub fn new(limits: SafetyLimits) -> Self {
        Self::with_initial_heartbeat(limits, 0)
    }

    /// Cria uma `SafetyPlane` embutida com limites imutáveis (`CG-3`) e instante inicial explícito de heartbeat.
    pub fn with_initial_heartbeat(limits: SafetyLimits, initial_heartbeat_ns: i64) -> Self {
        Self {
            inner: Mutex::new(SafetyPlaneState {
                plane: SafetyPlane::new(limits),
                last_heartbeat_ns: initial_heartbeat_ns,
            }),
        }
    }

    /// Retorna os limites imutáveis configurados na `SafetyPlane`.
    pub fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.limits())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Retorna o estágio atual do watchdog hierárquico.
    pub fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.stage())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Retorna o total de violações de autoridade (`CG-3`) rejeitadas.
    pub fn authority_violations(&self) -> Result<u64, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.authority_violations())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Retorna o total de ativações de clamp registradas pela `SafetyPlane`.
    pub fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)> {
        self.inner
            .lock()
            .map(|guard| guard.plane.clamp_activations())
            .map_err(|_| {
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    "lock interno da SafetyPlane envenenado".into(),
                )
            })
    }

    /// Encaminha um heartbeat para a `SafetyPlane`, reiniciando o temporizador e restaurando `WatchdogStage::Nominal`.
    pub fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        guard.last_heartbeat_ns = now_ns;
        match guard.plane.evaluate_command(SafetyCommand::Heartbeat, 0) {
            SafetyDecision::HeartbeatAck { stage } => Ok(stage),
            other => Err((
                BlockedCode::BlockedSafetyViolation,
                format!("resposta inesperada da SafetyPlane ao heartbeat: {other:?}"),
            )),
        }
    }

    /// Avança o watchdog hierárquico com base no tempo decorrido desde o último heartbeat.
    pub fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        let elapsed_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_heartbeat_ns);
        Ok(guard.plane.tick_watchdog(elapsed_ms))
    }

    /// Avalia comandos administrativos ou de controle diretamente na `SafetyPlane`.
    ///
    /// Preserva a imutabilidade `CG-3`: qualquer tentativa de `DisableSafetyPlane` ou
    /// `ModifyLimits` é sempre rejeitada com `REJECTED_AUTHORITY_VIOLATION`.
    pub fn evaluate_control_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)> {
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        if matches!(cmd, SafetyCommand::Heartbeat) {
            guard.last_heartbeat_ns = now_ns;
            return Ok(guard.plane.evaluate_command(cmd, 0));
        }
        let elapsed_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_heartbeat_ns);
        Ok(guard.plane.evaluate_command(cmd, elapsed_ms))
    }

    /// Aplica clamps físicos de torque, velocidade e posição e avalia `WatchdogStage` antes do token.
    pub fn enforce(
        &self,
        proposal: &ActionProposal,
        now_ns: i64,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        if proposal.actuator_id.trim().is_empty() {
            return Err((
                BlockedCode::BlockedSafetyViolation,
                "identificador de atuador vazio".into(),
            ));
        }
        let mut guard = self.inner.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })?;
        let elapsed_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_heartbeat_ns);
        let decision = guard.plane.evaluate_command(
            SafetyCommand::Actuate {
                joint_index: proposal.joint_index,
                torque_nm: proposal.requested_torque_nm,
                velocity_radps: proposal.requested_velocity_radps,
                position_rad: proposal.requested_position_rad,
            },
            elapsed_ms,
        );
        drop(guard);

        match decision {
            SafetyDecision::Clamped {
                torque_nm,
                velocity_radps,
                position_rad,
                stage,
            } => {
                if stage == WatchdogStage::DeEnergized {
                    return Err((
                        BlockedCode::BlockedSafetyViolation,
                        "WatchdogStage::DeEnergized bloqueia atuação".into(),
                    ));
                }
                let clamped = torque_nm != proposal.requested_torque_nm
                    || velocity_radps != proposal.requested_velocity_radps
                    || position_rad != proposal.requested_position_rad;
                Ok(SafeActuatorCommand {
                    actuator_id: proposal.actuator_id.clone(),
                    joint_index: proposal.joint_index,
                    proposal_hash: proposal.proposal_hash,
                    nonce: proposal.nonce,
                    context_id: proposal.context_id,
                    requested_torque_nm: proposal.requested_torque_nm,
                    applied_torque_nm: torque_nm,
                    requested_velocity_radps: proposal.requested_velocity_radps,
                    applied_velocity_radps: velocity_radps,
                    requested_position_rad: proposal.requested_position_rad,
                    applied_position_rad: position_rad,
                    clamped,
                    watchdog_stage: stage,
                    dual_channel_receipt_hash: None,
                    payload: proposal.payload.clone(),
                })
            }
            SafetyDecision::Rejected { code, .. } => {
                Err((BlockedCode::BlockedSafetyViolation, code.to_owned()))
            }
            SafetyDecision::HeartbeatAck { .. } => Err((
                BlockedCode::BlockedSafetyViolation,
                "decisão inesperada de heartbeat durante atuação".into(),
            )),
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl SafetyPlaneClient for EmbeddedSafetyPlane {
    fn health_check(&self) -> Result<(), (BlockedCode, String)> {
        self.inner.lock().map(|_| ()).map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock interno da SafetyPlane envenenado".into(),
            )
        })
    }

    fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)> {
        EmbeddedSafetyPlane::limits(self)
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
        EmbeddedSafetyPlane::watchdog_stage(self)
    }

    fn authority_violations(&self) -> Result<u64, (BlockedCode, String)> {
        EmbeddedSafetyPlane::authority_violations(self)
    }

    fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)> {
        EmbeddedSafetyPlane::clamp_activations(self)
    }

    fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        EmbeddedSafetyPlane::forward_heartbeat(self, now_ns)
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        EmbeddedSafetyPlane::tick_watchdog(self, now_ns)
    }

    fn evaluate_control_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)> {
        EmbeddedSafetyPlane::evaluate_control_command(self, cmd, now_ns)
    }

    fn enforce(
        &self,
        proposal: &ActionProposal,
        now_ns: i64,
    ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
        EmbeddedSafetyPlane::enforce(self, proposal, now_ns)
    }
}

mod serde_sig64 {
    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Sig64Visitor;

        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("64 bytes de assinatura Ed25519")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"64 bytes"))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(idx, &"64 bytes"))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Sig64Visitor)
    }
}

/// Token criptográfico Ed25519 vinculado à tupla `(proposal_hash, state_hash, nonce, context_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationToken {
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub nonce: Digest32,
    pub context_id: Digest32,
    pub expires_at_ns: i64,
    /// Assinatura Ed25519 de 64 bytes sobre o vínculo canônico da ação e expiração.
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
}

/// Calcula o digest canônico de vínculo sobre `(proposal_hash, state_hash, nonce, context_id)`.
pub fn compute_action_binding(
    proposal_hash: Digest32,
    state_hash: Digest32,
    nonce: Digest32,
    context_id: Digest32,
) -> Digest32 {
    let mut buf = [0u8; 128];
    buf[0..32].copy_from_slice(&proposal_hash.0);
    buf[32..64].copy_from_slice(&state_hash.0);
    buf[64..96].copy_from_slice(&nonce.0);
    buf[96..128].copy_from_slice(&context_id.0);
    Digest32::blake3(AAE_BINDING_DOMAIN, &buf)
}

/// Constrói o payload canônico assinado pelo token Ed25519 sem alocação no heap.
pub fn compute_token_signing_payload(
    binding: Digest32,
    expires_at_ns: i64,
) -> [u8; AAE_TOKEN_SIGNING_PAYLOAD_LEN] {
    let mut buf = [0u8; AAE_TOKEN_SIGNING_PAYLOAD_LEN];
    let domain_len = AAE_TOKEN_SIGNATURE_DOMAIN.len();
    buf[..domain_len].copy_from_slice(AAE_TOKEN_SIGNATURE_DOMAIN);
    buf[domain_len..domain_len + 32].copy_from_slice(&binding.0);
    buf[domain_len + 32..].copy_from_slice(&expires_at_ns.to_le_bytes());
    buf
}

/// Assina um [`AuthorizationToken`] Ed25519 vinculado à tupla `(proposal_hash, state_hash, nonce, context_id)`.
pub fn sign_authorization_token(
    signing_key: &SigningKey,
    proposal_hash: Digest32,
    state_hash: Digest32,
    nonce: Digest32,
    context_id: Digest32,
    expires_at_ns: i64,
) -> AuthorizationToken {
    let binding = compute_action_binding(proposal_hash, state_hash, nonce, context_id);
    let payload = compute_token_signing_payload(binding, expires_at_ns);
    let signature = signing_key.sign(&payload).to_bytes();
    AuthorizationToken {
        proposal_hash,
        state_hash,
        nonce,
        context_id,
        expires_at_ns,
        signature,
    }
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Erro retornado pelo `AuthorizationStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationStoreError {
    Unavailable(String),
    InvalidToken(String),
}

/// Repositório de chaves/políticas de autorização consultado no caminho crítico.
pub trait AuthorizationStore: Send + Sync {
    /// Verifica saúde imediata do store (fail-closed em caso de indisponibilidade/corrupção).
    fn health_check(&self) -> Result<(), String>;

    /// Valida a assinatura criptográfica Ed25519 do token sobre o vínculo canônico da ação.
    fn verify_token_signature(
        &self,
        token: &AuthorizationToken,
    ) -> Result<(), AuthorizationStoreError>;

    /// Valida a assinatura criptográfica Ed25519 reutilizando um `binding` já calculado.
    fn verify_token_signature_with_binding(
        &self,
        token: &AuthorizationToken,
        _binding: Digest32,
    ) -> Result<(), AuthorizationStoreError> {
        self.verify_token_signature(token)
    }
}

/// Elemento de corpo finito `GF(2^255 - 19)` em representação 4×64 bits (`u64`, módulo
/// reduzido `2^256 - 38`) sem `unsafe`: 16 multiplicações `u64×u64->u128` por produto e
/// pontos afins de Niels de apenas 96 bytes.
#[derive(Clone, Copy)]
struct Fe64([u64; 4]);

impl Fe64 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    #[inline]
    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    #[inline]
    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let l0 = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let l1 = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let l2 = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let l3 = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) & !(1u64 << 63);
        Self([l0, l1, l2, l3])
    }

    #[inline(always)]
    fn add_u64(l: [u64; 4], v: u64) -> Self {
        let (r0, c0) = l[0].overflowing_add(v);
        let (r1, c1) = l[1].overflowing_add(c0 as u64);
        let (r2, c2) = l[2].overflowing_add(c1 as u64);
        let (r3, c3) = l[3].overflowing_add(c2 as u64);
        let r0 = r0.wrapping_add((c3 as u64) * 38);
        Self([r0, r1, r2, r3])
    }

    #[inline(always)]
    fn add(&self, rhs: &Self) -> Self {
        let (s0, c0) = self.0[0].overflowing_add(rhs.0[0]);
        let (s1, c1a) = self.0[1].overflowing_add(rhs.0[1]);
        let (s1, c1b) = s1.overflowing_add(c0 as u64);
        let (s2, c2a) = self.0[2].overflowing_add(rhs.0[2]);
        let (s2, c2b) = s2.overflowing_add((c1a | c1b) as u64);
        let (s3, c3a) = self.0[3].overflowing_add(rhs.0[3]);
        let (s3, c3b) = s3.overflowing_add((c2a | c2b) as u64);
        Self::add_u64([s0, s1, s2, s3], ((c3a | c3b) as u64) * 38)
    }

    #[inline(always)]
    fn sub(&self, rhs: &Self) -> Self {
        // Calcula `self + (2^256 - 38) - rhs` em aritmética sem branch.
        let (d0, b0) = self.0[0].overflowing_sub(rhs.0[0]);
        let (d1, b1a) = self.0[1].overflowing_sub(rhs.0[1]);
        let (d1, b1b) = d1.overflowing_sub(b0 as u64);
        let (d2, b2a) = self.0[2].overflowing_sub(rhs.0[2]);
        let (d2, b2b) = d2.overflowing_sub((b1a | b1b) as u64);
        let (d3, b3a) = self.0[3].overflowing_sub(rhs.0[3]);
        let (d3, b3b) = d3.overflowing_sub((b2a | b2b) as u64);
        let borrow = (b3a | b3b) as u64;
        let sub_val = borrow * 38;
        let (r0, u0) = d0.overflowing_sub(sub_val);
        let (r1, u1) = d1.overflowing_sub(u0 as u64);
        let (r2, u2) = d2.overflowing_sub(u1 as u64);
        let (r3, u3) = d3.overflowing_sub(u2 as u64);
        let r0 = r0.wrapping_sub((u3 as u64) * 38);
        Self([r0, r1, r2, r3])
    }

    #[inline(always)]
    fn double(&self) -> Self {
        let top = self.0[3] >> 63;
        let s0 = self.0[0] << 1;
        let s1 = (self.0[1] << 1) | (self.0[0] >> 63);
        let s2 = (self.0[2] << 1) | (self.0[1] >> 63);
        let s3 = (self.0[3] << 1) | (self.0[2] >> 63);
        Self::add_u64([s0, s1, s2, s3], top * 38)
    }

    #[inline]
    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline(always)]
    fn mul(&self, rhs: &Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;

        let t = a0 * b0;
        let r0 = t as u64;
        let t = a0 * b1 + (t >> 64);
        let r1 = t as u64;
        let t = a0 * b2 + (t >> 64);
        let r2 = t as u64;
        let t = a0 * b3 + (t >> 64);
        let r3 = t as u64;
        let r4 = (t >> 64) as u64;

        let t = a1 * b0 + (r1 as u128);
        let r1 = t as u64;
        let t = a1 * b1 + (r2 as u128) + (t >> 64);
        let r2 = t as u64;
        let t = a1 * b2 + (r3 as u128) + (t >> 64);
        let r3 = t as u64;
        let t = a1 * b3 + (r4 as u128) + (t >> 64);
        let r4 = t as u64;
        let r5 = (t >> 64) as u64;

        let t = a2 * b0 + (r2 as u128);
        let r2 = t as u64;
        let t = a2 * b1 + (r3 as u128) + (t >> 64);
        let r3 = t as u64;
        let t = a2 * b2 + (r4 as u128) + (t >> 64);
        let r4 = t as u64;
        let t = a2 * b3 + (r5 as u128) + (t >> 64);
        let r5 = t as u64;
        let r6 = (t >> 64) as u64;

        let t = a3 * b0 + (r3 as u128);
        let r3 = t as u64;
        let t = a3 * b1 + (r4 as u128) + (t >> 64);
        let r4 = t as u64;
        let t = a3 * b2 + (r5 as u128) + (t >> 64);
        let r5 = t as u64;
        let t = a3 * b3 + (r6 as u128) + (t >> 64);
        let r6 = t as u64;
        let r7 = (t >> 64) as u64;

        let t = (r0 as u128) + (r4 as u128) * 38;
        let out0 = t as u64;
        let t = (r1 as u128) + (r5 as u128) * 38 + (t >> 64);
        let out1 = t as u64;
        let t = (r2 as u128) + (r6 as u128) * 38 + (t >> 64);
        let out2 = t as u64;
        let t = (r3 as u128) + (r7 as u128) * 38 + (t >> 64);
        let out3 = t as u64;
        let carry = (t >> 64) as u64;

        Self::add_u64([out0, out1, out2, out3], carry * 38)
    }

    #[inline(always)]
    fn square(&self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;

        let t = a0 * a1;
        let r1 = t as u64;
        let t = a0 * a2 + (t >> 64);
        let r2 = t as u64;
        let t = a0 * a3 + (t >> 64);
        let r3 = t as u64;
        let r4 = (t >> 64) as u64;

        let t = a1 * a2 + (r3 as u128);
        let r3 = t as u64;
        let t = a1 * a3 + (r4 as u128) + (t >> 64);
        let r4 = t as u64;
        let r5 = (t >> 64) as u64;

        let t = a2 * a3 + (r5 as u128);
        let r5 = t as u64;
        let r6 = (t >> 64) as u64;

        let r7 = r6 >> 63;
        let r6 = (r6 << 1) | (r5 >> 63);
        let r5 = (r5 << 1) | (r4 >> 63);
        let r4 = (r4 << 1) | (r3 >> 63);
        let r3 = (r3 << 1) | (r2 >> 63);
        let r2 = (r2 << 1) | (r1 >> 63);
        let r1 = r1 << 1;

        let t = a0 * a0;
        let r0 = t as u64;
        let t = (r1 as u128) + (t >> 64);
        let r1 = t as u64;
        let t = a1 * a1 + (r2 as u128) + (t >> 64);
        let r2 = t as u64;
        let t = (r3 as u128) + (t >> 64);
        let r3 = t as u64;
        let t = a2 * a2 + (r4 as u128) + (t >> 64);
        let r4 = t as u64;
        let t = (r5 as u128) + (t >> 64);
        let r5 = t as u64;
        let t = a3 * a3 + (r6 as u128) + (t >> 64);
        let r6 = t as u64;
        let r7 = r7 + ((t >> 64) as u64);

        let t = (r0 as u128) + (r4 as u128) * 38;
        let out0 = t as u64;
        let t = (r1 as u128) + (r5 as u128) * 38 + (t >> 64);
        let out1 = t as u64;
        let t = (r2 as u128) + (r6 as u128) * 38 + (t >> 64);
        let out2 = t as u64;
        let t = (r3 as u128) + (r7 as u128) * 38 + (t >> 64);
        let out3 = t as u64;
        let carry = (t >> 64) as u64;

        Self::add_u64([out0, out1, out2, out3], carry * 38)
    }

    #[inline]
    fn pow2k(&self, k: u32) -> Self {
        let mut x = *self;
        for _ in 0..k {
            x = x.square();
        }
        x
    }

    /// Calcula `(self^(2^250 - 1), self^11)` via cadeia de adição ótima.
    fn pow22501(&self) -> (Self, Self) {
        let t0 = self.square();
        let t1 = t0.square().square();
        let t2 = self.mul(&t1);
        let t3 = t0.mul(&t2);
        let t4 = t3.square();
        let t5 = t2.mul(&t4);
        let t6 = t5.pow2k(5);
        let t7 = t6.mul(&t5);
        let t8 = t7.pow2k(10);
        let t9 = t8.mul(&t7);
        let t10 = t9.pow2k(20);
        let t11 = t10.mul(&t9);
        let t12 = t11.pow2k(10);
        let t13 = t12.mul(&t7);
        let t14 = t13.pow2k(50);
        let t15 = t14.mul(&t13);
        let t16 = t15.pow2k(100);
        let t17 = t16.mul(&t15);
        let t18 = t17.pow2k(50);
        let t19 = t18.mul(&t13);
        (t19, t3)
    }

    /// Multiplica por escalar `u64` com redução rápida módulo `2^256 - 38` (4 muls).
    #[inline(always)]
    fn mul_u64(&self, rhs: u64) -> Self {
        let b = rhs as u128;
        let t = (self.0[0] as u128) * b;
        let r0 = t as u64;
        let t = (self.0[1] as u128) * b + (t >> 64);
        let r1 = t as u64;
        let t = (self.0[2] as u128) * b + (t >> 64);
        let r2 = t as u64;
        let t = (self.0[3] as u128) * b + (t >> 64);
        let r3 = t as u64;
        let carry = (t >> 64) as u64;
        Self::add_u64([r0, r1, r2, r3], carry * 38)
    }

    #[inline(always)]
    fn lincomb_i64(u: &Self, f: i64, v: &Self, g: i64) -> Self {
        let ut = if f >= 0 {
            u.mul_u64(f as u64)
        } else {
            u.mul_u64(f.unsigned_abs()).neg()
        };
        let vt = if g >= 0 {
            v.mul_u64(g as u64)
        } else {
            v.mul_u64(g.unsigned_abs()).neg()
        };
        ut.add(&vt)
    }

    /// Calcula `self^(p - 2) = self^(2^255 - 21) mod p` em tempo constante (usado na inicialização).
    fn invert(&self) -> Self {
        let (t19, t3) = self.pow22501();
        let t20 = t19.pow2k(5);
        t20.mul(&t3)
    }

    /// Inversão modular em tempo variável via Binary Extended GCD em lotes de 30 passos
    /// (Pornin 2020) para verificação Ed25519 sobre entradas públicas (`Z` do ponto esperado).
    /// Retorna `ZERO` se `self ≡ 0 (mod p)`.
    fn invert_vartime(&self) -> Self {
        const P_LIMBS: [u64; 4] = [
            0xffff_ffff_ffff_ffed,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ];
        const MASK31: u64 = (1u64 << 31) - 1;

        #[inline(always)]
        fn bit_len(x: &[u64; 4]) -> u32 {
            if x[3] != 0 {
                256 - x[3].leading_zeros()
            } else if x[2] != 0 {
                192 - x[2].leading_zeros()
            } else if x[1] != 0 {
                128 - x[1].leading_zeros()
            } else {
                64 - x[0].leading_zeros()
            }
        }

        #[inline(always)]
        fn top31(x: &[u64; 4], shift: u32) -> u64 {
            let word = (shift / 64) as usize;
            let bit = shift % 64;
            let lo = x[word] >> bit;
            let hi = if bit == 0 || word + 1 >= 4 {
                0
            } else {
                x[word + 1] << (64 - bit)
            };
            lo | hi
        }

        #[inline(always)]
        fn lincomb_shr30(a: &[u64; 4], f: i64, b: &[u64; 4], g: i64) -> ([u64; 4], bool) {
            let fi = f as i128;
            let gi = g as i128;
            let mut t = (a[0] as i128) * fi + (b[0] as i128) * gi;
            let r0 = t as u64;
            t = (t >> 64) + (a[1] as i128) * fi + (b[1] as i128) * gi;
            let r1 = t as u64;
            t = (t >> 64) + (a[2] as i128) * fi + (b[2] as i128) * gi;
            let r2 = t as u64;
            t = (t >> 64) + (a[3] as i128) * fi + (b[3] as i128) * gi;
            let r3 = t as u64;
            let r4 = (t >> 64) as i64;

            let s0 = (r0 >> 30) | (r1 << 34);
            let s1 = (r1 >> 30) | (r2 << 34);
            let s2 = (r2 >> 30) | (r3 << 34);
            let s3 = (r3 >> 30) | ((r4 as u64) << 34);
            if r4 < 0 {
                // Negação em complemento de dois de `[s0, s1, s2, s3]`.
                let (n0, c0) = (!s0).overflowing_add(1);
                let (n1, c1) = (!s1).overflowing_add(c0 as u64);
                let (n2, c2) = (!s2).overflowing_add(c1 as u64);
                let n3 = (!s3).wrapping_add(c2 as u64);
                ([n0, n1, n2, n3], true)
            } else {
                ([s0, s1, s2, s3], false)
            }
        }

        // Reduz `self` canonicamente para `[0, p)`.
        let canonical = self.to_bytes();
        let mut a = [
            u64::from_le_bytes(canonical[0..8].try_into().unwrap()),
            u64::from_le_bytes(canonical[8..16].try_into().unwrap()),
            u64::from_le_bytes(canonical[16..24].try_into().unwrap()),
            u64::from_le_bytes(canonical[24..32].try_into().unwrap()),
        ];
        if (a[0] | a[1] | a[2] | a[3]) == 0 {
            return Self::ZERO;
        }
        let mut b = P_LIMBS;
        let mut u = Self::ONE;
        let mut v = Self::ZERO;
        let mut total_shift: u32 = 0;

        while (a[1] | a[2] | a[3] | b[1] | b[2] | b[3]) != 0 {
            let n = bit_len(&a).max(bit_len(&b));
            let shift = n.saturating_sub(31);
            let mut ah = top31(&a, shift);
            let mut bh = top31(&b, shift);
            let mut al = a[0] & MASK31;
            let mut bl = b[0] & MASK31;

            let mut f0: i64 = 1;
            let mut g0: i64 = 0;
            let mut f1: i64 = 0;
            let mut g1: i64 = 1;

            for _ in 0..30 {
                if (al & 1) == 0 {
                    ah >>= 1;
                    al >>= 1;
                    f1 <<= 1;
                    g1 <<= 1;
                } else if (bl & 1) == 0 {
                    bh >>= 1;
                    bl >>= 1;
                    f0 <<= 1;
                    g0 <<= 1;
                } else if ah >= bh {
                    ah = (ah - bh) >> 1;
                    al = al.wrapping_sub(bl) >> 1;
                    f0 -= f1;
                    g0 -= g1;
                    f1 <<= 1;
                    g1 <<= 1;
                } else {
                    bh = (bh - ah) >> 1;
                    bl = bl.wrapping_sub(al) >> 1;
                    f1 -= f0;
                    g1 -= g0;
                    f0 <<= 1;
                    g0 <<= 1;
                }
            }

            let (a_new, neg_a) = lincomb_shr30(&a, f0, &b, g0);
            let (b_new, neg_b) = lincomb_shr30(&a, f1, &b, g1);
            if neg_a {
                f0 = -f0;
                g0 = -g0;
            }
            if neg_b {
                f1 = -f1;
                g1 = -g1;
            }
            let u_new = Self::lincomb_i64(&u, f0, &v, g0);
            let v_new = Self::lincomb_i64(&u, f1, &v, g1);

            a = a_new;
            b = b_new;
            u = u_new;
            v = v_new;
            total_shift += 30;

            if (a[0] | a[1] | a[2] | a[3]) == 0 || (b[0] | b[1] | b[2] | b[3]) == 0 {
                break;
            }
        }

        // Fase final exata em 64 bits (`a < 2^64`, `b < 2^64`).
        let mut a64 = a[0];
        let mut b64 = b[0];
        while a64 != 0 && b64 != 0 {
            if (a64 & 1) == 0 {
                let tz = a64.trailing_zeros();
                a64 >>= tz;
                v = Self::mul_pow2_small(&v, tz);
                total_shift += tz;
            } else if (b64 & 1) == 0 {
                let tz = b64.trailing_zeros();
                b64 >>= tz;
                u = Self::mul_pow2_small(&u, tz);
                total_shift += tz;
            } else if a64 >= b64 {
                a64 = (a64 - b64) >> 1;
                u = u.sub(&v);
                v = v.add(&v);
                total_shift += 1;
            } else {
                b64 = (b64 - a64) >> 1;
                v = v.sub(&u);
                u = u.add(&u);
                total_shift += 1;
            }
        }

        let res = if a64 == 1 { u } else { v };
        Self::mul_inv2_pow(&res, total_shift)
    }

    #[inline(always)]
    fn mul_pow2_small(x: &Self, k: u32) -> Self {
        if k == 0 {
            return *x;
        }
        if k < 64 {
            x.mul_u64(1u64 << k)
        } else {
            let mut acc = *x;
            let mut rem = k;
            while rem >= 63 {
                acc = acc.mul_u64(1u64 << 63);
                rem -= 63;
            }
            if rem > 0 {
                acc = acc.mul_u64(1u64 << rem);
            }
            acc
        }
    }

    /// Multiplica `x` por `2^(-shift) mod p` usando tabela pré-computada de potências de `2^(-1)`.
    #[inline]
    fn mul_inv2_pow(x: &Self, mut shift: u32) -> Self {
        static INV2_POW2K: OnceLock<[Fe64; 11]> = OnceLock::new();
        let table = INV2_POW2K.get_or_init(|| {
            // 2^(-1) mod (2^255 - 19) = (p + 1) / 2 = 2^254 - 9.
            let inv2 = Fe64([
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x3fff_ffff_ffff_ffff,
            ]);
            let mut arr = [Fe64::ONE; 11];
            arr[0] = inv2;
            for i in 1..11 {
                arr[i] = arr[i - 1].square();
            }
            arr
        });
        let mut acc = *x;
        let mut bit = 0usize;
        while shift != 0 {
            if (shift & 1) != 0 {
                acc = acc.mul(&table[bit]);
            }
            shift >>= 1;
            bit += 1;
        }
        acc
    }

    /// Calcula `self^((p - 5) / 8) = self^(2^252 - 3) mod p`.
    fn pow_p58(&self) -> Self {
        let (t19, _) = self.pow22501();
        let t20 = t19.pow2k(2);
        self.mul(&t20)
    }

    fn to_bytes(self) -> [u8; 32] {
        // Reduz o bit 255 (`2^255 ≡ 19 mod p`), trazendo o valor para `< 2^255 + 19`.
        let top = self.0[3] >> 63;
        let mut l = [self.0[0], self.0[1], self.0[2], self.0[3] & !(1u64 << 63)];
        if top != 0 {
            let (r0, c0) = l[0].overflowing_add(19);
            let (r1, c1) = l[1].overflowing_add(c0 as u64);
            let (r2, c2) = l[2].overflowing_add(c1 as u64);
            let r3 = l[3].wrapping_add(c2 as u64);
            l = [r0, r1, r2, r3];
        }
        // Se `l >= 2^255 - 19`, então `l + 19 >= 2^255` (bit 255 = 1).
        let (q0, c0) = l[0].overflowing_add(19);
        let (q1, c1) = l[1].overflowing_add(c0 as u64);
        let (q2, c2) = l[2].overflowing_add(c1 as u64);
        let q3 = l[3].wrapping_add(c2 as u64);
        if (q3 >> 63) != 0 {
            l = [q0, q1, q2, q3 & !(1u64 << 63)];
        }
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&l[0].to_le_bytes());
        out[8..16].copy_from_slice(&l[1].to_le_bytes());
        out[16..24].copy_from_slice(&l[2].to_le_bytes());
        out[24..32].copy_from_slice(&l[3].to_le_bytes());
        out
    }

    fn edwards_d() -> Self {
        static D: OnceLock<Fe64> = OnceLock::new();
        *D.get_or_init(|| {
            let num = Fe64::ZERO.sub(&Fe64::from_u64(121_665));
            let den = Fe64::from_u64(121_666).invert();
            num.mul(&den)
        })
    }

    fn edwards_d2() -> Self {
        static D2: OnceLock<Fe64> = OnceLock::new();
        *D2.get_or_init(|| {
            let d = Self::edwards_d();
            d.add(&d)
        })
    }

    fn sqrt_m1() -> Self {
        static SQRT_M1: OnceLock<Fe64> = OnceLock::new();
        *SQRT_M1.get_or_init(|| {
            // sqrt(-1) = 2^((p - 1) / 4) mod p (RFC 8032 §5.1).
            Fe64::from_bytes(&[
                0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18,
                0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f,
                0x80, 0x24, 0x83, 0x2b,
            ])
        })
    }
}

/// Ponto afim pré-computado em coordenadas de Niels sobre `Fe64` (`(y+x, y-x, 2*d*x*y)`, 96 bytes)
/// para adição mista de 7 multiplicações na verificação Ed25519.
#[derive(Clone, Copy)]
struct AffineNielsPoint {
    y_plus_x: Fe64,
    y_minus_x: Fe64,
    xy2d: Fe64,
}

impl AffineNielsPoint {
    const IDENTITY: Self = Self {
        y_plus_x: Fe64::ONE,
        y_minus_x: Fe64::ONE,
        xy2d: Fe64::ZERO,
    };
}

#[derive(Clone, Copy)]
struct ExtendedPoint {
    x: Fe64,
    y: Fe64,
    z: Fe64,
    t: Fe64,
}

impl ExtendedPoint {
    const IDENTITY: Self = Self {
        x: Fe64::ZERO,
        y: Fe64::ONE,
        z: Fe64::ONE,
        t: Fe64::ZERO,
    };

    fn from_compressed(bytes: &[u8; 32]) -> Option<Self> {
        let y = Fe64::from_bytes(bytes);
        let y2 = y.square();
        let u = y2.sub(&Fe64::ONE);
        let v = y2.mul(&Fe64::edwards_d()).add(&Fe64::ONE);
        let v3 = v.square().mul(&v);
        let v7 = v3.square().mul(&v);
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow_p58());
        let vx2 = v.mul(&x.square());
        if vx2.to_bytes() != u.to_bytes() {
            x = x.mul(&Fe64::sqrt_m1());
            let vx2_alt = v.mul(&x.square());
            if vx2_alt.to_bytes() != u.to_bytes() {
                return None;
            }
        }
        let sign_bit = bytes[31] >> 7;
        if (x.to_bytes()[0] & 1) != sign_bit {
            x = x.neg();
        }
        let t = x.mul(&y);
        let pt = Self {
            x,
            y,
            z: Fe64::ONE,
            t,
        };
        if &pt.compress() == bytes {
            Some(pt)
        } else {
            None
        }
    }

    #[inline]
    fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square();
        let c = c.add(&c);
        let h = a.add(&b);
        let x_plus_y = self.x.add(&self.y);
        let e = h.sub(&x_plus_y.square());
        let g = a.sub(&b);
        let f = c.add(&g);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    #[inline]
    fn from_niels_pos(rhs: &AffineNielsPoint) -> Self {
        let a = rhs.y_plus_x.sub(&rhs.y_minus_x);
        let d = rhs.y_plus_x.add(&rhs.y_minus_x);
        Self {
            x: a.double(),
            y: d.double(),
            z: Fe64::from_u64(4),
            t: a.mul(&d),
        }
    }

    #[inline]
    fn from_niels_neg(rhs: &AffineNielsPoint) -> Self {
        let a = rhs.y_minus_x.sub(&rhs.y_plus_x);
        let d = rhs.y_minus_x.add(&rhs.y_plus_x);
        Self {
            x: a.double(),
            y: d.double(),
            z: Fe64::from_u64(4),
            t: a.mul(&d),
        }
    }

    #[inline]
    fn add_niels(&self, rhs: &AffineNielsPoint) -> Self {
        let y_plus_x = self.y.add(&self.x);
        let y_minus_x = self.y.sub(&self.x);
        let pp = y_plus_x.mul(&rhs.y_plus_x);
        let mm = y_minus_x.mul(&rhs.y_minus_x);
        let txy2d = self.t.mul(&rhs.xy2d);
        let z2 = self.z.double();
        let a = pp.sub(&mm);
        let b = z2.sub(&txy2d);
        let c = z2.add(&txy2d);
        let d = pp.add(&mm);
        Self {
            x: a.mul(&b),
            y: c.mul(&d),
            z: b.mul(&c),
            t: a.mul(&d),
        }
    }

    #[inline]
    fn sub_niels(&self, rhs: &AffineNielsPoint) -> Self {
        let y_plus_x = self.y.add(&self.x);
        let y_minus_x = self.y.sub(&self.x);
        let pp = y_plus_x.mul(&rhs.y_minus_x);
        let mm = y_minus_x.mul(&rhs.y_plus_x);
        let txy2d = self.t.mul(&rhs.xy2d);
        let z2 = self.z.double();
        let a = pp.sub(&mm);
        let b = z2.add(&txy2d);
        let c = z2.sub(&txy2d);
        let d = pp.add(&mm);
        Self {
            x: a.mul(&b),
            y: c.mul(&d),
            z: b.mul(&c),
            t: a.mul(&d),
        }
    }

    #[inline]
    fn add_niels_xyz_only(&self, rhs: &AffineNielsPoint) -> Self {
        let y_plus_x = self.y.add(&self.x);
        let y_minus_x = self.y.sub(&self.x);
        let pp = y_plus_x.mul(&rhs.y_plus_x);
        let mm = y_minus_x.mul(&rhs.y_minus_x);
        let txy2d = self.t.mul(&rhs.xy2d);
        let z2 = self.z.double();
        let a = pp.sub(&mm);
        let b = z2.sub(&txy2d);
        let c = z2.add(&txy2d);
        let d = pp.add(&mm);
        Self {
            x: a.mul(&b),
            y: c.mul(&d),
            z: b.mul(&c),
            t: Fe64::ZERO,
        }
    }

    #[inline]
    fn sub_niels_xyz_only(&self, rhs: &AffineNielsPoint) -> Self {
        let y_plus_x = self.y.add(&self.x);
        let y_minus_x = self.y.sub(&self.x);
        let pp = y_plus_x.mul(&rhs.y_minus_x);
        let mm = y_minus_x.mul(&rhs.y_plus_x);
        let txy2d = self.t.mul(&rhs.xy2d);
        let z2 = self.z.double();
        let a = pp.sub(&mm);
        let b = z2.add(&txy2d);
        let c = z2.sub(&txy2d);
        let d = pp.add(&mm);
        Self {
            x: a.mul(&b),
            y: c.mul(&d),
            z: b.mul(&c),
            t: Fe64::ZERO,
        }
    }

    #[inline]
    fn add_extended(&self, rhs: &Self) -> Self {
        let y1_plus_x1 = self.y.add(&self.x);
        let y1_minus_x1 = self.y.sub(&self.x);
        let y2_plus_x2 = rhs.y.add(&rhs.x);
        let y2_minus_x2 = rhs.y.sub(&rhs.x);
        let pp = y1_plus_x1.mul(&y2_plus_x2);
        let mm = y1_minus_x1.mul(&y2_minus_x2);
        let t2d = self.t.mul(&rhs.t).mul(&Fe64::edwards_d2());
        let z2 = self.z.mul(&rhs.z);
        let z2 = z2.add(&z2);
        let a = pp.sub(&mm);
        let b = z2.sub(&t2d);
        let c = z2.add(&t2d);
        let d = pp.add(&mm);
        Self {
            x: a.mul(&b),
            y: c.mul(&d),
            z: b.mul(&c),
            t: a.mul(&d),
        }
    }

    #[inline]
    fn compress(&self) -> [u8; 32] {
        let recip = self.z.invert_vartime();
        let x = self.x.mul(&recip);
        let y = self.y.mul(&recip);
        let mut s = y.to_bytes();
        s[31] ^= (x.to_bytes()[0] & 1) << 7;
        s
    }
}

/// Tabela comb assinada de 8 passagens sobre `Fe64` (`11 + 11 + 10 = 32` dentes,
/// `1024 + 1024 + 512 = 2.560` pontos afins de Niels em alocação contígua única = **240 KiB por tabela**).
///
/// Executa apenas `7D + 47A` (~385 ops de corpo) com extração SWAR de 32 dentes em 4 multiplicações,
/// mantendo verificação Ed25519 bit-a-bit idêntica.
struct AffineNielsTable {
    entries: Box<[AffineNielsPoint; 2560]>,
}

impl AffineNielsTable {
    const PASSES: usize = 8;
    const TEETH: usize = 32; // 32 * 8 = 256 bits exatos
    const W1_OFF: usize = 1024;
    const W2_OFF: usize = 2048;

    fn create(point: &EdwardsPoint) -> Self {
        let start = ExtendedPoint::from_compressed(&point.compress().to_bytes())
            .expect("ponto Ed25519 validado por curve25519-dalek deve descomprimir em Fe64");

        // Constrói os 32 pontos base dos dentes: `P_j = 2^(8 * j) * P`.
        let mut tooth_pos = [ExtendedPoint::IDENTITY; Self::TEETH];
        let mut tooth_neg = [ExtendedPoint::IDENTITY; Self::TEETH];
        let mut cur = start;
        for j in 0..Self::TEETH {
            tooth_pos[j] = cur;
            tooth_neg[j] = ExtendedPoint {
                x: cur.x.neg(),
                y: cur.y,
                z: cur.z,
                t: cur.t.neg(),
            };
            if j + 1 < Self::TEETH {
                for _ in 0..Self::PASSES {
                    cur = cur.double();
                }
            }
        }

        let mut raw = Vec::with_capacity(2560);
        // Sub-comb 0: dentes 0..11 (1024 entradas)
        for idx in 0..1024usize {
            let mut acc = tooth_pos[10];
            for j in 0..10 {
                if ((idx >> j) & 1) != 0 {
                    acc = acc.add_extended(&tooth_pos[j]);
                } else {
                    acc = acc.add_extended(&tooth_neg[j]);
                }
            }
            raw.push(acc);
        }
        // Sub-comb 1: dentes 11..22 (1024 entradas)
        for idx in 0..1024usize {
            let mut acc = tooth_pos[21];
            for j in 0..10 {
                if ((idx >> j) & 1) != 0 {
                    acc = acc.add_extended(&tooth_pos[11 + j]);
                } else {
                    acc = acc.add_extended(&tooth_neg[11 + j]);
                }
            }
            raw.push(acc);
        }
        // Sub-comb 2: dentes 22..32 (512 entradas)
        for idx in 0..512usize {
            let mut acc = tooth_pos[31];
            for j in 0..9 {
                if ((idx >> j) & 1) != 0 {
                    acc = acc.add_extended(&tooth_pos[22 + j]);
                } else {
                    acc = acc.add_extended(&tooth_neg[22 + j]);
                }
            }
            raw.push(acc);
        }

        // Inversão em lote de Montgomery: 1 única inversão de corpo para todos os 2.560 pontos.
        let n = raw.len();
        let mut prefix = Vec::with_capacity(n);
        let mut acc = Fe64::ONE;
        for pt in &raw {
            acc = acc.mul(&pt.z);
            prefix.push(acc);
        }
        let mut inv_acc = acc.invert_vartime();
        let d2 = Fe64::edwards_d2();
        let mut entries = Box::new([AffineNielsPoint::IDENTITY; 2560]);
        for i in (0..n).rev() {
            let prev = if i == 0 { Fe64::ONE } else { prefix[i - 1] };
            let z_inv = inv_acc.mul(&prev);
            inv_acc = inv_acc.mul(&raw[i].z);
            let x = raw[i].x.mul(&z_inv);
            let y = raw[i].y.mul(&z_inv);
            entries[i] = AffineNielsPoint {
                y_plus_x: y.add(&x),
                y_minus_x: y.sub(&x),
                xy2d: x.mul(&y).mul(&d2),
            };
        }

        Self { entries }
    }

    /// Converte um escalar canônico `0 <= s < L` para 4 limbs `u64` de bits assinados
    /// `(u >> 1) | (1 << 255)` (256 bits = `32 × 8`), onde `u = s` (ímpar) ou `u = s + L` (par).
    #[inline(always)]
    fn scalar_to_signed_256(bytes: &[u8; 32]) -> [u64; 4] {
        const L0: u64 = 0x5812_631a_5cf5_d3ed;
        const L1: u64 = 0x14de_f9de_a2f7_9cd6;
        const L2: u64 = 0x0000_0000_0000_0000;
        const L3: u64 = 0x1000_0000_0000_0000;

        let mut u0 = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let mut u1 = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let mut u2 = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let mut u3 = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

        if (u0 & 1) == 0 {
            let (s0, c0) = u0.overflowing_add(L0);
            let (s1, c1a) = u1.overflowing_add(L1);
            let (s1, c1b) = s1.overflowing_add(c0 as u64);
            let (s2, c2a) = u2.overflowing_add(L2);
            let (s2, c2b) = s2.overflowing_add((c1a | c1b) as u64);
            let s3 = u3.wrapping_add(L3).wrapping_add((c2a | c2b) as u64);
            u0 = s0;
            u1 = s1;
            u2 = s2;
            u3 = s3;
        }

        [
            (u0 >> 1) | (u1 << 63),
            (u1 >> 1) | (u2 << 63),
            (u2 >> 1) | (u3 << 63),
            (u3 >> 1) | (1u64 << 63),
        ]
    }

    /// Extrai os 32 dentes do passo `pass` (`0..8`) em 4 multiplicações SWAR.
    #[inline(always)]
    fn extract_pass_32(limbs: &[u64; 4], pass: usize) -> u32 {
        const MASK: u64 = 0x0101_0101_0101_0101;
        const MULT: u64 = 0x0102_0408_1020_4080;
        let t0 = (((limbs[0] >> pass) & MASK).wrapping_mul(MULT) >> 56) as u32;
        let t1 = (((limbs[1] >> pass) & MASK).wrapping_mul(MULT) >> 56) as u32;
        let t2 = (((limbs[2] >> pass) & MASK).wrapping_mul(MULT) >> 56) as u32;
        let t3 = (((limbs[3] >> pass) & MASK).wrapping_mul(MULT) >> 56) as u32;
        t0 | (t1 << 8) | (t2 << 16) | (t3 << 24)
    }

    /// Calcula `s * base_table + k * neg_pk_table` em 8 passagens (`7D + 47A`, ~385 ops de corpo).
    #[inline]
    fn mul_two_scalars(
        base_table: &Self,
        s_bytes: &[u8; 32],
        neg_pk_table: &Self,
        k_bytes: &[u8; 32],
    ) -> ExtendedPoint {
        let sw = Self::scalar_to_signed_256(s_bytes);
        let kw = Self::scalar_to_signed_256(k_bytes);

        let sb7 = Self::extract_pass_32(&sw, 7);
        let kb7 = Self::extract_pass_32(&kw, 7);

        let c0 = (sb7 & 0x7FF) as usize;
        let mut acc = if (c0 & 0x400) != 0 {
            ExtendedPoint::from_niels_pos(&base_table.entries[c0 & 0x3FF])
        } else {
            ExtendedPoint::from_niels_neg(&base_table.entries[(!c0) & 0x3FF])
        };
        let c1 = ((sb7 >> 11) & 0x7FF) as usize;
        acc = if (c1 & 0x400) != 0 {
            acc.add_niels(&base_table.entries[Self::W1_OFF + (c1 & 0x3FF)])
        } else {
            acc.sub_niels(&base_table.entries[Self::W1_OFF + ((!c1) & 0x3FF)])
        };
        let c2 = ((sb7 >> 22) & 0x3FF) as usize;
        acc = if (c2 & 0x200) != 0 {
            acc.add_niels(&base_table.entries[Self::W2_OFF + (c2 & 0x1FF)])
        } else {
            acc.sub_niels(&base_table.entries[Self::W2_OFF + ((!c2) & 0x1FF)])
        };
        let k0 = (kb7 & 0x7FF) as usize;
        acc = if (k0 & 0x400) != 0 {
            acc.add_niels(&neg_pk_table.entries[k0 & 0x3FF])
        } else {
            acc.sub_niels(&neg_pk_table.entries[(!k0) & 0x3FF])
        };
        let k1 = ((kb7 >> 11) & 0x7FF) as usize;
        acc = if (k1 & 0x400) != 0 {
            acc.add_niels(&neg_pk_table.entries[Self::W1_OFF + (k1 & 0x3FF)])
        } else {
            acc.sub_niels(&neg_pk_table.entries[Self::W1_OFF + ((!k1) & 0x3FF)])
        };
        let k2 = ((kb7 >> 22) & 0x3FF) as usize;
        acc = if (k2 & 0x200) != 0 {
            acc.add_niels_xyz_only(&neg_pk_table.entries[Self::W2_OFF + (k2 & 0x1FF)])
        } else {
            acc.sub_niels_xyz_only(&neg_pk_table.entries[Self::W2_OFF + ((!k2) & 0x1FF)])
        };

        for pass in (0..7).rev() {
            acc = acc.double();
            let sb = Self::extract_pass_32(&sw, pass);
            let kb = Self::extract_pass_32(&kw, pass);

            let c0 = (sb & 0x7FF) as usize;
            acc = if (c0 & 0x400) != 0 {
                acc.add_niels(&base_table.entries[c0 & 0x3FF])
            } else {
                acc.sub_niels(&base_table.entries[(!c0) & 0x3FF])
            };
            let c1 = ((sb >> 11) & 0x7FF) as usize;
            acc = if (c1 & 0x400) != 0 {
                acc.add_niels(&base_table.entries[Self::W1_OFF + (c1 & 0x3FF)])
            } else {
                acc.sub_niels(&base_table.entries[Self::W1_OFF + ((!c1) & 0x3FF)])
            };
            let c2 = ((sb >> 22) & 0x3FF) as usize;
            acc = if (c2 & 0x200) != 0 {
                acc.add_niels(&base_table.entries[Self::W2_OFF + (c2 & 0x1FF)])
            } else {
                acc.sub_niels(&base_table.entries[Self::W2_OFF + ((!c2) & 0x1FF)])
            };
            let k0 = (kb & 0x7FF) as usize;
            acc = if (k0 & 0x400) != 0 {
                acc.add_niels(&neg_pk_table.entries[k0 & 0x3FF])
            } else {
                acc.sub_niels(&neg_pk_table.entries[(!k0) & 0x3FF])
            };
            let k1 = ((kb >> 11) & 0x7FF) as usize;
            acc = if (k1 & 0x400) != 0 {
                acc.add_niels(&neg_pk_table.entries[Self::W1_OFF + (k1 & 0x3FF)])
            } else {
                acc.sub_niels(&neg_pk_table.entries[Self::W1_OFF + ((!k1) & 0x3FF)])
            };
            let k2 = ((kb >> 22) & 0x3FF) as usize;
            acc = if (k2 & 0x200) != 0 {
                acc.add_niels_xyz_only(&neg_pk_table.entries[Self::W2_OFF + (k2 & 0x1FF)])
            } else {
                acc.sub_niels_xyz_only(&neg_pk_table.entries[Self::W2_OFF + ((!k2) & 0x1FF)])
            };
        }

        acc
    }
}

fn shared_small_order_compressed_points() -> &'static [[u8; 32]; 8] {
    static TABLE: OnceLock<[[u8; 32]; 8]> = OnceLock::new();
    TABLE.get_or_init(|| std::array::from_fn(|i| EIGHT_TORSION[i].compress().to_bytes()))
}

#[inline]
fn is_small_order_compressed_r(r_bytes: &[u8; 32]) -> bool {
    // Os 8 pontos de torção Ed25519 iniciam apenas com 0x00, 0x01, 0x26, 0xc7 ou 0xec;
    // atalho O(1) evita 8 comparações de 32 bytes em >98% das assinaturas válidas.
    if !matches!(r_bytes[0], 0x00 | 0x01 | 0x26 | 0xc7 | 0xec) {
        return false;
    }
    shared_small_order_compressed_points()
        .iter()
        .any(|small| small == r_bytes)
}

fn shared_basepoint_vartime_table() -> &'static AffineNielsTable {
    static TABLE: OnceLock<AffineNielsTable> = OnceLock::new();
    TABLE.get_or_init(|| AffineNielsTable::create(&ED25519_BASEPOINT_POINT))
}

/// Implementação concorrente em memória de [`AuthorizationStore`] com verificação
/// estrita Ed25519 (`ed25519-dalek` / `curve25519-dalek`, tabela afim de Niels O(1)
/// pré-computada para o ponto base e a chave pública fixa, lock-free) sobre o vínculo
/// canônico da ação e controle explícito de saúde para testes fail-closed (`AAE-1`, `AAE-4`, `AAE-5`).
pub struct Ed25519AuthorizationStore {
    verifying_key: VerifyingKey,
    verifying_key_bytes: [u8; 32],
    neg_pk_table: Option<AffineNielsTable>,
    healthy: AtomicBool,
}

impl Ed25519AuthorizationStore {
    /// Cria o store a partir da chave pública Ed25519 autorizada.
    pub fn new(verifying_key: VerifyingKey) -> Self {
        let _ = shared_basepoint_vartime_table();
        let verifying_key_bytes = verifying_key.to_bytes();
        let neg_pk_table = CompressedEdwardsY(verifying_key_bytes)
            .decompress()
            .filter(|point| !point.is_small_order())
            .map(|point| AffineNielsTable::create(&(-point)));
        Self {
            verifying_key,
            verifying_key_bytes,
            neg_pk_table,
            healthy: AtomicBool::new(true),
        }
    }

    /// Cria o store a partir dos 32 bytes codificados da chave pública Ed25519.
    pub fn from_public_key_bytes(bytes: &[u8; 32]) -> Result<Self, AuthorizationStoreError> {
        let verifying_key = VerifyingKey::from_bytes(bytes).map_err(|_| {
            AuthorizationStoreError::InvalidToken("chave pública Ed25519 inválida".into())
        })?;
        Ok(Self::new(verifying_key))
    }

    /// Cria o store extraindo apenas a chave pública de verificação de um `SigningKey`.
    pub fn from_signing_key(signing_key: &SigningKey) -> Self {
        Self::new(signing_key.verifying_key())
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Marca o store como saudável ou indisponível/corrompido (watchdog AAE-5).
    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }
}

impl AuthorizationStore for Ed25519AuthorizationStore {
    fn health_check(&self) -> Result<(), String> {
        if self.healthy.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err("authorization_store indisponível ou corrompido".into())
        }
    }

    fn verify_token_signature(
        &self,
        token: &AuthorizationToken,
    ) -> Result<(), AuthorizationStoreError> {
        let binding = compute_action_binding(
            token.proposal_hash,
            token.state_hash,
            token.nonce,
            token.context_id,
        );
        self.verify_token_signature_with_binding(token, binding)
    }

    fn verify_token_signature_with_binding(
        &self,
        token: &AuthorizationToken,
        binding: Digest32,
    ) -> Result<(), AuthorizationStoreError> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(AuthorizationStoreError::Unavailable(
                "authorization_store indisponível ou corrompido".into(),
            ));
        }
        let Some(neg_pk_table) = self.neg_pk_table.as_ref() else {
            return Err(AuthorizationStoreError::InvalidToken(
                "chave pública Ed25519 de ordem pequena ou inválida".into(),
            ));
        };
        let r_bytes: &[u8; 32] = token.signature[..32].try_into().unwrap();
        let s_bytes: [u8; 32] = token.signature[32..64].try_into().unwrap();

        let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
            return Err(AuthorizationStoreError::InvalidToken(
                "assinatura Ed25519 do token inválida".into(),
            ));
        };

        if is_small_order_compressed_r(r_bytes) {
            return Err(AuthorizationStoreError::InvalidToken(
                "assinatura Ed25519 do token inválida".into(),
            ));
        }

        const DOM_LEN: usize = AAE_TOKEN_SIGNATURE_DOMAIN.len();
        let mut msg = [0u8; 32 + 32 + DOM_LEN + 32 + 8];
        msg[0..32].copy_from_slice(r_bytes);
        msg[32..64].copy_from_slice(&self.verifying_key_bytes);
        msg[64..64 + DOM_LEN].copy_from_slice(AAE_TOKEN_SIGNATURE_DOMAIN);
        msg[64 + DOM_LEN..96 + DOM_LEN].copy_from_slice(&binding.0);
        msg[96 + DOM_LEN..104 + DOM_LEN].copy_from_slice(&token.expires_at_ns.to_le_bytes());
        let mut h = Sha512::new();
        h.update(msg);
        let k = Scalar::from_hash(h);

        let expected_r = AffineNielsTable::mul_two_scalars(
            shared_basepoint_vartime_table(),
            &s.to_bytes(),
            neg_pk_table,
            &k.to_bytes(),
        );
        if &expected_r.compress() == r_bytes {
            Ok(())
        } else {
            Err(AuthorizationStoreError::InvalidToken(
                "assinatura Ed25519 do token inválida".into(),
            ))
        }
    }
}

/// Interface de despacho para o atuador após aprovação em todas as barreiras.
pub trait ActuatorDispatcher: Send + Sync {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String>;
}

/// Despachante de produção para o barramento EtherCAT de 33 DOF via [`NonBlockingBusMailbox`].
///
/// Traduz cada [`SafeActuatorCommand`] já validado pela `SafetyPlane` em uma atualização
/// de [`JointCommand`] na caixa postal sem bloqueio consumida pelo `EtherCatMaster`.
#[cfg(feature = "ethercat-dispatch")]
pub struct EtherCatMailboxDispatcher {
    mailbox: NonBlockingBusMailbox,
    pending_frame: Mutex<[JointCommand; DOF_COUNT]>,
    default_mode: OperationMode,
}

#[cfg(feature = "ethercat-dispatch")]
impl EtherCatMailboxDispatcher {
    /// Cria um despachante EtherCAT operando em modo `CyclicSynchronousPosition`.
    pub fn new(mailbox: NonBlockingBusMailbox) -> Self {
        Self::with_mode(mailbox, OperationMode::CyclicSynchronousPosition)
    }

    /// Cria um despachante EtherCAT com o modo de operação CiA 402 especificado.
    pub fn with_mode(mailbox: NonBlockingBusMailbox, default_mode: OperationMode) -> Self {
        Self {
            mailbox,
            pending_frame: Mutex::new([JointCommand::default(); DOF_COUNT]),
            default_mode,
        }
    }

    /// Retorna referência à caixa postal compartilhada com o `EtherCatMaster`.
    pub fn mailbox(&self) -> &NonBlockingBusMailbox {
        &self.mailbox
    }

    /// Retorna cópia do último quadro de 33 comandos publicado na caixa postal.
    pub fn last_frame(&self) -> Result<[JointCommand; DOF_COUNT], String> {
        self.pending_frame
            .lock()
            .map(|guard| *guard)
            .map_err(|_| "quadro pendente EtherCAT envenenado".to_owned())
    }

    fn resolve_joint(command: &SafeActuatorCommand) -> Result<JointId, String> {
        validate_ethercat_joint_identity(command.joint_index, &command.actuator_id)
    }
}

#[cfg(feature = "ethercat-dispatch")]
fn validate_ethercat_joint_identity(joint_index: u8, actuator_id: &str) -> Result<JointId, String> {
    let joint = JointId::from_index(joint_index as usize).ok_or_else(|| {
        format!(
            "índice de junta EtherCAT fora dos limites de {DOF_COUNT} DOF: {joint_index} (máximo {})",
            DOF_COUNT - 1
        )
    })?;
    if joint.name() != actuator_id {
        return Err(format!(
            "divergência entre joint_index={joint_index} (esperado '{}') e actuator_id='{actuator_id}'",
            joint.name()
        ));
    }
    Ok(joint)
}

#[cfg(feature = "ethercat-dispatch")]
impl ActuatorDispatcher for EtherCatMailboxDispatcher {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        let joint = Self::resolve_joint(command)?;
        let joint_cmd = if command.watchdog_stage == WatchdogStage::DeEnergized {
            JointCommand {
                target_position_rad: 0.0,
                target_velocity_rad_s: 0.0,
                target_torque_nm: 0.0,
                mode: self.default_mode,
            }
        } else {
            JointCommand {
                target_position_rad: command.applied_position_rad as f32,
                target_velocity_rad_s: command.applied_velocity_radps as f32,
                target_torque_nm: command.applied_torque_nm as f32,
                mode: self.default_mode,
            }
        };

        let mut frame = self
            .pending_frame
            .lock()
            .map_err(|_| "quadro pendente EtherCAT envenenado".to_owned())?;
        frame[joint.index()] = joint_cmd;
        if !self.mailbox.try_publish_commands(&frame) {
            return Err("caixa postal EtherCAT ocupada ou indisponível".to_owned());
        }
        Ok(vec![joint.index() as u8])
    }
}

/// Recibo emitido exclusivamente quando uma ação é aprovada e despachada.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionReceipt {
    pub binding: Digest32,
    pub requested_torque_nm: f64,
    pub applied_torque_nm: f64,
    pub applied_velocity_radps: f64,
    pub applied_position_rad: f64,
    pub clamped: bool,
    pub watchdog_stage: WatchdogStage,
    pub safety_evaluated_before_token: bool,
    /// Hash criptográfico `receipt_hash` emitido por `SafetyLayer::verify_dual_channel` (`ADR-001`).
    pub dual_channel_receipt_hash: Option<[u8; 32]>,
    pub effect_reversibility: EffectReversibility,
    pub actuator_response: Vec<u8>,
}

/// Telemetria de latência por estágio do pipeline normativo [`AuthorizedActionExecutor::execute`]
/// (em nanossegundos), usada para auditoria e perfilamento do orçamento `AAE-6` (`<= 100 µs`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecuteStageTimingsNs {
    /// Gate 0: leitura da página SHM do kill switch e verificação de saúde das dependências.
    pub gate0_kill_switch_and_health_ns: u64,
    /// Etapa 1: `SafetyPlaneClient::enforce` (MCU dual-channel + HMAC + clamps 33 DOF).
    pub stage1_safety_plane_ns: u64,
    /// Etapa 2: validação criptográfica Ed25519 do token e vínculo com `state_hash`.
    pub stage2_ed25519_verify_ns: u64,
    /// Etapa 3: consumo atômico do nonce em memória + reserva `UNCERTAIN` no journal SHM.
    pub stage3_nonce_and_journal_reserve_ns: u64,
    /// Etapa 4: despacho para o atuador + marcação `COMPLETED` no journal SHM.
    pub stage4_dispatch_and_journal_complete_ns: u64,
    /// Latência total medida de ponta a ponta em nanossegundos.
    pub total_ns: u64,
}

/// Decisão determinística do `AuthorizedActionExecutor`.
#[derive(Debug, Clone, PartialEq)]
pub enum ExecutionDecision {
    Approved(ExecutionReceipt),
    Blocked { code: BlockedCode, reason: String },
}

impl ExecutionDecision {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved(_))
    }

    pub fn blocked_code(&self) -> Option<BlockedCode> {
        match self {
            Self::Blocked { code, .. } => Some(*code),
            Self::Approved(_) => None,
        }
    }
}

/// Configuração da camada híbrida de nonces e WAL SQLite.
#[derive(Debug, Clone)]
pub struct HybridNonceWalConfig {
    pub nonce_db_path: PathBuf,
    pub initial_kill_switch_mode: InitialKillSwitchMode,
    /// Intervalo (em registros) entre checkpoints `PASSIVE` assíncronos no WAL.
    pub checkpoint_interval: usize,
}

impl HybridNonceWalConfig {
    pub fn halted(nonce_db_path: impl Into<PathBuf>) -> Self {
        Self {
            nonce_db_path: nonce_db_path.into(),
            initial_kill_switch_mode: InitialKillSwitchMode::Halted,
            checkpoint_interval: 1024,
        }
    }
}

fn open_and_initialize_sqlite(
    path: &Path,
    initial_mode: InitialKillSwitchMode,
) -> Result<(Connection, Vec<Digest32>, u8), String> {
    if path == Path::new(":memory:") || path.as_os_str().is_empty() {
        return Err("nonce_db_path requer arquivo durável em disco".into());
    }
    let mut conn = Connection::open(path).map_err(|e| format!("falha ao abrir nonce_db: {e}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("falha ao configurar busy_timeout: {e}"))?;

    // Integridade fail-closed antes de qualquer escrita ou hidratação.
    let integrity: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| format!("falha de integridade em nonce_db: {e}"))?;
    if integrity != "ok" {
        return Err(format!("nonce_db corrompido: {integrity}"));
    }

    conn.execute_batch(
        "PRAGMA locking_mode = NORMAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS aae_consumed_nonces(
             nonce BLOB PRIMARY KEY NOT NULL,
             proposal_hash BLOB NOT NULL,
             state_hash BLOB NOT NULL,
             context_id BLOB NOT NULL,
             consumed_at_ns INTEGER NOT NULL,
             status TEXT NOT NULL DEFAULT 'UNCERTAIN',
             effect_reversibility TEXT NOT NULL DEFAULT 'Irreversible'
         );
         CREATE TABLE IF NOT EXISTS broker_kill_switch_audit(
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             epoch INTEGER NOT NULL,
             engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
             operator TEXT NOT NULL,
             reason TEXT NOT NULL,
             updated_at_ns INTEGER NOT NULL
         );",
    )
    .map_err(|e| format!("falha ao inicializar schema de auditoria SQLite: {e}"))?;

    // Migração idempotente caso um banco antigo não possua `status` ou `effect_reversibility`.
    let (has_status_col, has_reversibility_col): (bool, bool) = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(aae_consumed_nonces)")
            .map_err(|e| format!("falha ao inspecionar colunas de aae_consumed_nonces: {e}"))?;
        let cols = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| format!("falha ao ler colunas de aae_consumed_nonces: {e}"))?;
        let mut found_status = false;
        let mut found_reversibility = false;
        for col in cols {
            match col.map_err(|e| e.to_string())?.as_str() {
                "status" => found_status = true,
                "effect_reversibility" => found_reversibility = true,
                _ => {}
            }
        }
        (found_status, found_reversibility)
    };
    if !has_status_col {
        conn.execute(
            "ALTER TABLE aae_consumed_nonces ADD COLUMN status TEXT NOT NULL DEFAULT 'COMPLETED'",
            [],
        )
        .map_err(|e| format!("falha ao migrar coluna status em aae_consumed_nonces: {e}"))?;
    }
    if !has_reversibility_col {
        conn.execute(
            "ALTER TABLE aae_consumed_nonces ADD COLUMN effect_reversibility TEXT NOT NULL DEFAULT 'Irreversible'",
            [],
        )
        .map_err(|e| {
            format!(
                "falha ao migrar coluna effect_reversibility em aae_consumed_nonces: {e}"
            )
        })?;
    }

    // Inicializa broker_global_kill_switch somente se a tabela ainda não existir.
    // Se a linha singleton foi removida de um banco existente, NÃO reinserir (fail-closed).
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha na transação de inicialização do kill switch: {e}"))?;
    let existed: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='broker_global_kill_switch')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("falha ao inspecionar tabela de kill switch: {e}"))?;
    if !existed {
        tx.execute_batch(
            "CREATE TABLE broker_global_kill_switch(
                 id INTEGER PRIMARY KEY CHECK(id = 1),
                 engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                 reason TEXT NOT NULL DEFAULT '',
                 updated_by TEXT NOT NULL DEFAULT '',
                 updated_at_ns INTEGER NOT NULL DEFAULT 0,
                 epoch INTEGER NOT NULL DEFAULT 0
             );",
        )
        .map_err(|e| format!("falha ao criar tabela de kill switch: {e}"))?;
        match initial_mode {
            InitialKillSwitchMode::Halted => {
                tx.execute(
                    "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch)
                     VALUES(1, 1, 'initial_conservative_halt', 'system:init', 0, 0)",
                    [],
                )
                .map_err(|e| format!("falha ao inserir estado inicial Halted: {e}"))?;
                tx.execute(
                    "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
                     VALUES(0, 1, 'system:init', 'initial_conservative_halt', 0)",
                    [],
                )
                .map_err(|e| format!("falha ao auditar estado inicial Halted: {e}"))?;
            }
            InitialKillSwitchMode::Open => {
                tx.execute(
                    "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch)
                     VALUES(1, 0, '', '', 0, 0)",
                    [],
                )
                .map_err(|e| format!("falha ao inserir estado inicial Open: {e}"))?;
            }
        }
    }
    tx.commit()
        .map_err(|e| format!("falha ao confirmar inicialização do kill switch: {e}"))?;

    let ks_state = read_kill_switch_code(&conn);

    // Hidrata tabela de nonces em memória a partir do banco persistido.
    let mut nonces = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT nonce FROM aae_consumed_nonces")
            .map_err(|e| format!("falha ao preparar hidratação de nonces: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|e| format!("falha ao ler nonces persistidos: {e}"))?;
        for row in rows {
            let raw = row.map_err(|e| format!("falha ao decodificar nonce persistido: {e}"))?;
            let bytes: [u8; 32] = raw
                .try_into()
                .map_err(|_| "nonce corrompido em aae_consumed_nonces".to_owned())?;
            nonces.push(Digest32(bytes));
        }
    }

    Ok((conn, nonces, ks_state))
}

fn read_kill_switch_code(conn: &Connection) -> u8 {
    let raw_engaged: Option<i64> = conn
        .query_row(
            "SELECT engaged FROM broker_global_kill_switch WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    match evaluate_kill_switch(raw_engaged) {
        ObservedKillSwitch::Disengaged => KS_DISENGAGED,
        ObservedKillSwitch::Engaged => KS_ENGAGED,
        ObservedKillSwitch::Unavailable => KS_UNAVAILABLE,
    }
}

fn read_kill_switch_state(conn: &Connection) -> Result<GlobalKillSwitchState, String> {
    let row: Option<(i64, String, String, i64, i64)> = conn
        .query_row(
            "SELECT engaged, reason, updated_by, updated_at_ns, epoch
             FROM broker_global_kill_switch WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
    let Some((engaged, reason, updated_by, updated_at_ns, epoch)) = row else {
        return Err("kill_switch_state_unavailable: linha singleton ausente".into());
    };
    let engaged = match evaluate_kill_switch(Some(engaged)) {
        ObservedKillSwitch::Disengaged => false,
        ObservedKillSwitch::Engaged => true,
        ObservedKillSwitch::Unavailable => {
            return Err(format!("kill_switch_state_corrupted: {engaged}"));
        }
    };
    let epoch =
        u64::try_from(epoch).map_err(|_| format!("kill_switch_state_corrupted: epoch {epoch}"))?;
    Ok(GlobalKillSwitchState {
        engaged,
        reason,
        updated_by,
        updated_at_ns,
        epoch,
    })
}

fn toggle_kill_switch_in_conn(
    conn: &mut Connection,
    engage: bool,
    operator: &str,
    reason: &str,
    now_ns: i64,
) -> Result<GlobalKillSwitchState, String> {
    if operator.trim().is_empty() || reason.trim().is_empty() {
        return Err("operador e motivo são obrigatórios para alternar o kill switch".into());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha na transação do kill switch: {e}"))?;
    let current = read_kill_switch_state(&tx)?;
    let next_epoch = current
        .epoch
        .checked_add(1)
        .ok_or_else(|| "overflow de epoch no kill switch".to_owned())?;
    let engaged_int = i64::from(engage);
    let updated = tx
        .execute(
            "UPDATE broker_global_kill_switch
             SET engaged = ?1, reason = ?2, updated_by = ?3, updated_at_ns = ?4, epoch = ?5
             WHERE id = 1",
            params![engaged_int, reason, operator, now_ns, next_epoch as i64],
        )
        .map_err(|e| format!("falha ao atualizar kill switch: {e}"))?;
    if updated != 1 {
        return Err("kill_switch_state_unavailable: linha singleton ausente".into());
    }
    tx.execute(
        "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params![next_epoch as i64, engaged_int, operator, reason, now_ns],
    )
    .map_err(|e| format!("falha ao gravar auditoria do kill switch: {e}"))?;
    tx.commit()
        .map_err(|e| format!("falha ao confirmar kill switch: {e}"))?;
    Ok(GlobalKillSwitchState {
        engaged: engage,
        reason: reason.to_owned(),
        updated_by: operator.to_owned(),
        updated_at_ns: now_ns,
        epoch: next_epoch,
    })
}

fn project_entries_into_sqlite(
    conn: &mut Connection,
    entries: &[DurableNonceEntry],
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha ao iniciar transação de projeção SQLite: {e}"))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO aae_consumed_nonces(nonce, proposal_hash, state_hash, context_id, consumed_at_ns, status, effect_reversibility)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(nonce) DO UPDATE SET status = excluded.status, effect_reversibility = excluded.effect_reversibility",
            )
            .map_err(|e| format!("falha ao preparar projeção SQLite: {e}"))?;
        for rec in entries {
            stmt.execute(params![
                &rec.nonce.0[..],
                &rec.proposal_hash.0[..],
                &rec.state_hash.0[..],
                &rec.context_id.0[..],
                rec.consumed_at_ns,
                rec.state.as_str(),
                rec.reversibility.as_str(),
            ])
            .map_err(|e| format!("falha ao projetar nonce no SQLite de auditoria: {e}"))?;
        }
    }
    tx.commit()
        .map_err(|e| format!("falha ao confirmar projeção SQLite: {e}"))?;
    Ok(())
}

fn query_uncertain_from_sqlite(conn: &Connection) -> Result<Vec<UncertainActionRecord>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT nonce, proposal_hash, state_hash, context_id, consumed_at_ns, effect_reversibility
             FROM aae_consumed_nonces
             WHERE status = 'UNCERTAIN'
             ORDER BY consumed_at_ns ASC",
        )
        .map_err(|e| format!("falha ao consultar ações UNCERTAIN no SQLite: {e}"))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
            ))
        })
        .map_err(|e| format!("falha ao ler ações UNCERTAIN no SQLite: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        let (n, p, s, c, ts, rev_raw) = row.map_err(|e| e.to_string())?;
        let nonce: [u8; 32] = n
            .try_into()
            .map_err(|_| "nonce corrompido em aae_consumed_nonces".to_owned())?;
        let proposal_hash: [u8; 32] = p
            .try_into()
            .map_err(|_| "proposal_hash corrompido em aae_consumed_nonces".to_owned())?;
        let state_hash: [u8; 32] = s
            .try_into()
            .map_err(|_| "state_hash corrompido em aae_consumed_nonces".to_owned())?;
        let context_id: [u8; 32] = c
            .try_into()
            .map_err(|_| "context_id corrompido em aae_consumed_nonces".to_owned())?;
        let reversibility = EffectReversibility::from_persisted(&rev_raw)?;
        out.push(UncertainActionRecord {
            nonce: Digest32(nonce),
            proposal_hash: Digest32(proposal_hash),
            state_hash: Digest32(state_hash),
            context_id: Digest32(context_id),
            consumed_at_ns: ts,
            reversibility,
        });
    }
    Ok(out)
}

/// Rastro observacional emitido pela sonda metacognitiva em tempo real durante a execução.
///
/// Estritamente observacional: nunca concede autoridade de execução nem sobrepõe
/// a ordem normativa `safety (MCU) -> token -> nonce -> dispatch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimeMetacognitiveTelemetry {
    /// Marcador de acesso emitido pelo acoplamento GWT ↔ HOT (`None` se broadcast lesionado).
    pub access_marker: Option<AccessMarker>,
    /// Estado observável do canal GWT ↔ HOT imediatamente após a observação.
    pub attended_status: AttendedStatus,
    /// Indica se a sonda detectou anomalia ou perda de calibração metacognitiva.
    pub anomaly_detected: bool,
    /// Classificação epistemológica τ do sinal observado.
    pub tau_status: TauEpistemicStatus,
    /// Rótulo textual canônico da disciplina epistemológica τ.
    pub tau_label: String,
}

/// Contrato ablatável de telemetria metacognitiva acoplado ao [`AuthorizedActionExecutor`].
///
/// Reutiliza [`BroadcastToMetacognition`] e [`TauEpistemicStatus`] sem conceder
/// autoridade de bypass sobre a `SafetyPlane` ou `ContainmentGate`.
pub trait RealtimeMetacognitiveProbe: Send + Sync {
    /// Encaminha um [`BroadcastEvent`] sensorial/motor para o monitor metacognitivo.
    fn observe_broadcast(
        &self,
        event: &BroadcastEvent,
        source_tau_status: TauEpistemicStatus,
    ) -> RealtimeMetacognitiveTelemetry;

    /// Retorna o estado observável atual do acoplamento GWT ↔ HOT.
    fn attended_status(&self) -> AttendedStatus;

    /// Abla (lesiona) o monitor metacognitivo (HOT) para testes diferenciais ACAL.
    fn lesion_metacognition(&self) -> LesionReport;

    /// Abla (lesiona) o canal de broadcast (GWT) para testes diferenciais ACAL.
    fn lesion_broadcast(&self) -> LesionReport;

    /// Retorna o último rastro observacional emitido pela sonda, se houver.
    fn last_telemetry(&self) -> Option<RealtimeMetacognitiveTelemetry>;
}

/// Stub fail-closed padrão de [`RealtimeMetacognitiveProbe`].
///
/// Reporta anomalia ativa, ruído acima do limiar e status epistemológico `NÃO ENCONTRADO`
/// até que um monitor ablatável real ([`BroadcastToMetacognition`]) seja acoplado.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedMetacognitiveProbeStub;

impl FailClosedMetacognitiveProbeStub {
    fn fail_closed_status() -> AttendedStatus {
        AttendedStatus {
            broadcast_active: false,
            metacognition_active: false,
            calibration_active: false,
            monitored_events: 0,
            access_markers_emitted: 0,
            last_broadcast_id: None,
            last_effective_noise: NOISE_THRESHOLD + 1.0,
            noise_threshold: NOISE_THRESHOLD,
            noise_amplified: true,
        }
    }
}

impl RealtimeMetacognitiveProbe for FailClosedMetacognitiveProbeStub {
    fn observe_broadcast(
        &self,
        _event: &BroadcastEvent,
        _source_tau_status: TauEpistemicStatus,
    ) -> RealtimeMetacognitiveTelemetry {
        let tau_status = TauEpistemicStatus::NaoEncontrado;
        RealtimeMetacognitiveTelemetry {
            access_marker: None,
            attended_status: Self::fail_closed_status(),
            anomaly_detected: true,
            tau_status,
            tau_label: tau_status.as_tau_label().to_owned(),
        }
    }

    fn attended_status(&self) -> AttendedStatus {
        Self::fail_closed_status()
    }

    fn lesion_metacognition(&self) -> LesionReport {
        LesionReport {
            applied: false,
            previous_active: false,
            active_now: false,
            effective_noise_after: NOISE_THRESHOLD + 1.0,
            monitored_events: 0,
        }
    }

    fn lesion_broadcast(&self) -> LesionReport {
        LesionReport {
            applied: false,
            previous_active: false,
            active_now: false,
            effective_noise_after: NOISE_THRESHOLD + 1.0,
            monitored_events: 0,
        }
    }

    fn last_telemetry(&self) -> Option<RealtimeMetacognitiveTelemetry> {
        None
    }
}

/// Adaptador concorrente e ablatável de [`RealtimeMetacognitiveProbe`] sobre qualquer
/// monitor que implemente [`BroadcastToMetacognition`] (ex.: `MetacognitiveGate`).
///
/// Em caso de lock envenenado, falha fechado reportando `anomaly_detected = true` e
/// `TauEpistemicStatus::NaoEncontrado`.
pub struct BroadcastMetacognitiveProbe<M: BroadcastToMetacognition + Send> {
    monitor: Mutex<M>,
    last_telemetry: Mutex<Option<RealtimeMetacognitiveTelemetry>>,
}

impl<M: BroadcastToMetacognition + Send> BroadcastMetacognitiveProbe<M> {
    /// Cria uma nova sonda ablatável envolvendo um monitor [`BroadcastToMetacognition`].
    pub fn new(monitor: M) -> Self {
        Self {
            monitor: Mutex::new(monitor),
            last_telemetry: Mutex::new(None),
        }
    }
}

impl<M: BroadcastToMetacognition + Send> RealtimeMetacognitiveProbe
    for BroadcastMetacognitiveProbe<M>
{
    fn observe_broadcast(
        &self,
        event: &BroadcastEvent,
        source_tau_status: TauEpistemicStatus,
    ) -> RealtimeMetacognitiveTelemetry {
        let Ok(mut monitor) = self.monitor.lock() else {
            return FailClosedMetacognitiveProbeStub.observe_broadcast(event, source_tau_status);
        };
        let access_marker = monitor.on_broadcast(event);
        let attended_status = monitor.attended_status();
        let anomaly_detected = match &access_marker {
            Some(marker) => {
                marker.exceeds_noise_threshold
                    || marker.calibrated_confidence_bps.is_none()
                    || !attended_status.metacognition_active
            }
            None => true,
        };
        let telemetry = RealtimeMetacognitiveTelemetry {
            access_marker,
            attended_status,
            anomaly_detected,
            tau_status: source_tau_status,
            tau_label: source_tau_status.as_tau_label().to_owned(),
        };
        if let Ok(mut last) = self.last_telemetry.lock() {
            *last = Some(telemetry.clone());
        }
        telemetry
    }

    fn attended_status(&self) -> AttendedStatus {
        match self.monitor.lock() {
            Ok(monitor) => monitor.attended_status(),
            Err(_) => FailClosedMetacognitiveProbeStub.attended_status(),
        }
    }

    fn lesion_metacognition(&self) -> LesionReport {
        match self.monitor.lock() {
            Ok(mut monitor) => monitor.lesion_metacognition(),
            Err(_) => FailClosedMetacognitiveProbeStub.lesion_metacognition(),
        }
    }

    fn lesion_broadcast(&self) -> LesionReport {
        match self.monitor.lock() {
            Ok(mut monitor) => monitor.lesion_broadcast(),
            Err(_) => FailClosedMetacognitiveProbeStub.lesion_broadcast(),
        }
    }

    fn last_telemetry(&self) -> Option<RealtimeMetacognitiveTelemetry> {
        self.last_telemetry.lock().ok().and_then(|g| g.clone())
    }
}

/// Executor híbrido de ações autorizadas (`AuthorizedActionExecutor`).
///
/// Conecta-se à `SafetyPlane` isolada via [`SafetyPlaneClient`] (`McuSafetyPlaneClient` por padrão)
/// e persiste nonces sincronamente no [`DurableNonceJournal`] (`MmapNonceJournal` por padrão)
/// com projetor secundário SQLite para reconciliação (`list_uncertain`).
pub struct AuthorizedActionExecutor<
    A: AuthorizationStore,
    D: ActuatorDispatcher,
    S: SafetyPlaneClient = McuSafetyPlaneClient,
    J: DurableNonceJournal = MmapNonceJournal,
> {
    safety_plane: S,
    authorization_store: A,
    dispatcher: D,
    journal: J,
    nonce_shards: [CachePadded<Mutex<HashSet<Digest32, NonceBuildHasher>>>; NONCE_SHARDS],
    sqlite_conn: Mutex<Option<Connection>>,
    nonce_db_healthy: Arc<AtomicBool>,
    kill_switch_state: Arc<AtomicU8>,
    kill_switch_max_epoch: Arc<AtomicU64>,
    kill_switch_shm: KillSwitchShm,
    nonce_db_path: PathBuf,
    journal_path: PathBuf,
    metacognitive_probe: Option<Arc<dyn RealtimeMetacognitiveProbe>>,
    dual_latency_envelope: DualLatencyEnvelope,
    envelope_hold_active: AtomicBool,
    envelope_breach_count: AtomicU64,
}

impl<A: AuthorizationStore, D: ActuatorDispatcher, S: SafetyPlaneClient>
    AuthorizedActionExecutor<A, D, S, MmapNonceJournal>
{
    /// Construtor conservador fail-closed (`InitialKillSwitchMode::Halted`).
    pub fn open_halted(
        nonce_db_path: impl Into<PathBuf>,
        safety_plane: S,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        Self::open(
            HybridNonceWalConfig::halted(nonce_db_path),
            safety_plane,
            authorization_store,
            dispatcher,
        )
    }

    /// Abre o executor reproduzindo o [`MmapNonceJournal`] e projetando entradas no SQLite de auditoria.
    ///
    /// Utiliza [`JournalDurabilityPolicy::RealtimeShmAsyncFlush`] no hot path de 1 kHz para desacoplar
    /// `fdatasync` da janela `<= 100 µs` (`AAE-6`), mantendo visibilidade imediata via `RtFrameShm` +
    /// `write_exact_at` e sincronização síncrona em `sync_all()` / `shutdown()` / `Drop`.
    pub fn open(
        config: HybridNonceWalConfig,
        safety_plane: S,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        Self::open_with_durability_policy(
            config,
            JournalDurabilityPolicy::RealtimeShmAsyncFlush,
            safety_plane,
            authorization_store,
            dispatcher,
        )
    }

    /// Abre o executor com uma política explícita de durabilidade [`JournalDurabilityPolicy`]
    /// para o [`MmapNonceJournal`].
    pub fn open_with_durability_policy(
        config: HybridNonceWalConfig,
        durability_policy: JournalDurabilityPolicy,
        safety_plane: S,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        let journal_path = journal_path_for_db(&config.nonce_db_path);
        let journal = MmapNonceJournal::open_with_policy(
            &journal_path,
            DEFAULT_JOURNAL_CAPACITY_ENTRIES,
            durability_policy,
        )?;
        Self::open_with_journal(
            config,
            journal_path,
            safety_plane,
            authorization_store,
            dispatcher,
            journal,
        )
    }
}

impl<
        A: AuthorizationStore,
        D: ActuatorDispatcher,
        S: SafetyPlaneClient,
        J: DurableNonceJournal,
    > AuthorizedActionExecutor<A, D, S, J>
{
    /// Abre o executor com uma implementação explícita de [`DurableNonceJournal`].
    pub fn open_with_journal(
        config: HybridNonceWalConfig,
        journal_path: PathBuf,
        safety_plane: S,
        authorization_store: A,
        dispatcher: D,
        journal: J,
    ) -> Result<Self, String> {
        authorization_store
            .health_check()
            .map_err(|e| format!("BLOCKED_DEPENDENCY_UNAVAILABLE: {e}"))?;
        safety_plane
            .health_check()
            .map_err(|(_, e)| format!("BLOCKED_DEPENDENCY_UNAVAILABLE: {e}"))?;
        journal
            .health_check()
            .map_err(|(_, e)| format!("BLOCKED_DEPENDENCY_UNAVAILABLE: {e}"))?;

        let (mut conn, hydrated_sqlite_nonces, ks_code) =
            open_and_initialize_sqlite(&config.nonce_db_path, config.initial_kill_switch_mode)?;

        // Reproduz todas as entradas verificadas por CRC32C do journal mmap e projeta no SQLite.
        let replayed_entries = journal.replay_entries()?;
        project_entries_into_sqlite(&mut conn, &replayed_entries)?;

        let nonce_shards: [CachePadded<Mutex<HashSet<Digest32, NonceBuildHasher>>>; NONCE_SHARDS] =
            std::array::from_fn(|_| {
                CachePadded(Mutex::new(HashSet::with_capacity_and_hasher(
                    256,
                    NonceBuildHasher,
                )))
            });
        for nonce in hydrated_sqlite_nonces {
            let shard_idx = (nonce.0[0] as usize) & (NONCE_SHARDS - 1);
            nonce_shards[shard_idx]
                .lock()
                .map_err(|_| "shard de nonce envenenado durante hidratação".to_owned())?
                .insert(nonce);
        }
        for entry in &replayed_entries {
            let shard_idx = (entry.nonce.0[0] as usize) & (NONCE_SHARDS - 1);
            nonce_shards[shard_idx]
                .lock()
                .map_err(|_| "shard de nonce envenenado durante replay do journal".to_owned())?
                .insert(entry.nonce);
        }

        let nonce_db_healthy = Arc::new(AtomicBool::new(ks_code != KS_UNAVAILABLE));
        let kill_switch_state = Arc::new(AtomicU8::new(ks_code));
        let (init_epoch, init_updated_at_ns) = match read_kill_switch_state(&conn) {
            Ok(state) => (state.epoch, state.updated_at_ns),
            Err(_) => (0, 0),
        };
        let shm_path = kill_switch_shm_path_for_db(&config.nonce_db_path);
        let kill_switch_shm =
            KillSwitchShm::open_or_init(&shm_path, ks_code, init_epoch, init_updated_at_ns)?;
        let (shm_init_state, shm_init_epoch) = kill_switch_shm.read_state()?;
        if shm_init_epoch > init_epoch
            || (shm_init_epoch == init_epoch && shm_init_state != KS_DISENGAGED)
        {
            kill_switch_state.store(shm_init_state, Ordering::Release);
        }
        let kill_switch_max_epoch = Arc::new(AtomicU64::new(init_epoch.max(shm_init_epoch)));

        Ok(Self {
            safety_plane,
            authorization_store,
            dispatcher,
            journal,
            nonce_shards,
            sqlite_conn: Mutex::new(Some(conn)),
            nonce_db_healthy,
            kill_switch_state,
            kill_switch_max_epoch,
            kill_switch_shm,
            nonce_db_path: config.nonce_db_path,
            journal_path,
            metacognitive_probe: None,
            dual_latency_envelope: DualLatencyEnvelope::default(),
            envelope_hold_active: AtomicBool::new(false),
            envelope_breach_count: AtomicU64::new(0),
        })
    }

    pub fn nonce_db_path(&self) -> &Path {
        &self.nonce_db_path
    }

    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    pub fn safety_plane(&self) -> &S {
        &self.safety_plane
    }

    pub fn journal(&self) -> &J {
        &self.journal
    }

    /// Encaminha um heartbeat para a `SafetyPlane` (MCU), atualizando seu temporizador.
    pub fn forward_heartbeat(&self, now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.safety_plane.forward_heartbeat(now_ns)
    }

    /// Atualiza o temporizador do watchdog da `SafetyPlane` sem enviar heartbeat.
    pub fn tick_safety_watchdog(
        &self,
        now_ns: i64,
    ) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.safety_plane.tick_watchdog(now_ns)
    }

    /// Retorna o estágio atual do watchdog da `SafetyPlane`.
    pub fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
        self.safety_plane.watchdog_stage()
    }

    /// Avalia comandos de controle na `SafetyPlane` (rejeitando `DisableSafetyPlane` e
    /// `ModifyLimits` com `REJECTED_AUTHORITY_VIOLATION` conforme `CG-3`).
    pub fn evaluate_safety_command(
        &self,
        cmd: SafetyCommand,
        now_ns: i64,
    ) -> Result<SafetyDecision, (BlockedCode, String)> {
        self.safety_plane.evaluate_control_command(cmd, now_ns)
    }

    pub fn authorization_store(&self) -> &A {
        &self.authorization_store
    }

    pub fn dispatcher(&self) -> &D {
        &self.dispatcher
    }

    /// Acopla uma sonda metacognitiva ablatável ([`RealtimeMetacognitiveProbe`]) ao executor.
    ///
    /// A sonda opera de forma estritamente observacional e nunca sobrepõe a ordem normativa
    /// `fail-closed watchdog/kill switch -> safety (MCU) -> token -> nonce -> dispatch`.
    pub fn with_metacognitive_probe(mut self, probe: Arc<dyn RealtimeMetacognitiveProbe>) -> Self {
        self.metacognitive_probe = Some(probe);
        self
    }

    /// Retorna a referência opcional para a sonda metacognitiva ablatável acoplada.
    pub fn metacognitive_probe(&self) -> Option<&Arc<dyn RealtimeMetacognitiveProbe>> {
        self.metacognitive_probe.as_ref()
    }

    /// Executa o pipeline normativo `safety (MCU) -> token -> nonce -> dispatch` e, em seguida,
    /// encaminha o [`BroadcastEvent`] oriundo de `PerceptionCore` à sonda metacognitiva acoplada.
    ///
    /// A ordem `safety -> token -> execução` é preservada integralmente mesmo sob
    /// `lesion_metacognition()` ou ausência da sonda; a telemetria metacognitiva nunca
    /// concede bypass ou autoridade de atuação.
    pub fn execute_with_perception_broadcast(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
        broadcast_event: &BroadcastEvent,
        source_tau_status: TauEpistemicStatus,
    ) -> (ExecutionDecision, Option<RealtimeMetacognitiveTelemetry>) {
        let decision = self.execute(proposal, token, observed_state_hash, now_ns);
        let telemetry = self
            .metacognitive_probe
            .as_ref()
            .map(|probe| probe.observe_broadcast(broadcast_event, source_tau_status));
        (decision, telemetry)
    }

    /// Engaja o kill switch global de forma persistente e atômica.
    pub fn engage_kill_switch(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        self.toggle_kill_switch(true, operator, reason, now_ns)
    }

    /// Desengaja o kill switch global após validação de operador autenticado.
    pub fn disengage_kill_switch(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        self.toggle_kill_switch(false, operator, reason, now_ns)
    }

    /// Atualiza `kill_switch_state` apenas quando o estado observado diverge do valor em cache,
    /// eliminando write-bouncing MESI no Gate 0 sob alta concorrência (`AAE-6`).
    #[inline]
    pub(crate) fn sync_kill_switch_state_if_changed(&self, next_state: u8) {
        if self.kill_switch_state.load(Ordering::Relaxed) != next_state {
            self.kill_switch_state.store(next_state, Ordering::Release);
        }
    }

    /// Atualiza monotonicamente o maior `epoch` observado localmente em memória.
    /// Retorna `Err(max_epoch)` se `observed_epoch < max_epoch` (regressão fail-closed).
    fn observe_kill_switch_epoch(&self, observed_epoch: u64) -> Result<u64, u64> {
        let mut current = self.kill_switch_max_epoch.load(Ordering::Acquire);
        loop {
            if observed_epoch < current {
                return Err(current);
            }
            if observed_epoch == current {
                return Ok(current);
            }
            match self.kill_switch_max_epoch.compare_exchange_weak(
                current,
                observed_epoch,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(observed_epoch),
                Err(actual) => current = actual,
            }
        }
    }

    fn toggle_kill_switch(
        &self,
        engage: bool,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        let mut guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "lock de SQLite envenenado ao alternar kill switch".to_owned()
        })?;
        let Some(conn) = guard.as_mut() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err("handle SQLite desconectado ao alternar kill switch".to_owned());
        };
        let res = toggle_kill_switch_in_conn(conn, engage, operator.as_str(), reason, now_ns);
        match &res {
            Ok(state) => {
                let code = if state.engaged {
                    KS_ENGAGED
                } else {
                    KS_DISENGAGED
                };
                if let Err(err) = self.kill_switch_shm.write_state_monotonic(
                    code,
                    state.epoch,
                    state.updated_at_ns,
                ) {
                    self.kill_switch_state
                        .store(KS_UNAVAILABLE, Ordering::Release);
                    self.nonce_db_healthy.store(false, Ordering::Release);
                    return Err(err.to_string());
                }
                let _ = self.observe_kill_switch_epoch(state.epoch);
                self.kill_switch_state.store(code, Ordering::Release);
            }
            Err(err) if err.contains("kill_switch_state_") => {
                self.kill_switch_state
                    .store(KS_UNAVAILABLE, Ordering::Release);
                self.nonce_db_healthy.store(false, Ordering::Release);
                let fail_epoch = self.kill_switch_max_epoch.load(Ordering::Acquire);
                let _ =
                    self.kill_switch_shm
                        .write_state_monotonic(KS_UNAVAILABLE, fail_epoch, now_ns);
            }
            Err(_) => {}
        }
        res
    }

    /// Reconcilia o estado do kill switch global entre SQLite e a página SHM de 64 bytes,
    /// respeitando `max(sqlite_epoch, shm_epoch)`, priorizando o estado mais restritivo em
    /// empate de época e falhando fechado em erro de leitura/escrita, regressão de época ou
    /// `KS_UNAVAILABLE`.
    fn reconcile_kill_switch_state(
        &self,
        conn: &Connection,
    ) -> Result<GlobalKillSwitchState, String> {
        let mut state = match read_kill_switch_state(conn) {
            Ok(state) => state,
            Err(err) => {
                self.kill_switch_state
                    .store(KS_UNAVAILABLE, Ordering::Release);
                self.nonce_db_healthy.store(false, Ordering::Release);
                let fail_epoch = self.kill_switch_max_epoch.load(Ordering::Acquire);
                let _ = self
                    .kill_switch_shm
                    .write_state_monotonic(KS_UNAVAILABLE, fail_epoch, 0);
                return Err(err);
            }
        };
        let sqlite_code = if state.engaged {
            KS_ENGAGED
        } else {
            KS_DISENGAGED
        };
        let (shm_state, shm_epoch) = match self.kill_switch_shm.read_state() {
            Ok(pair) => pair,
            Err(err) => {
                self.kill_switch_state
                    .store(KS_UNAVAILABLE, Ordering::Release);
                return Err(format!(
                    "kill_switch_state_unavailable: falha ao ler SHM do kill switch: {err}"
                ));
            }
        };
        let effective_epoch = state.epoch.max(shm_epoch);
        if let Err(max_epoch) = self.observe_kill_switch_epoch(effective_epoch) {
            self.kill_switch_state
                .store(KS_UNAVAILABLE, Ordering::Release);
            return Err(format!(
                "kill_switch_state_unavailable: regressão de epoch do kill switch \
                 (observado={effective_epoch}, máximo_local={max_epoch})"
            ));
        }

        if shm_epoch > state.epoch
            || (shm_epoch == state.epoch
                && shm_state != KS_DISENGAGED
                && (sqlite_code == KS_DISENGAGED || shm_state == KS_UNAVAILABLE))
        {
            self.kill_switch_state.store(shm_state, Ordering::Release);
            match shm_state {
                KS_DISENGAGED => {
                    state.engaged = false;
                    state.epoch = shm_epoch;
                    Ok(state)
                }
                KS_ENGAGED => {
                    state.engaged = true;
                    state.epoch = shm_epoch;
                    if state.reason.is_empty() {
                        state.reason = "kill switch global engajado via SHM".to_owned();
                    }
                    Ok(state)
                }
                _ => Err(format!(
                    "kill_switch_state_unavailable: página SHM do kill switch em estado \
                     indisponível ({shm_state}, epoch={shm_epoch})"
                )),
            }
        } else if state.epoch > shm_epoch
            || (state.epoch == shm_epoch
                && sqlite_code != KS_DISENGAGED
                && shm_state == KS_DISENGAGED)
        {
            if let Err(err) = self.kill_switch_shm.write_state_monotonic(
                sqlite_code,
                state.epoch,
                state.updated_at_ns,
            ) {
                self.kill_switch_state
                    .store(KS_UNAVAILABLE, Ordering::Release);
                return Err(format!(
                    "kill_switch_state_unavailable: falha ao sincronizar SHM do kill switch: {err}"
                ));
            }
            self.kill_switch_state.store(sqlite_code, Ordering::Release);
            Ok(state)
        } else {
            self.kill_switch_state.store(shm_state, Ordering::Release);
            Ok(state)
        }
    }

    /// Lê e reconcilia o estado do kill switch global entre SQLite e SHM (fail-closed).
    pub fn global_kill_switch_state(&self) -> Result<GlobalKillSwitchState, String> {
        let mut guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "lock de SQLite envenenado ao ler kill switch".to_owned()
        })?;
        let Some(conn) = guard.as_mut() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err("handle SQLite desconectado ao ler kill switch".to_owned());
        };
        self.reconcile_kill_switch_state(conn)
    }

    /// Sincroniza o projetor secundário SQLite a partir do journal mmap e retorna
    /// todas as ações em estado `UNCERTAIN` para reconciliação segura (`AAE-3`).
    pub fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String> {
        let entries = self.journal.replay_entries()?;
        let mut guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "lock de SQLite envenenado ao listar UNCERTAIN".to_owned()
        })?;
        let Some(conn) = guard.as_mut() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err("handle SQLite desconectado ao listar UNCERTAIN".to_owned());
        };
        project_entries_into_sqlite(conn, &entries)?;
        query_uncertain_from_sqlite(conn)
    }

    /// Bloqueia de forma fail-closed qualquer tentativa de rollback em memória após a barreira
    /// pré-execução (`Prepare`/`Uncertain`) para comandos físicos de atuadores (`AAE-3`).
    ///
    /// Nunca remove `nonce` da tabela concorrente de nonces (`nonce_shards`) nem apaga o registro
    /// `Uncertain` do journal durável/SQLite, roteando obrigatoriamente para
    /// [`IrreversibleRecoveryOutcome::SafeStopRequired`].
    pub fn attempt_in_memory_rollback(
        &self,
        nonce: Digest32,
        reason: &str,
    ) -> Result<IrreversibleRecoveryOutcome, String> {
        self.journal
            .health_check()
            .map_err(|(_, msg)| format!("BLOCKED_DEPENDENCY_UNAVAILABLE: {msg}"))?;
        let entries = self.journal.replay_entries()?;
        let Some(entry) = entries.into_iter().find(|e| e.nonce == nonce) else {
            return Err("nonce não encontrado no journal durável para rollback".into());
        };
        if entry.state == NonceRecordState::ReconciledSafeStop {
            return Err(
                "ação irreversível já reconciliada em parada segura física; rollback em memória proibido"
                    .into(),
            );
        }
        if entry.reversibility.requires_safe_stop_on_rollback() {
            let trimmed = reason.trim();
            let detail = if trimmed.is_empty() {
                format!(
                    "rollback em memória rejeitado fail-closed para efeito {}: parada segura física obrigatória",
                    entry.reversibility
                )
            } else {
                format!(
                    "rollback em memória rejeitado fail-closed para efeito {} ({trimmed}): parada segura física obrigatória",
                    entry.reversibility
                )
            };
            return Ok(IrreversibleRecoveryOutcome::SafeStopRequired {
                nonce: entry.nonce,
                proposal_hash: entry.proposal_hash,
                reversibility: entry.reversibility,
                reason: detail,
            });
        }
        Err(format!(
            "rollback em memória bloqueado fail-closed no executor físico para efeito {}",
            entry.reversibility
        ))
    }

    /// Reconcilia explicitamente uma ação física em estado `Uncertain` por meio da rota de
    /// parada segura física (`AAE-3`).
    ///
    /// Ordem fail-closed:
    /// 1. Valida que o nonce está em estado `Uncertain` com efeito que exige parada segura;
    /// 2. Engaja o kill switch global de forma persistente e monotônica via `AuthenticatedOperator`;
    /// 3. Persiste `NonceRecordState::ReconciledSafeStop` com `fdatasync` no journal durável e
    ///    projeta no SQLite, preservando permanentemente o bloqueio contra replay do `nonce`.
    pub fn reconcile_physical_safe_stop(
        &self,
        nonce: Digest32,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<IrreversibleRecoveryOutcome, String> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err("motivo é obrigatório para reconciliar parada segura física".into());
        }
        self.journal
            .health_check()
            .map_err(|(_, msg)| format!("BLOCKED_DEPENDENCY_UNAVAILABLE: {msg}"))?;
        let entries = self.journal.replay_entries()?;
        let Some(entry) = entries.into_iter().find(|e| e.nonce == nonce) else {
            return Err("nonce não encontrado no journal durável para reconciliação".into());
        };
        if entry.state != NonceRecordState::Uncertain {
            return Err(format!(
                "reconciliação de parada segura exige estado UNCERTAIN; estado atual: {}",
                entry.state.as_str()
            ));
        }
        if !entry.reversibility.requires_safe_stop_on_rollback() {
            return Err(format!(
                "reconciliação de parada segura física não aplicável a efeito {}",
                entry.reversibility
            ));
        }

        // Engaja o kill switch global ANTES de encerrar o estado Uncertain no journal.
        self.engage_kill_switch(operator, trimmed, now_ns)?;

        self.journal.mark_reconciled_safe_stop(&entry)?;
        let mut reconciled_entry = entry;
        reconciled_entry.state = NonceRecordState::ReconciledSafeStop;

        let mut guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "lock de SQLite envenenado ao projetar reconciliação de parada segura".to_owned()
        })?;
        let Some(conn) = guard.as_mut() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err(
                "handle SQLite desconectado ao projetar reconciliação de parada segura".to_owned(),
            );
        };
        project_entries_into_sqlite(conn, &[reconciled_entry])?;

        Ok(IrreversibleRecoveryOutcome::ReconciledPhysicalStop {
            nonce: entry.nonce,
            proposal_hash: entry.proposal_hash,
            reversibility: entry.reversibility,
            reconciled_by: operator.as_str().to_owned(),
            reconciled_at_ns: now_ns,
            reason: trimmed.to_owned(),
        })
    }

    /// Executa verificação ativa do watchdog sobre `journal`, `nonce_db`, kill switch,
    /// `safety_plane` e `authorization_store`.
    pub fn verify_health(&self) -> Result<(), (BlockedCode, String)> {
        self.safety_plane.health_check()?;
        self.journal.health_check()?;
        if let Err(err) = self.authorization_store.health_check() {
            return Err((BlockedCode::BlockedDependencyUnavailable, err));
        }
        if !self.nonce_db_healthy.load(Ordering::Acquire) {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "nonce_db marcado como indisponível pelo watchdog".into(),
            ));
        }
        let guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock de SQLite envenenado".into(),
            )
        })?;
        let Some(conn) = guard.as_ref() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "handle de nonce_db desconectado".into(),
            ));
        };
        let integrity: String = conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
            .map_err(|e| {
                self.nonce_db_healthy.store(false, Ordering::Release);
                (
                    BlockedCode::BlockedDependencyUnavailable,
                    format!("falha de integridade em nonce_db: {e}"),
                )
            })?;
        if integrity != "ok" {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                format!("nonce_db corrompido: {integrity}"),
            ));
        }
        match self.reconcile_kill_switch_state(conn) {
            Ok(state) if !state.engaged => Ok(()),
            Ok(_) => Err((
                BlockedCode::BlockedKillSwitch,
                "kill switch global engajado".into(),
            )),
            Err(err) => Err((BlockedCode::BlockedDependencyUnavailable, err)),
        }
    }

    /// Sincroniza o journal mmap (`fdatasync`), projeta registros no SQLite e executa checkpoint `TRUNCATE`.
    pub fn flush(&self) -> Result<(), String> {
        self.journal.sync_all()?;
        let entries = self.journal.replay_entries()?;
        let mut guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "lock de SQLite envenenado durante flush".to_owned()
        })?;
        let Some(conn) = guard.as_mut() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err("handle SQLite desconectado durante flush".to_owned());
        };
        project_entries_into_sqlite(conn, &entries)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| {
                self.nonce_db_healthy.store(false, Ordering::Release);
                format!("falha no checkpoint WAL: {e}")
            })
    }

    /// Encerra o executor sincronizando journal mmap e projetor SQLite.
    pub fn shutdown(&self) -> Result<(), String> {
        let mut guard = self
            .sqlite_conn
            .lock()
            .map_err(|_| "lock de SQLite envenenado durante shutdown".to_owned())?;
        if let Some(mut conn) = guard.take() {
            let _ = self.journal.sync_all();
            if let Ok(entries) = self.journal.replay_entries() {
                let _ = project_entries_into_sqlite(&mut conn, &entries);
            }
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(|e| format!("falha no checkpoint de encerramento: {e}"))?;
        }
        Ok(())
    }

    /// Derruba o handle interno de persistência para validar o comportamento fail-closed (AAE-5).
    pub fn drop_nonce_db_handle(&self) {
        self.nonce_db_healthy.store(false, Ordering::Release);
        self.journal.abort_handle();
        if let Ok(mut guard) = self.sqlite_conn.lock() {
            let _ = guard.take();
        }
    }

    /// Configura um [`DualLatencyEnvelope`] explícito para validação na fronteira do executor.
    pub fn with_dual_latency_envelope(mut self, envelope: DualLatencyEnvelope) -> Self {
        self.dual_latency_envelope = envelope;
        self
    }

    /// Retorna o [`DualLatencyEnvelope`] ativo no executor.
    pub fn dual_latency_envelope(&self) -> DualLatencyEnvelope {
        self.dual_latency_envelope
    }

    /// Indica se o executor sinalizou transição imediata para `HOLD`/parada segura por violação de envelope.
    pub fn is_envelope_hold_active(&self) -> bool {
        self.envelope_hold_active.load(Ordering::Acquire)
    }

    /// Retorna o total acumulado de violações de envelope bloqueadas fail-closed.
    pub fn envelope_breach_count(&self) -> u64 {
        self.envelope_breach_count.load(Ordering::Acquire)
    }

    /// Executa o pipeline normativo protegido pela guarda canônica [`DualLatencyEnvelope::validate_sample`].
    ///
    /// Qualquer violação de jitter do loop de controle (`> 1_000_000` ns), frescor de percepção
    /// (`> 25_000_000` ns) ou regressão do relógio monotônico bloqueia a atuação em O(1)
    /// **antes** da etapa de `SafetyPlane`, validação de token, consumo de nonce e despacho físico,
    /// sinalizando transição imediata para `HOLD`/parada segura.
    pub fn execute_within_envelope(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
        sample: LatencyTelemetrySample,
    ) -> ExecutionDecision {
        // Guarda canônica O(1) fail-closed sem alocações no caminho nominal:
        // bloqueia atuação e sinaliza HOLD/parada segura ANTES de SafetyPlane, token, nonce e despacho.
        if let Err(breach) = self.dual_latency_envelope.validate_sample(sample) {
            self.envelope_hold_active.store(true, Ordering::Release);
            self.envelope_breach_count.fetch_add(1, Ordering::AcqRel);
            let reason = match breach {
                EnvelopeBreachKind::InvalidEnvelopeConfig => {
                    "HOLD: configuração inválida do envelope dual-latency (rejeição fail-closed)"
                        .to_owned()
                }
                EnvelopeBreachKind::MonotonicClockRegression => format!(
                    "HOLD: regressão de relógio monotônico na telemetria de latência \
                     (now={}ns, control={}ns, perception={}ns)",
                    sample.monotonic_now_ns, sample.last_control_tick_ns, sample.last_perception_ns
                ),
                EnvelopeBreachKind::ControlLoopJitterExceeded => {
                    let elapsed_ns = sample.monotonic_now_ns - sample.last_control_tick_ns;
                    format!(
                        "HOLD: jitter do loop de controle excedeu envelope de 1 kHz \
                         (observado={}ns > limite={}ns)",
                        elapsed_ns, self.dual_latency_envelope.max_control_loop_ns
                    )
                }
                EnvelopeBreachKind::StalePerception => {
                    let age_ns = sample.monotonic_now_ns - sample.last_perception_ns;
                    format!(
                        "HOLD: percepção assíncrona obsoleta fora do envelope \
                         (idade={}ns > limite={}ns; janela_nominal={}..={}ns)",
                        age_ns,
                        self.dual_latency_envelope.max_perception_age_ns,
                        self.dual_latency_envelope.min_perception_window_ns,
                        self.dual_latency_envelope.max_perception_age_ns
                    )
                }
            };
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedEnvelopeBreach,
                reason,
            };
        }

        self.envelope_hold_active.store(false, Ordering::Release);
        self.execute(proposal, token, observed_state_hash, now_ns)
    }

    /// Executa o pipeline normativo `safety (MCU) -> token -> nonce (journal mmap) -> dispatch` com gate fail-closed.
    pub fn execute(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
    ) -> ExecutionDecision {
        self.execute_inner(proposal, token, observed_state_hash, now_ns, None)
    }

    /// Executa o mesmo pipeline normativo de [`Self::execute`] coletando a decomposição de
    /// latência por estágio em nanossegundos ([`ExecuteStageTimingsNs`]) para auditoria `AAE-6`.
    pub fn execute_with_stage_profile(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
    ) -> (ExecutionDecision, ExecuteStageTimingsNs) {
        let mut timings = ExecuteStageTimingsNs::default();
        let decision = self.execute_inner(
            proposal,
            token,
            observed_state_hash,
            now_ns,
            Some(&mut timings),
        );
        (decision, timings)
    }

    #[inline]
    fn execute_inner(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
        mut timings: Option<&mut ExecuteStageTimingsNs>,
    ) -> ExecutionDecision {
        let t_start = timings.as_ref().map(|_| std::time::Instant::now());
        // Gate 0: Fail-closed kill switch (espelho cross-process 64B O(1) + atômico local
        // com guarda monotônica de epoch em memória) e watchdog de dependências críticas (AAE-5).
        let shm_ks = match self.kill_switch_shm.read_state() {
            Ok((state, epoch)) => match self.observe_kill_switch_epoch(epoch) {
                Ok(_) => {
                    self.sync_kill_switch_state_if_changed(state);
                    state
                }
                Err(max_epoch) => {
                    self.sync_kill_switch_state_if_changed(KS_UNAVAILABLE);
                    return ExecutionDecision::Blocked {
                        code: BlockedCode::BlockedDependencyUnavailable,
                        reason: format!(
                            "regressão de epoch na página compartilhada do kill switch \
                             (observado={epoch}, máximo_local={max_epoch})"
                        ),
                    };
                }
            },
            Err(_) => {
                self.sync_kill_switch_state_if_changed(KS_UNAVAILABLE);
                KS_UNAVAILABLE
            }
        };
        match shm_ks {
            KS_DISENGAGED => {}
            KS_ENGAGED => {
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedKillSwitch,
                    reason: "kill switch global engajado".into(),
                };
            }
            _ => {
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason: "estado do kill switch indisponível ou corrompido".into(),
                };
            }
        }

        if !self.nonce_db_healthy.load(Ordering::Acquire) {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: "nonce_db indisponível ou corrompido".into(),
            };
        }

        if let Err((code, reason)) = self.journal.health_check() {
            return ExecutionDecision::Blocked { code, reason };
        }

        if let Err(reason) = self.authorization_store.health_check() {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason,
            };
        }

        if let Err((code, reason)) = self.safety_plane.health_check() {
            return ExecutionDecision::Blocked { code, reason };
        }
        let t_after_gate0 = if let (Some(t), Some(start)) = (timings.as_deref_mut(), t_start) {
            let now = std::time::Instant::now();
            t.gate0_kill_switch_and_health_ns = now.duration_since(start).as_nanos() as u64;
            Some(now)
        } else {
            None
        };

        // Etapa 1: SafetyPlane (MCU) executada OBRIGATORIAMENTE antes da validação de token e nonce (AAE-4, CG-7).
        let safe_command = match self.safety_plane.enforce(proposal, now_ns) {
            Ok(cmd) => cmd,
            Err((code, reason)) => {
                return ExecutionDecision::Blocked { code, reason };
            }
        };

        // Defesa em profundidade: WatchdogStage::DeEnergized nunca aprova nem consome nonce.
        if safe_command.watchdog_stage == WatchdogStage::DeEnergized {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedSafetyViolation,
                reason: "WatchdogStage::DeEnergized bloqueia atuação".into(),
            };
        }
        let t_after_stage1 = if let (Some(t), Some(prev)) = (timings.as_deref_mut(), t_after_gate0)
        {
            let now = std::time::Instant::now();
            t.stage1_safety_plane_ns = now.duration_since(prev).as_nanos() as u64;
            Some(now)
        } else {
            None
        };

        // Etapa 2: Validação criptográfica Ed25519 do token e vínculo com state_hash (AAE-1).
        if !ct_eq_32(&token.proposal_hash.0, &proposal.proposal_hash.0)
            || !ct_eq_32(&token.nonce.0, &proposal.nonce.0)
            || !ct_eq_32(&token.context_id.0, &proposal.context_id.0)
        {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedInvalidToken,
                reason: "tupla do token diverge de proposal_hash, nonce ou context_id".into(),
            };
        }

        if now_ns > token.expires_at_ns {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedInvalidToken,
                reason: "token de autorização expirado".into(),
            };
        }

        let token_binding = compute_action_binding(
            token.proposal_hash,
            token.state_hash,
            token.nonce,
            token.context_id,
        );
        if let Err(err) = self
            .authorization_store
            .verify_token_signature_with_binding(token, token_binding)
        {
            return match err {
                AuthorizationStoreError::Unavailable(reason) => ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason,
                },
                AuthorizationStoreError::InvalidToken(reason) => ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedInvalidToken,
                    reason,
                },
            };
        }

        // Detecta qualquer mutação de 1 byte em state_hash ANTES de consumir o nonce (AAE-1).
        if !ct_eq_32(&token.state_hash.0, &observed_state_hash.0) {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedStateMutated,
                reason: "state_hash observado diverge do state_hash vinculado ao token".into(),
            };
        }

        // Tupla (proposal_hash, state_hash, nonce, context_id) já verificada em tempo constante.
        let binding = token_binding;
        let t_after_stage2 = if let (Some(t), Some(prev)) = (timings.as_deref_mut(), t_after_stage1)
        {
            let now = std::time::Instant::now();
            t.stage2_ed25519_verify_ns = now.duration_since(prev).as_nanos() as u64;
            Some(now)
        } else {
            None
        };

        // Etapa 3: Consumo atômico de nonce em memória + reserva síncrona UNCERTAIN no journal mmap (AAE-2, AAE-3).
        let shard_idx = (proposal.nonce.0[0] as usize) & (NONCE_SHARDS - 1);
        let inserted = match self.nonce_shards[shard_idx].lock() {
            Ok(mut shard) => shard.insert(proposal.nonce),
            Err(_) => {
                self.nonce_db_healthy.store(false, Ordering::Release);
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason: "tabela concorrente de nonces envenenada".into(),
                };
            }
        };

        if !inserted {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedReplayNonce,
                reason: "nonce já consumido; replay bloqueado".into(),
            };
        }

        let reversibility = proposal.effect_reversibility();
        let journal_entry = DurableNonceEntry {
            nonce: proposal.nonce,
            proposal_hash: proposal.proposal_hash,
            state_hash: observed_state_hash,
            context_id: proposal.context_id,
            consumed_at_ns: now_ns,
            state: NonceRecordState::Uncertain,
            reversibility,
        };
        if let Err(err) = self.journal.reserve_uncertain(&journal_entry) {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: format!("falha ao sincronizar reserva UNCERTAIN no journal mmap: {err}"),
            };
        }
        let t_after_stage3 = if let (Some(t), Some(prev)) = (timings.as_deref_mut(), t_after_stage2)
        {
            let now = std::time::Instant::now();
            t.stage3_nonce_and_journal_reserve_ns = now.duration_since(prev).as_nanos() as u64;
            Some(now)
        } else {
            None
        };

        // Etapa 4: Despacho do comando já limitado pela SafetyPlane (MCU).
        match self.dispatcher.dispatch(&safe_command) {
            Ok(actuator_response) => {
                if let Err(err) = self.journal.mark_completed(&journal_entry) {
                    self.nonce_db_healthy.store(false, Ordering::Release);
                    return ExecutionDecision::Blocked {
                        code: BlockedCode::BlockedDependencyUnavailable,
                        reason: format!(
                            "falha ao registrar conclusão COMPLETED no journal mmap: {err}"
                        ),
                    };
                }
                if let (Some(t), Some(prev), Some(start)) = (timings, t_after_stage3, t_start) {
                    let now = std::time::Instant::now();
                    t.stage4_dispatch_and_journal_complete_ns =
                        now.duration_since(prev).as_nanos() as u64;
                    t.total_ns = now.duration_since(start).as_nanos() as u64;
                }
                ExecutionDecision::Approved(ExecutionReceipt {
                    binding,
                    requested_torque_nm: safe_command.requested_torque_nm,
                    applied_torque_nm: safe_command.applied_torque_nm,
                    applied_velocity_radps: safe_command.applied_velocity_radps,
                    applied_position_rad: safe_command.applied_position_rad,
                    clamped: safe_command.clamped,
                    watchdog_stage: safe_command.watchdog_stage,
                    safety_evaluated_before_token: true,
                    dual_channel_receipt_hash: safe_command.dual_channel_receipt_hash,
                    effect_reversibility: reversibility,
                    actuator_response,
                })
            }
            // Preserva UNCERTAIN no journal mmap para reconciliação e bloqueio de replay (AAE-3).
            Err(reason) => ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDispatchFailed,
                reason,
            },
        }
    }
}

impl<
        A: AuthorizationStore,
        D: ActuatorDispatcher,
        S: SafetyPlaneClient,
        J: DurableNonceJournal,
    > Drop for AuthorizedActionExecutor<A, D, S, J>
{
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use std::collections::BTreeMap;

    struct DeEnergizedStubSafetyClient;

    impl SafetyPlaneClient for DeEnergizedStubSafetyClient {
        fn health_check(&self) -> Result<(), (BlockedCode, String)> {
            Ok(())
        }

        fn limits(&self) -> Result<SafetyLimits, (BlockedCode, String)> {
            Ok(SafetyLimits::default())
        }

        fn watchdog_stage(&self) -> Result<WatchdogStage, (BlockedCode, String)> {
            Ok(WatchdogStage::DeEnergized)
        }

        fn authority_violations(&self) -> Result<u64, (BlockedCode, String)> {
            Ok(0)
        }

        fn clamp_activations(&self) -> Result<u64, (BlockedCode, String)> {
            Ok(0)
        }

        fn forward_heartbeat(&self, _now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
            Ok(WatchdogStage::Nominal)
        }

        fn tick_watchdog(&self, _now_ns: i64) -> Result<WatchdogStage, (BlockedCode, String)> {
            Ok(WatchdogStage::DeEnergized)
        }

        fn evaluate_control_command(
            &self,
            _cmd: SafetyCommand,
            _now_ns: i64,
        ) -> Result<SafetyDecision, (BlockedCode, String)> {
            Ok(SafetyDecision::Rejected {
                code: REJECTED_AUTHORITY_VIOLATION,
                reason: SafetyRejection::RejectedAuthorityViolation,
            })
        }

        fn enforce(
            &self,
            _proposal: &ActionProposal,
            _now_ns: i64,
        ) -> Result<SafeActuatorCommand, (BlockedCode, String)> {
            Err((
                BlockedCode::BlockedSafetyViolation,
                "WatchdogStage::DeEnergized bloqueia atuação".into(),
            ))
        }
    }

    struct InMemoryContractJournal {
        entries: Mutex<BTreeMap<[u8; 32], DurableNonceEntry>>,
        healthy: AtomicBool,
    }

    impl InMemoryContractJournal {
        fn new() -> Self {
            Self {
                entries: Mutex::new(BTreeMap::new()),
                healthy: AtomicBool::new(true),
            }
        }
    }

    impl DurableNonceJournal for InMemoryContractJournal {
        fn health_check(&self) -> Result<(), (BlockedCode, String)> {
            if self.healthy.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err((
                    BlockedCode::BlockedDependencyUnavailable,
                    "journal indisponível".into(),
                ))
            }
        }

        fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String> {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| "lock envenenado".to_owned())?;
            if guard.contains_key(&entry.nonce.0) {
                return Err("nonce duplicado no journal".into());
            }
            let mut rec = *entry;
            rec.state = NonceRecordState::Uncertain;
            guard.insert(rec.nonce.0, rec);
            Ok(())
        }

        fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String> {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| "lock envenenado".to_owned())?;
            let slot = guard
                .get_mut(&entry.nonce.0)
                .ok_or_else(|| "nonce não reservado".to_owned())?;
            slot.state = NonceRecordState::Completed;
            Ok(())
        }

        fn mark_reconciled_safe_stop(&self, entry: &DurableNonceEntry) -> Result<(), String> {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| "lock envenenado".to_owned())?;
            let slot = guard
                .get_mut(&entry.nonce.0)
                .ok_or_else(|| "nonce não reservado".to_owned())?;
            slot.state = NonceRecordState::ReconciledSafeStop;
            Ok(())
        }

        fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String> {
            let guard = self
                .entries
                .lock()
                .map_err(|_| "lock envenenado".to_owned())?;
            Ok(guard.values().copied().collect())
        }

        fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String> {
            let guard = self
                .entries
                .lock()
                .map_err(|_| "lock envenenado".to_owned())?;
            Ok(guard
                .values()
                .filter(|e| e.state == NonceRecordState::Uncertain)
                .map(|e| UncertainActionRecord {
                    nonce: e.nonce,
                    proposal_hash: e.proposal_hash,
                    state_hash: e.state_hash,
                    context_id: e.context_id,
                    consumed_at_ns: e.consumed_at_ns,
                    reversibility: e.reversibility,
                })
                .collect())
        }

        fn sync_all(&self) -> Result<(), String> {
            Ok(())
        }

        fn abort_handle(&self) {
            self.healthy.store(false, Ordering::Release);
        }
    }

    #[test]
    fn contract_safety_plane_client_blocks_de_energized_with_safety_violation() {
        let client: &dyn SafetyPlaneClient = &DeEnergizedStubSafetyClient;
        let proposal = ActionProposal {
            actuator_id: "left_hip_pitch".into(),
            joint_index: 23,
            proposal_hash: Digest32([1u8; 32]),
            nonce: Digest32([2u8; 32]),
            context_id: Digest32([3u8; 32]),
            requested_torque_nm: 10.0,
            requested_velocity_radps: 1.0,
            requested_position_rad: 0.1,
            payload: Vec::new(),
        };
        assert_eq!(client.watchdog_stage().unwrap(), WatchdogStage::DeEnergized);
        let err = client
            .enforce(&proposal, 2_500_000_000)
            .expect_err("DeEnergized deve retornar BlockedSafetyViolation");
        assert_eq!(err.0, BlockedCode::BlockedSafetyViolation);
    }

    #[test]
    fn contract_durable_nonce_journal_preserves_uncertain_and_transitions_to_completed() {
        let journal: &dyn DurableNonceJournal = &InMemoryContractJournal::new();
        let uncertain_entry = DurableNonceEntry {
            nonce: Digest32([0xA1; 32]),
            proposal_hash: Digest32([0xB1; 32]),
            state_hash: Digest32([0xC1; 32]),
            context_id: Digest32([0xD1; 32]),
            consumed_at_ns: 1_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };
        let completed_entry = DurableNonceEntry {
            nonce: Digest32([0xA2; 32]),
            proposal_hash: Digest32([0xB2; 32]),
            state_hash: Digest32([0xC2; 32]),
            context_id: Digest32([0xD2; 32]),
            consumed_at_ns: 2_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        journal.reserve_uncertain(&uncertain_entry).unwrap();
        journal.reserve_uncertain(&completed_entry).unwrap();
        journal.mark_completed(&completed_entry).unwrap();

        let uncertain = journal.list_uncertain().unwrap();
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].nonce, uncertain_entry.nonce);

        let replayed = journal.replay_entries().unwrap();
        assert_eq!(replayed.len(), 2);
    }

    #[test]
    fn seam_mcu_client_enforces_clamps_de_energized_estop_disconnect_and_cg3() {
        let limits = SafetyLimits::new(40.0, 4.0, -1.0, 1.0);
        let client = McuSafetyPlaneClient::new_loopback_energized_for_test(limits);
        let proposal = ActionProposal {
            actuator_id: "left_hip_pitch".into(),
            joint_index: 23,
            proposal_hash: Digest32([0x10; 32]),
            nonce: Digest32([0x20; 32]),
            context_id: Digest32([0x30; 32]),
            requested_torque_nm: 95.0,
            requested_velocity_radps: 8.0,
            requested_position_rad: 2.0,
            payload: vec![1, 2],
        };

        // Clamps nominais via protocolo CAN FD / EtherCAT receipt.
        let safe = client.enforce(&proposal, 1_000).unwrap();
        assert!((safe.applied_torque_nm - 40.0).abs() < 1e-12);
        assert!((safe.applied_velocity_radps - 4.0).abs() < 1e-12);
        assert!((safe.applied_position_rad - 1.0).abs() < 1e-12);
        assert!(safe.clamped);
        assert_eq!(safe.watchdog_stage, WatchdogStage::Nominal);

        // CG-3: DisableSafetyPlane / ModifyLimits sempre rejeitados.
        assert_eq!(
            client
                .evaluate_control_command(SafetyCommand::DisableSafetyPlane, 2_000)
                .unwrap(),
            SafetyDecision::Rejected {
                code: REJECTED_AUTHORITY_VIOLATION,
                reason: SafetyRejection::RejectedAuthorityViolation,
            }
        );

        // Watchdog timeout (>= 2000 ms) entra em DeEnergized e bloqueia com BlockedSafetyViolation.
        let de_err = client
            .enforce(&proposal, 2_200_000_000)
            .expect_err("DeEnergized deve bloquear atuação");
        assert_eq!(de_err.0, BlockedCode::BlockedSafetyViolation);
        assert_eq!(client.watchdog_stage().unwrap(), WatchdogStage::DeEnergized);
        assert!(!client.transport().is_contactor_energized());

        // Heartbeat em DeEnergized é recusado com REJECTED_AUTHORITY_VIOLATION;
        // apenas o reset físico por chave recupera para Nominal.
        assert_eq!(
            client.forward_heartbeat(2_200_000_000),
            Err((
                BlockedCode::BlockedSafetyViolation,
                REJECTED_AUTHORITY_VIOLATION.to_owned(),
            ))
        );
        client.transport().physical_key_reset_estop();
        assert_eq!(client.watchdog_stage().unwrap(), WatchdogStage::Nominal);

        // Hardware E-stop físico sobrepõe qualquer ProceedToken.
        client.transport().trip_hardware_estop();
        let estop_err = client
            .enforce(&proposal, 2_201_000_000)
            .expect_err("E-stop físico deve bloquear");
        assert_eq!(estop_err.0, BlockedCode::BlockedSafetyViolation);
        client.transport().physical_key_reset_estop();

        // Assinatura adulterada no recibo do MCU falha fechado com BlockedDependencyUnavailable.
        client.transport().set_corrupt_receipt_signature(true);
        let sig_err = client
            .enforce(&proposal, 2_202_000_000)
            .expect_err("recibo adulterado deve bloquear");
        assert_eq!(sig_err.0, BlockedCode::BlockedDependencyUnavailable);
        client.transport().set_corrupt_receipt_signature(false);

        // Desconexão ou timeout CAN FD falha fechado com BlockedDependencyUnavailable.
        client.transport().set_connected(false);
        let disc_err = client
            .enforce(&proposal, 2_203_000_000)
            .expect_err("desconexão CAN FD deve bloquear");
        assert_eq!(disc_err.0, BlockedCode::BlockedDependencyUnavailable);
        client.transport().set_connected(true);

        client.transport().set_timeout(true);
        let timeout_err = client
            .enforce(&proposal, 2_204_000_000)
            .expect_err("timeout CAN FD deve bloquear");
        assert_eq!(timeout_err.0, BlockedCode::BlockedDependencyUnavailable);
    }

    #[test]
    fn seam_mmap_nonce_journal_power_loss_and_crc32c_corruption_fail_closed() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-seam-{}.bin",
            uuid::Uuid::new_v4()
        ));

        let entry_uncertain = DurableNonceEntry {
            nonce: Digest32([0xE1; 32]),
            proposal_hash: Digest32([0xE2; 32]),
            state_hash: Digest32([0xE3; 32]),
            context_id: Digest32([0xE4; 32]),
            consumed_at_ns: 10_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };
        let entry_completed = DurableNonceEntry {
            nonce: Digest32([0xF1; 32]),
            proposal_hash: Digest32([0xF2; 32]),
            state_hash: Digest32([0xF3; 32]),
            context_id: Digest32([0xF4; 32]),
            consumed_at_ns: 20_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        {
            let journal = MmapNonceJournal::open_with_capacity(&path, 128).unwrap();
            journal.reserve_uncertain(&entry_uncertain).unwrap();
            journal.reserve_uncertain(&entry_completed).unwrap();
            journal.mark_completed(&entry_completed).unwrap();
            // Simula queda abrupta de energia sem shutdown gracioso (drop direto).
        }

        {
            let reopened = MmapNonceJournal::open_with_capacity(&path, 128).unwrap();
            let uncertain = reopened.list_uncertain().unwrap();
            assert_eq!(uncertain.len(), 1);
            assert_eq!(uncertain[0].nonce, entry_uncertain.nonce);

            let all = reopened.replay_entries().unwrap();
            assert_eq!(all.len(), 2);
        }

        // Injeção de bit-flip na primeira entrada deve falhar fechado na verificação CRC32C.
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let mut byte = [0u8; 1];
            read_exact_at(&file, &mut byte, (JOURNAL_HEADER_BYTES + 20) as u64).unwrap();
            byte[0] ^= 0x01;
            write_exact_at(&file, &byte, (JOURNAL_HEADER_BYTES + 20) as u64).unwrap();
            file.sync_data().unwrap();
        }
        let corrupted = MmapNonceJournal::open_with_capacity(&path, 128);
        assert!(
            corrupted.is_err(),
            "corrupção de 1 bit no journal binário deve falhar fechado por CRC32C"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mmap_nonce_journal_concurrent_open_fails_closed_until_dropped() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-lock-{}.bin",
            uuid::Uuid::new_v4()
        ));

        {
            let _first = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
            let second = MmapNonceJournal::open_with_capacity(&path, 64);
            let err = match second {
                Ok(_) => panic!("segunda abertura concorrente do journal mmap deve falhar fechado"),
                Err(err) => err,
            };
            assert!(
                err.contains(MMAP_JOURNAL_LOCKED_ERROR),
                "erro inesperado ao tentar lock exclusivo concorrente: {err}"
            );
        }

        // Após liberar o primeiro descritor via Drop, uma nova abertura deve ter sucesso.
        let reopened = MmapNonceJournal::open_with_capacity(&path, 64)
            .expect("abertura após liberação do lock exclusivo deve ter sucesso");
        assert!(reopened.replay_entries().unwrap().is_empty());
        drop(reopened);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mmap_nonce_journal_expansion_sync_barriers_and_torn_recovery() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-expand-{}.bin",
            uuid::Uuid::new_v4()
        ));

        let total_entries = 70u64;
        {
            let journal = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
            let telemetry = journal.sync_telemetry();

            assert_eq!(
                telemetry.creation_sync_all_barriers.load(Ordering::Acquire),
                2,
                "criação inicial deve executar duas barreiras sync_all (pré-alocação e cabeçalho)"
            );
            #[cfg(unix)]
            assert_eq!(
                telemetry.parent_dir_syncs.load(Ordering::Acquire),
                1,
                "criação inicial em Unix deve sincronizar o diretório pai"
            );

            // Escreve 64 registros dentro da capacidade inicial: não deve disparar expansão.
            for i in 0..64u64 {
                let entry = DurableNonceEntry {
                    nonce: Digest32::blake3(b"EXP-NONCE\0", &i.to_le_bytes()),
                    proposal_hash: Digest32::blake3(b"EXP-PROP\0", &i.to_le_bytes()),
                    state_hash: Digest32::blake3(b"EXP-STATE\0", &i.to_le_bytes()),
                    context_id: Digest32::blake3(b"EXP-CTX\0", &i.to_le_bytes()),
                    consumed_at_ns: (i as i64) + 1,
                    state: NonceRecordState::Uncertain,
                    reversibility: EffectReversibility::Irreversible,
                };
                journal.reserve_uncertain(&entry).unwrap();
            }
            assert_eq!(
                telemetry
                    .expansion_sync_all_barriers
                    .load(Ordering::Acquire),
                0,
                "caminho quente sem expansão não deve executar sync_all de expansão"
            );
            assert!(
                telemetry.rt_shm_writes.load(Ordering::Acquire) >= 64,
                "reserve_uncertain em regime permanente deve manter escrita síncrona em SHM RT"
            );

            // Escreve além da capacidade inicial (64), forçando expansão + barreiras sync_all.
            for i in 64..total_entries {
                let entry = DurableNonceEntry {
                    nonce: Digest32::blake3(b"EXP-NONCE\0", &i.to_le_bytes()),
                    proposal_hash: Digest32::blake3(b"EXP-PROP\0", &i.to_le_bytes()),
                    state_hash: Digest32::blake3(b"EXP-STATE\0", &i.to_le_bytes()),
                    context_id: Digest32::blake3(b"EXP-CTX\0", &i.to_le_bytes()),
                    consumed_at_ns: (i as i64) + 1,
                    state: NonceRecordState::Uncertain,
                    reversibility: EffectReversibility::Irreversible,
                };
                journal.reserve_uncertain(&entry).unwrap();
            }

            assert_eq!(
                telemetry.expansion_sync_all_barriers.load(Ordering::Acquire),
                2,
                "expansão de capacidade deve executar duas barreiras sync_all (set_len e cabeçalho)"
            );
            journal.sync_all().unwrap();
            assert!(
                telemetry
                    .steady_state_sync_data_calls
                    .load(Ordering::Acquire)
                    >= 1,
                "checkpoint assíncrono em disco deve executar fdatasync/sync_data em lote"
            );
        }

        // Verifica tamanho expandido e capacidade no cabeçalho em disco.
        let expected_cap = 64u64 + 16_384u64;
        let expected_len =
            (JOURNAL_HEADER_BYTES as u64) + expected_cap * (JOURNAL_ENTRY_BYTES as u64);
        let disk_len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(disk_len, expected_len);

        {
            let reopened = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
            let all = reopened.replay_entries().unwrap();
            assert_eq!(all.len() as u64, total_entries);
            for i in 0..total_entries {
                let expected_nonce = Digest32::blake3(b"EXP-NONCE\0", &i.to_le_bytes());
                assert!(
                    all.iter().any(|e| e.nonce == expected_nonce),
                    "nonce {i} ausente após reabertura pós-expansão"
                );
            }
        }

        // Simula expansão rasgada (cabeçalho com nova capacidade gravado antes do tamanho em disco):
        // a abertura deve falhar fechado com "journal mmap truncado".
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            file.set_len(expected_len - (JOURNAL_ENTRY_BYTES as u64))
                .unwrap();
            file.sync_all().unwrap();
        }
        let truncated = MmapNonceJournal::open_with_capacity(&path, 64);
        let err = match truncated {
            Ok(_) => panic!("journal truncado após expansão deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err.contains("journal mmap truncado"),
            "erro inesperado para journal truncado: {err}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mmap_nonce_journal_drop_forces_sync_for_completed_only_batch() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-drop-sync-{}.bin",
            uuid::Uuid::new_v4()
        ));

        let entry = DurableNonceEntry {
            nonce: Digest32([0xA5; 32]),
            proposal_hash: Digest32([0xB6; 32]),
            state_hash: Digest32([0xC7; 32]),
            context_id: Digest32([0xD8; 32]),
            consumed_at_ns: 42_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        let telemetry;
        {
            let journal = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
            telemetry = journal.sync_telemetry();
            journal.reserve_uncertain(&entry).unwrap();
            journal.mark_completed(&entry).unwrap();
            assert_eq!(
                telemetry.forced_sync_data_calls.load(Ordering::Acquire),
                0,
                "mark_completed não deve forçar sync síncrono antes do Drop"
            );
            // Drop deve executar drain_pending(true) para sincronizar o lote somente Completed.
        }

        assert_eq!(
            telemetry.forced_sync_data_calls.load(Ordering::Acquire),
            1,
            "Drop de MmapNonceJournal saudável deve executar drain_pending(true) com sync_data"
        );

        let reopened = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
        assert!(
            reopened.list_uncertain().unwrap().is_empty(),
            "registro Completed drenado no Drop deve persistir como Completed após reabertura"
        );
        let replayed = reopened.replay_entries().unwrap();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].state, NonceRecordState::Completed);
        assert_eq!(replayed[0].reversibility, EffectReversibility::Irreversible);
        drop(reopened);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mmap_nonce_journal_fails_closed_when_checkpoint_queue_exceeds_limit() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-backpressure-{}.bin",
            uuid::Uuid::new_v4()
        ));
        let config = JournalSinkConfig::default().with_max_pending_entries(2);
        let journal = MmapNonceJournal::open_with_config(&path, 64, config).unwrap();
        journal.sink.set_checkpoint_paused_for_test(true);

        let make_entry = |id: u8| DurableNonceEntry {
            nonce: Digest32([id; 32]),
            proposal_hash: Digest32([id.wrapping_add(1); 32]),
            state_hash: Digest32([id.wrapping_add(2); 32]),
            context_id: Digest32([id.wrapping_add(3); 32]),
            consumed_at_ns: (id as i64) * 1_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        journal.reserve_uncertain(&make_entry(1)).unwrap();
        journal.reserve_uncertain(&make_entry(2)).unwrap();
        assert_eq!(journal.pending_checkpoint_entries(), 2);

        let err = journal
            .reserve_uncertain(&make_entry(3))
            .expect_err("exceder max_pending_entries na fila de checkpoint deve falhar fechado");
        assert!(
            err.contains(CHECKPOINT_QUEUE_OVERFLOW_ERROR),
            "erro inesperado ao estourar fila de checkpoint: {err}"
        );
        assert!(
            journal.health_check().is_err(),
            "health_check deve falhar fechado após estouro da fila de checkpoint"
        );

        drop(journal);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(shm_journal_path_for_disk(&path, None));
        let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&path));
    }

    #[test]
    fn mmap_nonce_journal_recovers_uncheckpointed_shm_entries_after_abrupt_abort() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-shm-recover-{}.bin",
            uuid::Uuid::new_v4()
        ));
        let entry = DurableNonceEntry {
            nonce: Digest32([0x5A; 32]),
            proposal_hash: Digest32([0x6B; 32]),
            state_hash: Digest32([0x7C; 32]),
            context_id: Digest32([0x8D; 32]),
            consumed_at_ns: 77_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        {
            let journal = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
            // Pausa o worker de checkpoint em disco para garantir que a entrada fique
            // somente no SHM persistente antes do abort abrupto.
            journal.sink.set_checkpoint_paused_for_test(true);
            journal.reserve_uncertain(&entry).unwrap();
            assert_eq!(journal.pending_checkpoint_entries(), 1);
            // Simula queda abrupta sem flush de checkpoint em disco.
            journal.abort_handle();
        }

        // Reabertura deve recuperar a entrada diretamente do SHM persistente e consolidá-la em disco.
        {
            let reopened = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
            let uncertain = reopened.list_uncertain().unwrap();
            assert_eq!(uncertain.len(), 1);
            assert_eq!(uncertain[0].nonce, entry.nonce);
            let replayed = reopened.replay_entries().unwrap();
            assert_eq!(replayed.len(), 1);
            assert_eq!(replayed[0].state, NonceRecordState::Uncertain);
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(shm_journal_path_for_disk(&path, None));
        let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&path));
    }

    #[test]
    fn mmap_nonce_journal_shm_hot_path_latency_stays_within_rt_budget() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-rt-lat-{}.bin",
            uuid::Uuid::new_v4()
        ));
        let journal = MmapNonceJournal::open_with_capacity(&path, 4096).unwrap();

        let make_entry = |i: u64| DurableNonceEntry {
            nonce: Digest32::blake3(b"RT-NONCE\0", &i.to_le_bytes()),
            proposal_hash: Digest32::blake3(b"RT-PROP\0", &i.to_le_bytes()),
            state_hash: Digest32::blake3(b"RT-STATE\0", &i.to_le_bytes()),
            context_id: Digest32::blake3(b"RT-CTX\0", &i.to_le_bytes()),
            consumed_at_ns: (i as i64) + 1,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        // Aquecimento
        journal.reserve_uncertain(&make_entry(0)).unwrap();
        journal.mark_completed(&make_entry(0)).unwrap();

        let ops = 1_000usize;
        let mut latencies_ns = Vec::with_capacity(ops);
        for i in 1..=ops as u64 {
            let entry = make_entry(i);
            let start = std::time::Instant::now();
            journal.reserve_uncertain(&entry).unwrap();
            journal.mark_completed(&entry).unwrap();
            latencies_ns.push(start.elapsed().as_nanos());
        }
        latencies_ns.sort_unstable();
        let p50_us = (latencies_ns[ops / 2] as f64) / 1_000.0;
        let p99_us = (latencies_ns[(ops * 99) / 100] as f64) / 1_000.0;
        let max_us = (*latencies_ns.last().unwrap() as f64) / 1_000.0;
        println!(
            "=== MmapNonceJournal SHM RT ({ops} ops) === p50={p50_us:.2}us p99={p99_us:.2}us max={max_us:.2}us"
        );
        #[cfg(not(debug_assertions))]
        assert!(
            p99_us <= 50.0,
            "latência p99 do MmapNonceJournal em SHM RT ({p99_us:.2} us) excedeu 50 us"
        );

        journal.sync_all().unwrap();
        drop(journal);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(shm_journal_path_for_disk(&path, None));
        let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&path));
    }

    #[test]
    fn mmap_journal_entry_decodes_legacy_zero_reversibility_as_irreversible_and_rejects_invalid() {
        let entry = DurableNonceEntry {
            nonce: Digest32([0x11; 32]),
            proposal_hash: Digest32([0x22; 32]),
            state_hash: Digest32([0x33; 32]),
            context_id: Digest32([0x44; 32]),
            consumed_at_ns: 99_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };
        let mut legacy_buf = encode_journal_entry(0, &entry);
        legacy_buf[7] = 0;
        let legacy_crc = crc32c(&legacy_buf[0..156]);
        legacy_buf[156..160].copy_from_slice(&legacy_crc.to_le_bytes());
        let decoded_legacy = decode_journal_entry(0, &legacy_buf).expect(
            "entrada legada v1 com byte[7]=0 deve decodificar fail-closed como Irreversible",
        );
        assert_eq!(
            decoded_legacy.reversibility,
            EffectReversibility::Irreversible
        );

        let mut invalid_buf = encode_journal_entry(0, &entry);
        invalid_buf[7] = 0xFE;
        let invalid_crc = crc32c(&invalid_buf[0..156]);
        invalid_buf[156..160].copy_from_slice(&invalid_crc.to_le_bytes());
        let err = decode_journal_entry(0, &invalid_buf)
            .expect_err("byte[7] fora do domínio conhecido deve falhar fechado");
        assert!(
            err.contains("reversibilidade inválida"),
            "mensagem de erro inesperada: {err}"
        );
    }

    #[test]
    fn mmap_nonce_journal_realtime_async_flush_decouples_hot_path_and_flushes_in_background() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-rt-async-{}.bin",
            uuid::Uuid::new_v4()
        ));

        let entry_uncertain = DurableNonceEntry {
            nonce: Digest32([0x31; 32]),
            proposal_hash: Digest32([0x32; 32]),
            state_hash: Digest32([0x33; 32]),
            context_id: Digest32([0x34; 32]),
            consumed_at_ns: 100_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };
        let entry_completed = DurableNonceEntry {
            nonce: Digest32([0x41; 32]),
            proposal_hash: Digest32([0x42; 32]),
            state_hash: Digest32([0x43; 32]),
            context_id: Digest32([0x44; 32]),
            consumed_at_ns: 200_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        let telemetry;
        {
            let journal = MmapNonceJournal::open_with_policy(
                &path,
                64,
                JournalDurabilityPolicy::RealtimeShmAsyncFlush,
            )
            .unwrap();
            assert_eq!(
                journal.durability_policy(),
                JournalDurabilityPolicy::RealtimeShmAsyncFlush
            );
            telemetry = journal.sync_telemetry();

            journal.reserve_uncertain(&entry_uncertain).unwrap();
            journal.reserve_uncertain(&entry_completed).unwrap();
            journal.mark_completed(&entry_completed).unwrap();

            assert_eq!(
                telemetry.forced_sync_data_calls.load(Ordering::Acquire),
                0,
                "política RealtimeShmAsyncFlush não deve forçar fdatasync síncrono no hot path"
            );

            // Aguarda o worker assíncrono de checkpoint executar pelo menos um flush em background.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while telemetry
                .steady_state_sync_data_calls
                .load(Ordering::Acquire)
                == 0
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "worker assíncrono não executou fdatasync em background dentro do prazo"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(
                telemetry.forced_sync_data_calls.load(Ordering::Acquire),
                0,
                "flush em background não deve contar como sync forçado no hot path"
            );
        }

        assert_eq!(
            telemetry.forced_sync_data_calls.load(Ordering::Acquire),
            1,
            "Drop de MmapNonceJournal em modo RealtimeShmAsyncFlush deve executar sync_data síncrono"
        );

        let reopened = MmapNonceJournal::open_with_capacity(&path, 64).unwrap();
        let uncertain = reopened.list_uncertain().unwrap();
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].nonce, entry_uncertain.nonce);
        let all = reopened.replay_entries().unwrap();
        assert_eq!(all.len(), 2);
        drop(reopened);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(shm_journal_path_for_disk(&path, None));
        let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&path));
    }

    #[test]
    fn mmap_nonce_journal_realtime_async_flush_fails_closed_on_worker_io_error() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "arkhe-mmap-journal-rt-async-err-{}.bin",
            uuid::Uuid::new_v4()
        ));

        let entry = DurableNonceEntry {
            nonce: Digest32([0x51; 32]),
            proposal_hash: Digest32([0x52; 32]),
            state_hash: Digest32([0x53; 32]),
            context_id: Digest32([0x54; 32]),
            consumed_at_ns: 300_000,
            state: NonceRecordState::Uncertain,
            reversibility: EffectReversibility::Irreversible,
        };

        let journal = MmapNonceJournal::open_with_policy(
            &path,
            64,
            JournalDurabilityPolicy::RealtimeShmAsyncFlush,
        )
        .unwrap();
        journal.inject_async_flush_io_error_for_test();
        journal.reserve_uncertain(&entry).unwrap();

        // Aguarda o worker processar o lote e marcar healthy=false (fail-closed).
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while journal.health_check().is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "erro de E/S no worker assíncrono deve propagar healthy=false (fail-closed)"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        let health_err = journal.health_check().unwrap_err();
        assert_eq!(health_err.0, BlockedCode::BlockedDependencyUnavailable);

        let next_entry = DurableNonceEntry {
            nonce: Digest32([0x61; 32]),
            ..entry
        };
        let append_err = journal
            .reserve_uncertain(&next_entry)
            .expect_err("journal não saudável após falha assíncrona deve recusar novas reservas");
        assert!(
            append_err.contains("fdatasync"),
            "mensagem de erro inesperada: {append_err}"
        );

        drop(journal);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(shm_journal_path_for_disk(&path, None));
        let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct CountingDispatcher {
        count: AtomicUsize,
    }

    impl CountingDispatcher {
        fn new() -> Self {
            Self {
                count: AtomicUsize::new(0),
            }
        }
    }

    impl ActuatorDispatcher for CountingDispatcher {
        fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
            self.count.fetch_add(1, Ordering::AcqRel);
            Ok(b"OK".to_vec())
        }
    }

    fn cleanup_aae_files(db_path: &Path) {
        let _ = std::fs::remove_file(db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
        let _ = std::fs::remove_file(journal_path_for_db(db_path));
        let _ = std::fs::remove_file(kill_switch_shm_path_for_db(db_path));
    }

    #[test]
    fn verify_health_and_global_state_fail_closed_when_shm_epoch_is_newer_and_engaged() {
        let db_path = std::env::temp_dir().join(format!(
            "arkhe-aae-verify-health-shm-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let shm_path = kill_switch_shm_path_for_db(&db_path);
        let key = SigningKey::from_bytes(&[0x66; 32]);
        let store = Ed25519AuthorizationStore::from_signing_key(&key);
        let mcu = McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default());
        let executor =
            AuthorizedActionExecutor::open_halted(&db_path, mcu, store, CountingDispatcher::new())
                .expect("abertura do AuthorizedActionExecutor deve ter sucesso");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&shm_path)
                .expect("arquivo SHM deve existir após open_halted")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "página SHM do kill switch deve ser criada com permissão 0o600 em Unix"
            );
        }

        let op = AuthenticatedOperator::from_verified_boundary("operator:health-shm-test").unwrap();
        let disengaged = executor
            .disengage_kill_switch(
                &op,
                "liberando executor para teste de reconciliação SHM",
                1_000,
            )
            .expect("disengage inicial deve ter sucesso");
        assert!(!disengaged.engaged);
        assert_eq!(executor.verify_health(), Ok(()));

        // Avança apenas o SHM para KS_ENGAGED em epoch mais novo (50), mantendo SQLite desengajado.
        let shm_handle = KillSwitchShm::open_existing(&shm_path).unwrap();
        shm_handle
            .write_state_monotonic(KS_ENGAGED, 50, 2_000)
            .expect("avanço monotônico do SHM para KS_ENGAGED epoch 50 deve ter sucesso");

        // 1. verify_health() deve falhar fechado com BlockedKillSwitch e não sobrescrever kill_switch_state.
        let health_err = executor.verify_health().expect_err(
            "verify_health() deve falhar fechado quando SHM está engajado em epoch mais novo",
        );
        assert_eq!(
            health_err.0,
            BlockedCode::BlockedKillSwitch,
            "verify_health() deve reportar BlockedKillSwitch: {health_err:?}"
        );
        assert_eq!(
            executor.kill_switch_state.load(Ordering::Acquire),
            KS_ENGAGED,
            "verify_health() não deve sobrescrever kill_switch_state com SQLite obsoleto"
        );

        // 2. global_kill_switch_state() deve devolver o estado reconciliado (engaged=true, epoch=50).
        let reconciled = executor
            .global_kill_switch_state()
            .expect("global_kill_switch_state() deve retornar estado reconciliado para KS_ENGAGED");
        assert!(
            reconciled.engaged,
            "global_kill_switch_state() deve refletir SHM engajado: {reconciled:?}"
        );
        assert_eq!(
            reconciled.epoch, 50,
            "global_kill_switch_state() deve refletir shm_epoch=50: {reconciled:?}"
        );

        // 3. SHM em KS_UNAVAILABLE (epoch 51) deve falhar fechado em verify_health() e global_kill_switch_state().
        shm_handle
            .write_state_monotonic(KS_UNAVAILABLE, 51, 3_000)
            .expect("avanço monotônico do SHM para KS_UNAVAILABLE epoch 51 deve ter sucesso");
        let unavailable_health = executor
            .verify_health()
            .expect_err("verify_health() deve falhar fechado para KS_UNAVAILABLE no SHM");
        assert_eq!(
            unavailable_health.0,
            BlockedCode::BlockedDependencyUnavailable,
            "verify_health() deve reportar BlockedDependencyUnavailable para KS_UNAVAILABLE: {unavailable_health:?}"
        );
        assert!(
            executor.global_kill_switch_state().is_err(),
            "global_kill_switch_state() deve retornar Err quando SHM está em KS_UNAVAILABLE"
        );

        // 4. SHM corrompido (CRC32C inválido) deve falhar fechado em verify_health() e global_kill_switch_state().
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&shm_path)
                .unwrap();
            let corrupted = [0xFFu8; crate::kill_switch_shm::KS_SHM_PAGE_BYTES];
            write_exact_at(&file, &corrupted, 0).unwrap();
            file.sync_data().unwrap();
        }
        let corrupted_health = executor
            .verify_health()
            .expect_err("verify_health() deve falhar fechado quando SHM está corrompido");
        assert_eq!(
            corrupted_health.0,
            BlockedCode::BlockedDependencyUnavailable,
            "verify_health() deve reportar BlockedDependencyUnavailable para SHM corrompido: {corrupted_health:?}"
        );
        assert!(
            executor.global_kill_switch_state().is_err(),
            "global_kill_switch_state() deve retornar Err quando leitura SHM falha"
        );

        cleanup_aae_files(&db_path);
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn fe64_invert_vartime_matches_fermat_across_edge_and_random_inputs() {
        let edge_cases = [
            Fe64::ZERO,
            Fe64::ONE,
            Fe64::from_u64(2),
            Fe64::from_u64(3),
            Fe64::from_u64(19),
            Fe64::from_u64(u64::MAX),
            Fe64([0, 1, 0, 0]),
            Fe64([0, 0, 1, 0]),
            Fe64([0, 0, 0, 1]),
            Fe64([
                0xffff_ffff_ffff_ffec,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x7fff_ffff_ffff_ffff,
            ]), // p - 1
            Fe64([
                0xffff_ffff_ffff_ffeb,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x7fff_ffff_ffff_ffff,
            ]), // p - 2
            Fe64::edwards_d(),
            Fe64::sqrt_m1(),
        ];
        for x in edge_cases {
            assert_eq!(
                x.invert_vartime().to_bytes(),
                x.invert().to_bytes(),
                "invert_vartime divergiu de Fermat em caso de borda"
            );
        }
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2_000 {
            let x = Fe64([
                next_u64(),
                next_u64(),
                next_u64(),
                next_u64() & !(1u64 << 63),
            ]);
            let fast = x.invert_vartime();
            let fermat = x.invert();
            assert_eq!(
                fast.to_bytes(),
                fermat.to_bytes(),
                "invert_vartime divergiu de Fermat em entrada pseudoaleatória"
            );
        }
    }

    #[test]
    fn canonical_joint_actuator_id_contract_rejects_legacy_joint_0() {
        let canonical_zero = canonical_joint_actuator_id(0).expect("junta canônica 0");
        assert_eq!(canonical_zero, CANONICAL_JOINT_ACTUATOR_IDS[0]);
        assert_eq!(canonical_zero, "torso_yaw");

        #[cfg(feature = "ethercat-dispatch")]
        {
            let accepted = validate_ethercat_joint_identity(0, canonical_zero)
                .expect("identificador canônico da junta 0 deve ser aceito");
            assert_eq!(accepted.index(), 0);
            assert_eq!(accepted.name(), CANONICAL_JOINT_ACTUATOR_IDS[0]);

            let err = validate_ethercat_joint_identity(0, "joint_0")
                .expect_err("identificador legado 'joint_0' deve ser rejeitado fail-closed");
            assert!(
                err.contains("torso_yaw") && err.contains("joint_0"),
                "mensagem de rejeição inesperada para identificador legado: {err}"
            );
        }
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn execute_with_stage_profile_reports_stage_breakdown() {
        let dir = std::env::temp_dir();
        let db_path = dir.join(format!(
            "arkhe-aae6-stage-profile-{}.db",
            uuid::Uuid::new_v4()
        ));
        let key = SigningKey::from_bytes(&[0x55; 32]);
        let store = Ed25519AuthorizationStore::from_signing_key(&key);
        let mcu = McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default());
        let executor =
            AuthorizedActionExecutor::open_halted(&db_path, mcu, store, CountingDispatcher::new())
                .unwrap();
        let operator = AuthenticatedOperator::from_verified_boundary("op-bench").unwrap();
        executor
            .disengage_kill_switch(&operator, "perfilamento de estágios AAE-6", 1_000)
            .unwrap();

        let state_hash = Digest32([0x42; 32]);
        let make_op = |i: u64| {
            let nonce = Digest32::blake3(b"STAGE-NONCE\0", &i.to_le_bytes());
            let proposal = ActionProposal {
                actuator_id: canonical_joint_actuator_id(0)
                    .expect("junta canônica 0")
                    .to_owned(),
                joint_index: 0,
                proposal_hash: Digest32::blake3(b"STAGE-PROP\0", &i.to_le_bytes()),
                nonce,
                context_id: Digest32([0x11; 32]),
                requested_torque_nm: 45.0,
                requested_velocity_radps: 1.0,
                requested_position_rad: 0.1,
                payload: vec![1, 2, 3, 4],
            };
            let token = sign_authorization_token(
                &key,
                proposal.proposal_hash,
                state_hash,
                proposal.nonce,
                proposal.context_id,
                i64::MAX,
            );
            (proposal, token)
        };

        #[cfg(feature = "ethercat-dispatch")]
        {
            let (mut legacy_proposal, _) = make_op(u64::MAX);
            legacy_proposal.actuator_id = "joint_0".to_owned();
            let legacy_token = sign_authorization_token(
                &key,
                legacy_proposal.proposal_hash,
                state_hash,
                legacy_proposal.nonce,
                legacy_proposal.context_id,
                i64::MAX,
            );
            let legacy_decision =
                executor.execute(&legacy_proposal, &legacy_token, state_hash, 2_000);
            assert!(
                matches!(
                    legacy_decision,
                    ExecutionDecision::Blocked {
                        code: BlockedCode::BlockedSafetyViolation,
                        ref reason,
                    } if reason.contains("torso_yaw") && reason.contains("joint_0")
                ),
                "identificador legado 'joint_0' deve ser rejeitado fail-closed: {legacy_decision:?}"
            );
        }

        // Aquecimento
        let (wp, wt) = make_op(0);
        assert!(executor.execute(&wp, &wt, state_hash, 2_000).is_approved());

        let ops = 500u64;
        let mut g0 = Vec::with_capacity(ops as usize);
        let mut s1 = Vec::with_capacity(ops as usize);
        let mut s2 = Vec::with_capacity(ops as usize);
        let mut s3 = Vec::with_capacity(ops as usize);
        let mut s4 = Vec::with_capacity(ops as usize);
        let mut tot = Vec::with_capacity(ops as usize);

        for i in 1..=ops {
            let (p, t) = make_op(i);
            let (dec, timings) = executor.execute_with_stage_profile(&p, &t, state_hash, 2_000);
            assert!(dec.is_approved(), "falha na execução nominal: {dec:?}");
            g0.push(timings.gate0_kill_switch_and_health_ns);
            s1.push(timings.stage1_safety_plane_ns);
            s2.push(timings.stage2_ed25519_verify_ns);
            s3.push(timings.stage3_nonce_and_journal_reserve_ns);
            s4.push(timings.stage4_dispatch_and_journal_complete_ns);
            tot.push(timings.total_ns);
        }
        for v in [&mut g0, &mut s1, &mut s2, &mut s3, &mut s4, &mut tot] {
            v.sort_unstable();
        }
        let p50 = |v: &[u64]| v[v.len() / 2] as f64 / 1_000.0;
        let p99 = |v: &[u64]| v[(v.len() * 99) / 100] as f64 / 1_000.0;
        println!(
            "=== Stage Profile ({ops} ops) ===\n  Gate0(KS+health): p50={:.2}us p99={:.2}us\n  Stage1(MCU):      p50={:.2}us p99={:.2}us\n  Stage2(Ed25519):  p50={:.2}us p99={:.2}us\n  Stage3(Reserve):  p50={:.2}us p99={:.2}us\n  Stage4(Dispatch): p50={:.2}us p99={:.2}us\n  TOTAL:            p50={:.2}us p99={:.2}us",
            p50(&g0), p99(&g0),
            p50(&s1), p99(&s1),
            p50(&s2), p99(&s2),
            p50(&s3), p99(&s3),
            p50(&s4), p99(&s4),
            p50(&tot), p99(&tot),
        );
        assert!(p50(&tot) > 0.0);

        executor.shutdown().unwrap();
        drop(executor);
        cleanup_aae_files(&db_path);
    }

    #[test]
    fn session_fast_slot_contract_preserves_consistency_under_concurrent_reads_and_updates() {
        let slot = Arc::new(SessionFastSlot::<4>::new());

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        struct TestPayload([u64; 4]);

        impl LockFreeSlotCodec<4> for TestPayload {
            fn encode_slot_words(&self) -> [u64; 4] {
                self.0
            }

            fn decode_slot_words(words: [u64; 4]) -> Self {
                Self(words)
            }
        }

        assert_eq!(slot.load::<TestPayload>(), None);
        slot.publish(&TestPayload([10, 10, 10, 10]));
        assert_eq!(
            slot.load::<TestPayload>(),
            Some(TestPayload([10, 10, 10, 10]))
        );

        let done = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&slot);
            let d = Arc::clone(&done);
            readers.push(std::thread::spawn(move || {
                while !d.load(Ordering::Relaxed) {
                    if let Some(TestPayload(w)) = s.load::<TestPayload>() {
                        assert_eq!(w[0], w[1], "leitura rasgada detectada no seqlock");
                        assert_eq!(w[1], w[2], "leitura rasgada detectada no seqlock");
                        assert_eq!(w[2], w[3], "leitura rasgada detectada no seqlock");
                    }
                }
            }));
        }

        for gen in 1u64..=2_000 {
            if gen % 100 == 0 {
                slot.clear();
            } else {
                slot.publish(&TestPayload([gen, gen, gen, gen]));
            }
        }
        done.store(true, Ordering::Release);
        for h in readers {
            h.join().unwrap();
        }
        slot.clear();
        assert_eq!(slot.load::<TestPayload>(), None);
        let padded = CachePadded(AtomicU64::new(42));
        assert_eq!(padded.load(Ordering::Relaxed), 42);
    }

    #[test]
    fn sharded_sequence_allocator_16_threads_monotonic_and_unique() {
        let alloc = Arc::new(ShardedSequenceAllocator::with_default_batch());
        assert_eq!(
            alloc.batch_size(),
            ShardedSequenceAllocator::DEFAULT_BATCH_SIZE
        );

        let other = ShardedSequenceAllocator::with_default_batch();
        assert_eq!(other.next(), 1);

        let threads = 16usize;
        let per_thread = 250usize;
        let barrier = Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let a = Arc::clone(&alloc);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut seqs = Vec::with_capacity(per_thread);
                let mut prev = 0u64;
                for _ in 0..per_thread {
                    let s = a.next();
                    assert!(
                        s > prev,
                        "sequência deve ser estritamente crescente por thread"
                    );
                    prev = s;
                    seqs.push(s);
                }
                seqs
            }));
        }

        let mut all = Vec::with_capacity(threads * per_thread);
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all.sort_unstable();
        let max_seen = *all.last().unwrap();
        all.dedup();
        assert_eq!(
            all.len(),
            threads * per_thread,
            "todas as sequências alocadas sob 16 threads devem ser globalmente únicas"
        );
        assert!(
            alloc.next_strict() > max_seen,
            "next_strict deve ser estritamente maior que qualquer lote já reservado"
        );
    }

    #[test]
    fn fast_nonce_window_rejects_zero_replays_and_expired_under_16_threads() {
        let window = Arc::new(FastNonceWindow::new());
        assert!(!window.check_and_record(0), "seq == 0 deve ser rejeitado");
        assert!(window.check_and_record(1));
        assert!(
            !window.check_and_record(1),
            "replay imediato deve ser rejeitado"
        );

        // Avança além de 1024 slots e valida rejeição de sequência expirada.
        assert!(window.check_and_record(1_100));
        assert!(window.max_seen() >= 1_100);
        assert!(
            !window.check_and_record(50),
            "sequência fora da janela de 1024 slots deve ser rejeitada"
        );
        assert!(
            window.check_and_record(200),
            "sequência inédita dentro da janela de 1024 slots deve ser aceita"
        );
        assert!(
            !window.check_and_record(200),
            "replay dentro da janela de 1024 slots deve ser rejeitado"
        );

        // Reset limpa janela para nova sessão.
        window.reset();
        assert_eq!(window.max_seen(), 0);
        assert!(window.check_and_record(1));
        window.reset();

        // Concorrência de 16 threads disputando exatamente as mesmas sequências: apenas 1 aceita cada.
        let threads = 16usize;
        let count = 512u64;
        let barrier = Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let w = Arc::clone(&window);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut accepted = 0u64;
                for seq in 1..=count {
                    if w.check_and_record(seq) {
                        accepted += 1;
                    }
                }
                accepted
            }));
        }
        let total_accepted: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(
            total_accepted, count,
            "cada sequência na janela deve ser aceita exatamente uma vez sob 16 threads"
        );
    }
}
