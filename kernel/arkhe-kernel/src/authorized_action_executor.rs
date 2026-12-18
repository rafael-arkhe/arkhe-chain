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
use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
pub use crate::kill_switch_shm::{
    kill_switch_shm_path_for_db, update_cross_process_kill_switch, KillSwitchShm,
};
#[cfg(unix)]
pub use crate::mcu_unix_transport::UnixSocketMcuServer;
pub use crate::mcu_unix_transport::{
    UnixSocketMcuTransport, MCU_GOVERNANCE_SIGNING_KEY_FILE_ENV,
    MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV, MCU_VERIFYING_KEY_FILE_ENV, MCU_VERIFYING_KEY_HEX_ENV,
};
use arkhe_core::Digest32;
#[cfg(feature = "ethercat-dispatch")]
use arkhe_ethercat_types::{
    JointCommand, JointId, NonBlockingBusMailbox, OperationMode, DOF_COUNT,
};
pub use arkhe_gate::{
    SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, SafetyRejection, WatchdogStage,
    REJECTED_AUTHORITY_VIOLATION,
};
#[cfg(any(test, feature = "test-utils"))]
use arkhe_safety_mcu::SafetyMcuController;
use arkhe_safety_mcu::{
    compute_mcu_session_receipt_mac, compute_mcu_session_request_mac, derive_mcu_session_key,
    CanFdCommandKind, CanFdIntentFrame, ClampedJointCommand, CycleOutcome, EtherCatMailboxReceipt,
    JointActuationCommand, McuCommandError, ProceedToken, DOF_COUNT as MCU_DOF_COUNT,
};
use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha512};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Separação de domínio BLAKE3 para o vínculo canônico `(proposal_hash, state_hash, nonce, context_id)`.
pub const AAE_BINDING_DOMAIN: &[u8] = b"AKG:AAE:BINDING:v1\0";

/// Separação de domínio para a assinatura Ed25519 do token de autorização.
pub const AAE_TOKEN_SIGNATURE_DOMAIN: &[u8] = b"AKG:AAE:TOKEN-ED25519:v1\0";

/// Tamanho fixo do payload assinado pelo token Ed25519 (`domínio + binding[32] + expires_at_ns[8]`).
const AAE_TOKEN_SIGNING_PAYLOAD_LEN: usize = AAE_TOKEN_SIGNATURE_DOMAIN.len() + 32 + 8;

/// Número de shards independentes na tabela concorrente de nonces em memória.
const NONCE_SHARDS: usize = 256;

/// Estado atômico espelhado do kill switch global.
const KS_DISENGAGED: u8 = 0;
const KS_ENGAGED: u8 = 1;
const KS_UNAVAILABLE: u8 = 2;

/// Códigos normativos de bloqueio retornados pelo `AuthorizedActionExecutor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockedCode {
    BlockedSafetyViolation,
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
            Self::BlockedInvalidToken => "BLOCKED_INVALID_TOKEN",
            Self::BlockedStateMutated => "BLOCKED_STATE_MUTATED",
            Self::BlockedReplayNonce => "BLOCKED_REPLAY_NONCE",
            Self::BlockedKillSwitch => "BLOCKED_KILL_SWITCH",
            Self::BlockedDependencyUnavailable => "BLOCKED_DEPENDENCY_UNAVAILABLE",
            Self::BlockedDispatchFailed => "BLOCKED_DISPATCH_FAILED",
        }
    }
}

impl fmt::Display for BlockedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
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
    pub payload: Vec<u8>,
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
    /// Nonce reservado e sincronizado antes do despacho físico; resultado externo ainda incerto.
    Uncertain = 1,
    /// Despacho confirmado com sucesso pelo atuador/barramento.
    Completed = 2,
}

impl NonceRecordState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uncertain => "UNCERTAIN",
            Self::Completed => "COMPLETED",
        }
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Uncertain),
            2 => Some(Self::Completed),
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
}

/// Registro de ação em estado `UNCERTAIN` exposto para reconciliação segura (`AAE-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncertainActionRecord {
    pub nonce: Digest32,
    pub proposal_hash: Digest32,
    pub state_hash: Digest32,
    pub context_id: Digest32,
    pub consumed_at_ns: i64,
}

/// Contrato síncrono de persistência durável de nonces com semântica `UNCERTAIN -> COMPLETED` (`AAE-2`, `AAE-3`).
pub trait DurableNonceJournal: Send + Sync {
    /// Verifica saúde do journal (fail-closed em caso de corrupção ou handle encerrado).
    fn health_check(&self) -> Result<(), (BlockedCode, String)>;

    /// Reserva e sincroniza de forma durável (`fdatasync`) o nonce em estado `UNCERTAIN`
    /// obrigatoriamente ANTES de chamar `dispatcher.dispatch`.
    fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String>;

    /// Registra de forma durável a transição `UNCERTAIN -> COMPLETED` após sucesso no despacho.
    fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String>;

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
    /// Estabelece sessão autenticada ancorada em Ed25519 para laços de 1 kHz (`Ok(None)` usa fallback completo).
    fn establish_session(
        &self,
        _frame: &CanFdIntentFrame,
        _now_ns: i64,
    ) -> Result<Option<(u64, EtherCatMailboxReceipt)>, McuTransportError> {
        Ok(None)
    }
    /// Executa ciclo rápido de 33 DOF sob sessão autenticada (`Ok(None)` usa fallback completo).
    fn execute_fast_actuation_cycle(
        &self,
        _session_id: u64,
        _seq: u64,
        _intent_digest: [u8; 32],
        _request_mac: &[u8; 32],
        _requested: &[JointActuationCommand; MCU_DOF_COUNT],
        _now_ns: i64,
    ) -> Result<Option<(CycleOutcome, [ClampedJointCommand; MCU_DOF_COUNT])>, McuTransportError>
    {
        Ok(None)
    }
    /// Variante otimizada para atualização de junta única sob sessão autenticada, evitando zerar
    /// e copiar 33 juntas quando apenas uma junta é comandada (`Ok(None)` usa fallback completo).
    fn execute_fast_single_joint_cycle(
        &self,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        joint_cmd: JointActuationCommand,
        now_ns: i64,
    ) -> Result<Option<(CycleOutcome, ClampedJointCommand)>, McuTransportError> {
        let joint_idx = joint_cmd.joint_index as usize;
        if joint_idx >= MCU_DOF_COUNT {
            return Ok(None);
        }
        let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
        requested[joint_idx] = joint_cmd;
        Ok(self
            .execute_fast_actuation_cycle(
                session_id,
                seq,
                intent_digest,
                request_mac,
                &requested,
                now_ns,
            )?
            .map(|(outcome, clamped)| (outcome, clamped[joint_idx])))
    }
    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        now_ns: i64,
    ) -> Result<(CycleOutcome, [ClampedJointCommand; MCU_DOF_COUNT]), McuTransportError>;
}

#[cfg(any(test, feature = "test-utils"))]
struct LoopbackMcuState {
    mcu: SafetyMcuController,
    last_now_ns: i64,
}

/// Wrapper alinhado em linha de cache de 64 bytes para eliminar false sharing entre contadores
/// atômicos quentes e campos somente-leitura sob 16 threads concorrentes (100% Rust seguro).
#[repr(align(64))]
struct CachePadded<T>(T);

/// Janela deslizante lock-free de 128 slots para detecção de replay na via rápida do transporte loopback.
#[cfg(any(test, feature = "test-utils"))]
struct AtomicSlidingNonceWindow {
    max_seq: CachePadded<AtomicU64>,
    ring: [AtomicU64; 128],
}

#[cfg(any(test, feature = "test-utils"))]
impl AtomicSlidingNonceWindow {
    fn new() -> Self {
        Self {
            max_seq: CachePadded(AtomicU64::new(0)),
            ring: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline(always)]
    fn slot_index(seq: u64) -> usize {
        // Bijeção em Z/128Z (gcd(9, 128) = 1) que espalha sequências consecutivas em linhas de cache distintas.
        ((seq as usize).wrapping_mul(9)) & 127
    }

    fn reset(&self, seed_seq: u64) {
        self.max_seq.0.store(seed_seq, Ordering::Release);
        for slot in &self.ring {
            slot.store(0, Ordering::Release);
        }
        if seed_seq > 0 {
            self.ring[Self::slot_index(seed_seq)].store(seed_seq, Ordering::Release);
        }
    }

    #[inline]
    fn check_and_record(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        let cur_max = self.max_seq.0.fetch_max(seq, Ordering::AcqRel).max(seq);
        if cur_max.saturating_sub(seq) >= MCU_SLIDING_NONCE_WINDOW {
            return false;
        }
        let prev = self.ring[Self::slot_index(seq)].fetch_max(seq, Ordering::AcqRel);
        prev < seq
    }
}

/// Transporte determinístico em loopback acoplado a uma instância isolada de [`SafetyMcuController`].
///
/// Restrito exclusivamente a `#[cfg(any(test, feature = "test-utils"))]` para impedir
/// execução in-process da MCU e chaves fixas em builds de produção (`CG-7`).
#[cfg(any(test, feature = "test-utils"))]
pub struct LoopbackMcuTransport {
    state: Mutex<LoopbackMcuState>,
    joint_limits: [SafetyLimits; MCU_DOF_COUNT],
    governance_verifying_key: VerifyingKey,
    mcu_verifying_key: VerifyingKey,
    connected: AtomicBool,
    force_timeout: AtomicBool,
    corrupt_receipt_signature: AtomicBool,
    uptime_ms_cached: AtomicU64,
    last_now_ns_cached: std::sync::atomic::AtomicI64,
    stage_cached: AtomicU8,
    estop_tripped: AtomicBool,
    contactor_energized: AtomicBool,
    fast_session_epoch: AtomicU64,
    fast_session_id: AtomicU64,
    fast_session_key: [AtomicU64; 4],
    fast_nonce_window: AtomicSlidingNonceWindow,
    fast_cycle_seq: CachePadded<AtomicU64>,
    fast_clamp_activations: CachePadded<AtomicU64>,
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
        let mcu_verifying_key = mcu_signing_key.verifying_key();
        let mcu = SafetyMcuController::new_stm32h7(
            joint_limits,
            mcu_signing_key,
            governance_verifying_key,
        );
        let contactor = mcu.is_contactor_energized();
        let stage = mcu.stage() as u8;
        Self {
            state: Mutex::new(LoopbackMcuState {
                mcu,
                last_now_ns: initial_now_ns,
            }),
            joint_limits,
            governance_verifying_key,
            mcu_verifying_key,
            connected: AtomicBool::new(true),
            force_timeout: AtomicBool::new(false),
            corrupt_receipt_signature: AtomicBool::new(false),
            uptime_ms_cached: AtomicU64::new(0),
            last_now_ns_cached: std::sync::atomic::AtomicI64::new(initial_now_ns),
            stage_cached: AtomicU8::new(stage),
            estop_tripped: AtomicBool::new(false),
            contactor_energized: AtomicBool::new(contactor),
            fast_session_epoch: AtomicU64::new(0),
            fast_session_id: AtomicU64::new(0),
            fast_session_key: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            fast_nonce_window: AtomicSlidingNonceWindow::new(),
            fast_cycle_seq: CachePadded(AtomicU64::new(0)),
            fast_clamp_activations: CachePadded(AtomicU64::new(0)),
        }
    }

    fn sync_cached_flags(&self, guard: &LoopbackMcuState) {
        let stage = guard.mcu.stage();
        let energized = guard.mcu.is_contactor_energized();
        self.uptime_ms_cached
            .store(guard.mcu.uptime_ms(), Ordering::Release);
        self.last_now_ns_cached
            .store(guard.last_now_ns, Ordering::Release);
        self.stage_cached.store(stage as u8, Ordering::Release);
        self.contactor_energized.store(energized, Ordering::Release);
        if stage == WatchdogStage::DeEnergized || !energized {
            self.store_fast_session_locked(None);
        }
    }

    #[inline]
    fn load_fast_session(&self) -> Option<ClientAuthSession> {
        loop {
            let e1 = self.fast_session_epoch.load(Ordering::Acquire);
            if e1 == 0 {
                return None;
            }
            if (e1 & 1) == 1 {
                std::hint::spin_loop();
                continue;
            }
            let session_id = self.fast_session_id.load(Ordering::Relaxed);
            let mut session_key = [0u8; 32];
            for (idx, word) in self.fast_session_key.iter().enumerate() {
                let bytes = word.load(Ordering::Relaxed).to_le_bytes();
                session_key[idx * 8..(idx + 1) * 8].copy_from_slice(&bytes);
            }
            fence(Ordering::Acquire);
            let e2 = self.fast_session_epoch.load(Ordering::Acquire);
            if e1 == e2 {
                return Some(ClientAuthSession {
                    session_id,
                    session_key,
                });
            }
        }
    }

    fn store_fast_session_locked(&self, session: Option<ClientAuthSession>) {
        let cur = self.fast_session_epoch.load(Ordering::Relaxed);
        let odd = if cur == 0 { 1 } else { cur.wrapping_add(1) | 1 };
        self.fast_session_epoch.store(odd, Ordering::Release);
        fence(Ordering::Release);
        match session {
            Some(active) => {
                self.fast_session_id
                    .store(active.session_id, Ordering::Relaxed);
                for (idx, word) in self.fast_session_key.iter().enumerate() {
                    let chunk: [u8; 8] = active.session_key[idx * 8..(idx + 1) * 8]
                        .try_into()
                        .expect("fatia de 8 bytes da chave de sessão loopback MCU");
                    word.store(u64::from_le_bytes(chunk), Ordering::Relaxed);
                }
                fence(Ordering::Release);
                let next_even = odd.wrapping_add(1);
                self.fast_session_epoch.store(
                    if next_even == 0 { 2 } else { next_even },
                    Ordering::Release,
                );
            }
            None => {
                self.fast_session_id.store(0, Ordering::Relaxed);
                for word in &self.fast_session_key {
                    word.store(0, Ordering::Relaxed);
                }
                fence(Ordering::Release);
                self.fast_session_epoch.store(0, Ordering::Release);
            }
        }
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
        if let Ok(mut guard) = self.state.lock() {
            self.estop_tripped.store(true, Ordering::Release);
            self.store_fast_session_locked(None);
            guard.mcu.on_hardware_estop_trip();
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_cached_flags(&guard);
        }
    }

    /// Rearma o E-stop físico via chave física externa de operador.
    pub fn physical_key_reset_estop(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.mcu.physical_key_reset_estop();
            drain_mcu_audit_ring(&mut guard.mcu);
            self.estop_tripped.store(false, Ordering::Release);
            self.sync_cached_flags(&guard);
        }
    }

    /// Avança manualmente o temporizador de hardware `TIM2` do MCU em `ticks_ms` ms.
    pub fn advance_hardware_timer_ms(&self, ticks_ms: u64) -> WatchdogStage {
        if let Ok(mut guard) = self.state.lock() {
            let stage = guard.mcu.advance_hardware_timer_ms(ticks_ms);
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_cached_flags(&guard);
            stage
        } else {
            WatchdogStage::DeEnergized
        }
    }

    /// Observa o estado físico do contator de potência do MCU.
    pub fn is_contactor_energized(&self) -> bool {
        self.contactor_energized.load(Ordering::Acquire)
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

    fn sync_clock_locked(&self, guard: &mut LoopbackMcuState, now_ns: i64) {
        let delta_ms = elapsed_since_heartbeat_ms(now_ns, guard.last_now_ns);
        if delta_ms > 0 {
            let bounded_ticks = delta_ms.min(2_005);
            guard.mcu.advance_hardware_timer_ms(bounded_ticks);
            guard.last_now_ns = now_ns;
            drain_mcu_audit_ring(&mut guard.mcu);
            self.sync_cached_flags(guard);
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
        Ok(self.joint_limits)
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, McuTransportError> {
        self.check_link()?;
        self.state
            .lock()
            .map(|guard| guard.mcu.stage())
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))
    }

    fn authority_violations(&self) -> Result<u64, McuTransportError> {
        self.check_link()?;
        self.state
            .lock()
            .map(|guard| guard.mcu.authority_violations())
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))
    }

    fn clamp_activations(&self) -> Result<u64, McuTransportError> {
        self.check_link()?;
        let base = self
            .state
            .lock()
            .map(|guard| guard.mcu.clamp_activations())
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))?;
        Ok(base.saturating_add(self.fast_clamp_activations.0.load(Ordering::Acquire)))
    }

    fn mcu_verifying_key(&self) -> Result<VerifyingKey, McuTransportError> {
        self.check_link()?;
        Ok(self.mcu_verifying_key)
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
        let mut guard = self
            .state
            .lock()
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))?;
        self.sync_clock_locked(&mut guard, now_ns);
        let res = guard
            .mcu
            .handle_can_fd_frame(frame)
            .map_err(McuTransportError::McuRejected);
        drain_mcu_audit_ring(&mut guard.mcu);
        self.sync_cached_flags(&guard);
        res
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, McuTransportError> {
        self.check_link()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))?;
        self.sync_clock_locked(&mut guard, now_ns);
        self.sync_cached_flags(&guard);
        Ok(guard.mcu.stage())
    }

    fn establish_session(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<Option<(u64, EtherCatMailboxReceipt)>, McuTransportError> {
        self.check_link()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))?;
        self.sync_clock_locked(&mut guard, now_ns);
        let (session_id, mut receipt) = guard
            .mcu
            .establish_authenticated_session(frame)
            .map_err(McuTransportError::McuRejected)?;
        drain_mcu_audit_ring(&mut guard.mcu);
        let session_key = derive_mcu_session_key(
            &self.governance_verifying_key,
            &self.mcu_verifying_key,
            frame.intent_digest,
            session_id,
        );
        self.fast_nonce_window.reset(frame.sequence);
        self.fast_cycle_seq
            .0
            .fetch_max(receipt.cycle_seq, Ordering::AcqRel);
        self.store_fast_session_locked(Some(ClientAuthSession {
            session_id,
            session_key,
        }));
        self.sync_cached_flags(&guard);
        if self.corrupt_receipt_signature.load(Ordering::Acquire) {
            receipt.mcu_signature[0] ^= 0xFF;
        }
        Ok(Some((session_id, receipt)))
    }

    fn execute_fast_actuation_cycle(
        &self,
        session_id: u64,
        sequence: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        now_ns: i64,
    ) -> Result<Option<(CycleOutcome, [ClampedJointCommand; MCU_DOF_COUNT])>, McuTransportError>
    {
        self.check_link()?;

        // Via rápida lock-free quando relógio não avançou em ms, E-stop livre, contator energizado
        // e sessão autenticada ativa (elimina comboio de mutex sob 16 threads mantendo CG-7).
        if !self.estop_tripped.load(Ordering::Acquire)
            && self.contactor_energized.load(Ordering::Acquire)
            && self.stage_cached.load(Ordering::Acquire) == (WatchdogStage::Nominal as u8)
            && elapsed_since_heartbeat_ms(now_ns, self.last_now_ns_cached.load(Ordering::Acquire))
                == 0
        {
            if let Some(active) = self.load_fast_session() {
                if active.session_id == session_id {
                    let expected_mac = compute_mcu_session_request_mac(
                        &active.session_key,
                        session_id,
                        sequence,
                        &intent_digest,
                    );
                    if !ct_eq_32(&expected_mac, request_mac)
                        || !self.fast_nonce_window.check_and_record(sequence)
                    {
                        return Err(McuTransportError::McuRejected(
                            McuCommandError::InvalidProceedToken,
                        ));
                    }

                    let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
                    let mut clamped_joints_count = 0usize;
                    for idx in 0..MCU_DOF_COUNT {
                        let req = requested[idx];
                        let lim = self.joint_limits[idx];
                        if req.torque_nm == 0.0
                            && req.velocity_radps == 0.0
                            && req.position_rad == 0.0
                            && lim.min_position_rad() <= 0.0
                            && lim.max_position_rad() >= 0.0
                        {
                            clamped_out[idx].joint_index = idx as u8;
                            continue;
                        }
                        if !req.torque_nm.is_finite()
                            || !req.velocity_radps.is_finite()
                            || !req.position_rad.is_finite()
                        {
                            return Err(McuTransportError::McuRejected(
                                McuCommandError::NonFiniteCommand,
                            ));
                        }
                        let t = req
                            .torque_nm
                            .clamp(-lim.max_torque_nm(), lim.max_torque_nm());
                        let v = req
                            .velocity_radps
                            .clamp(-lim.max_velocity_radps(), lim.max_velocity_radps());
                        let p = req
                            .position_rad
                            .clamp(lim.min_position_rad(), lim.max_position_rad());
                        let was_clamped =
                            t != req.torque_nm || v != req.velocity_radps || p != req.position_rad;
                        if was_clamped {
                            clamped_joints_count += 1;
                        }
                        clamped_out[idx] = ClampedJointCommand {
                            joint_index: idx as u8,
                            torque_nm: t,
                            velocity_radps: v,
                            position_rad: p,
                            was_clamped,
                            stage: WatchdogStage::Nominal,
                        };
                    }

                    if clamped_joints_count > 0 {
                        self.fast_clamp_activations
                            .0
                            .fetch_add(clamped_joints_count as u64, Ordering::Relaxed);
                    }
                    let cycle_seq = self.fast_cycle_seq.0.fetch_add(1, Ordering::Relaxed) + 1;
                    let mcu_uptime_ms = self.uptime_ms_cached.load(Ordering::Acquire);
                    let mut receipt = EtherCatMailboxReceipt {
                        cycle_seq,
                        mcu_uptime_ms,
                        intent_digest,
                        stage: WatchdogStage::Nominal,
                        estop_tripped: false,
                        contactor_energized: true,
                        clamped_joints_count: clamped_joints_count.min(u8::MAX as usize) as u8,
                        actuation_permitted: true,
                        mcu_signature: [0u8; 64],
                    };
                    receipt.mcu_signature =
                        compute_mcu_session_receipt_mac(&active.session_key, session_id, &receipt);
                    if self.corrupt_receipt_signature.load(Ordering::Acquire) {
                        receipt.mcu_signature[0] ^= 0xFF;
                    }
                    return Ok(Some((
                        CycleOutcome {
                            cycle_seq,
                            mcu_uptime_ms,
                            stage: WatchdogStage::Nominal,
                            contactor_energized: true,
                            clamped_joints_count,
                            actuation_permitted: true,
                            receipt,
                        },
                        clamped_out,
                    )));
                }
            }
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))?;
        self.sync_clock_locked(&mut guard, now_ns);
        let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
        let mut outcome = guard
            .mcu
            .execute_33dof_fast_cycle(
                session_id,
                sequence,
                intent_digest,
                request_mac,
                requested,
                &mut clamped_out,
            )
            .map_err(McuTransportError::McuRejected)?;
        drain_mcu_audit_ring(&mut guard.mcu);
        self.sync_cached_flags(&guard);
        if self.corrupt_receipt_signature.load(Ordering::Acquire) {
            outcome.receipt.mcu_signature[0] ^= 0xFF;
        }
        Ok(Some((outcome, clamped_out)))
    }

    fn execute_fast_single_joint_cycle(
        &self,
        session_id: u64,
        sequence: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        joint_cmd: JointActuationCommand,
        now_ns: i64,
    ) -> Result<Option<(CycleOutcome, ClampedJointCommand)>, McuTransportError> {
        self.check_link()?;
        let joint_idx = joint_cmd.joint_index as usize;
        if joint_idx >= MCU_DOF_COUNT {
            return Ok(None);
        }

        if !self.estop_tripped.load(Ordering::Acquire)
            && self.contactor_energized.load(Ordering::Acquire)
            && self.stage_cached.load(Ordering::Acquire) == (WatchdogStage::Nominal as u8)
            && elapsed_since_heartbeat_ms(now_ns, self.last_now_ns_cached.load(Ordering::Acquire))
                == 0
        {
            if let Some(active) = self.load_fast_session() {
                if active.session_id == session_id {
                    let expected_mac = compute_mcu_session_request_mac(
                        &active.session_key,
                        session_id,
                        sequence,
                        &intent_digest,
                    );
                    if !ct_eq_32(&expected_mac, request_mac)
                        || !self.fast_nonce_window.check_and_record(sequence)
                    {
                        return Err(McuTransportError::McuRejected(
                            McuCommandError::InvalidProceedToken,
                        ));
                    }

                    if !joint_cmd.torque_nm.is_finite()
                        || !joint_cmd.velocity_radps.is_finite()
                        || !joint_cmd.position_rad.is_finite()
                    {
                        return Err(McuTransportError::McuRejected(
                            McuCommandError::NonFiniteCommand,
                        ));
                    }

                    let lim = self.joint_limits[joint_idx];
                    let t = joint_cmd
                        .torque_nm
                        .clamp(-lim.max_torque_nm(), lim.max_torque_nm());
                    let v = joint_cmd
                        .velocity_radps
                        .clamp(-lim.max_velocity_radps(), lim.max_velocity_radps());
                    let p = joint_cmd
                        .position_rad
                        .clamp(lim.min_position_rad(), lim.max_position_rad());
                    let was_clamped = t != joint_cmd.torque_nm
                        || v != joint_cmd.velocity_radps
                        || p != joint_cmd.position_rad;
                    let clamped_joints_count = usize::from(was_clamped);
                    if was_clamped {
                        self.fast_clamp_activations
                            .0
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let clamped_joint = ClampedJointCommand {
                        joint_index: joint_cmd.joint_index,
                        torque_nm: t,
                        velocity_radps: v,
                        position_rad: p,
                        was_clamped,
                        stage: WatchdogStage::Nominal,
                    };

                    let cycle_seq = self.fast_cycle_seq.0.fetch_add(1, Ordering::Relaxed) + 1;
                    let mcu_uptime_ms = self.uptime_ms_cached.load(Ordering::Acquire);
                    let mut receipt = EtherCatMailboxReceipt {
                        cycle_seq,
                        mcu_uptime_ms,
                        intent_digest,
                        stage: WatchdogStage::Nominal,
                        estop_tripped: false,
                        contactor_energized: true,
                        clamped_joints_count: clamped_joints_count as u8,
                        actuation_permitted: true,
                        mcu_signature: [0u8; 64],
                    };
                    receipt.mcu_signature =
                        compute_mcu_session_receipt_mac(&active.session_key, session_id, &receipt);
                    if self.corrupt_receipt_signature.load(Ordering::Acquire) {
                        receipt.mcu_signature[0] ^= 0xFF;
                    }
                    return Ok(Some((
                        CycleOutcome {
                            cycle_seq,
                            mcu_uptime_ms,
                            stage: WatchdogStage::Nominal,
                            contactor_energized: true,
                            clamped_joints_count,
                            actuation_permitted: true,
                            receipt,
                        },
                        clamped_joint,
                    )));
                }
            }
        }

        let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
        requested[joint_idx] = joint_cmd;
        Ok(self
            .execute_fast_actuation_cycle(
                session_id,
                sequence,
                intent_digest,
                request_mac,
                &requested,
                now_ns,
            )?
            .map(|(outcome, clamped)| (outcome, clamped[joint_idx])))
    }

    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        now_ns: i64,
    ) -> Result<(CycleOutcome, [ClampedJointCommand; MCU_DOF_COUNT]), McuTransportError> {
        self.check_link()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| McuTransportError::BusError("lock do transporte MCU envenenado".into()))?;
        self.sync_clock_locked(&mut guard, now_ns);
        let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
        let mut outcome = guard
            .mcu
            .execute_33dof_cycle(Some(frame), requested, &mut clamped_out)
            .map_err(McuTransportError::McuRejected)?;
        drain_mcu_audit_ring(&mut guard.mcu);
        self.sync_cached_flags(&guard);
        if self.corrupt_receipt_signature.load(Ordering::Acquire) {
            outcome.receipt.mcu_signature[0] ^= 0xFF;
        }
        Ok((outcome, clamped_out))
    }
}

#[derive(Debug, Clone, Copy)]
struct ClientAuthSession {
    session_id: u64,
    session_key: [u8; 32],
}

/// Janela deslizante da MCU (`arkhe-safety-core::SlidingNonceWindow::WINDOW_SIZE`).
const MCU_SLIDING_NONCE_WINDOW: u64 = 128;

/// Cliente de produção da `SafetyPlane` sobre o protocolo binário de `arkhe-safety-mcu`
/// (`CanFdIntentFrame`, `ProceedToken` e `EtherCatMailboxReceipt`) atendendo `CG-7`.
///
/// Mantém leitura lock-free da sessão autenticada (seqlock em Rust seguro sem `unsafe`)
/// para eliminar serialização global no caminho quente de `enforce()`, reservando
/// `session_init_lock` exclusivamente para handshake inicial e renovação fail-closed.
pub struct McuSafetyPlaneClient<T: McuTransport = UnixSocketMcuTransport> {
    transport: Arc<T>,
    governance_signing_key: SigningKey,
    mcu_verifying_key: VerifyingKey,
    policy_digest: [u8; 32],
    sequence: CachePadded<AtomicU64>,
    /// Época do seqlock de sessão (par = estável, ímpar = atualização em curso, 0 = sem sessão).
    session_epoch: CachePadded<AtomicU64>,
    session_id: AtomicU64,
    session_key: [AtomicU64; 4],
    session_init_lock: Mutex<()>,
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
            sequence: CachePadded(AtomicU64::new(0)),
            session_epoch: CachePadded(AtomicU64::new(0)),
            session_id: AtomicU64::new(0),
            session_key: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            session_init_lock: Mutex::new(()),
            token_ttl_ms: token_ttl_ms.max(100),
        }
    }

    #[inline]
    fn load_session(&self) -> Option<ClientAuthSession> {
        loop {
            let e1 = self.session_epoch.0.load(Ordering::Acquire);
            if e1 == 0 {
                return None;
            }
            if (e1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let sid = self.session_id.load(Ordering::Relaxed);
            let mut key = [0u8; 32];
            for (idx, word) in self.session_key.iter().enumerate() {
                key[idx * 8..(idx + 1) * 8]
                    .copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
            fence(Ordering::Acquire);
            let e2 = self.session_epoch.0.load(Ordering::Relaxed);
            if e1 == e2 {
                return if sid == 0 {
                    None
                } else {
                    Some(ClientAuthSession {
                        session_id: sid,
                        session_key: key,
                    })
                };
            }
            std::hint::spin_loop();
        }
    }

    fn store_session_locked(&self, session: Option<ClientAuthSession>) {
        let cur = self.session_epoch.0.load(Ordering::Relaxed);
        let odd = if cur == 0 { 1 } else { cur.wrapping_add(1) | 1 };
        self.session_epoch.0.store(odd, Ordering::Release);
        fence(Ordering::Release);
        match session {
            Some(active) => {
                self.session_id.store(active.session_id, Ordering::Relaxed);
                for (idx, word) in self.session_key.iter().enumerate() {
                    let chunk: [u8; 8] = active.session_key[idx * 8..(idx + 1) * 8]
                        .try_into()
                        .expect("fatia de 8 bytes da chave de sessão MCU");
                    word.store(u64::from_le_bytes(chunk), Ordering::Relaxed);
                }
                fence(Ordering::Release);
                let next_even = odd.wrapping_add(1);
                self.session_epoch.0.store(
                    if next_even == 0 { 2 } else { next_even },
                    Ordering::Release,
                );
            }
            None => {
                self.session_id.store(0, Ordering::Relaxed);
                for word in &self.session_key {
                    word.store(0, Ordering::Relaxed);
                }
                fence(Ordering::Release);
                self.session_epoch.0.store(0, Ordering::Release);
            }
        }
    }

    fn establish_session_locked(
        &self,
        intent_digest: [u8; 32],
        now_ns: i64,
    ) -> Result<Option<ClientAuthSession>, (BlockedCode, String)> {
        let seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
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
        let Some((session_id, receipt)) = self
            .transport
            .establish_session(&frame, now_ns)
            .map_err(Self::map_transport_err)?
        else {
            self.store_session_locked(None);
            return Ok(None);
        };
        verify_mcu_receipt(&receipt, &self.mcu_verifying_key, &intent_digest)?;
        let session_key = derive_mcu_session_key(
            &self.governance_signing_key.verifying_key(),
            &self.mcu_verifying_key,
            intent_digest,
            session_id,
        );
        let established = ClientAuthSession {
            session_id,
            session_key,
        };
        self.store_session_locked(Some(established));
        Ok(Some(established))
    }

    fn ensure_authenticated_session(
        &self,
        intent_digest: [u8; 32],
        now_ns: i64,
    ) -> Result<Option<ClientAuthSession>, (BlockedCode, String)> {
        if let Some(active) = self.load_session() {
            return Ok(Some(active));
        }
        let _init_guard = self.session_init_lock.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock de sessão autenticada MCU envenenado".into(),
            )
        })?;
        if let Some(active) = self.load_session() {
            return Ok(Some(active));
        }
        self.establish_session_locked(intent_digest, now_ns)
    }

    fn invalidate_session_if_matching(&self, expected_session_id: u64) {
        if let Ok(_init_guard) = self.session_init_lock.lock() {
            if let Some(active) = self.load_session() {
                if active.session_id == expected_session_id {
                    self.store_session_locked(None);
                }
            }
        }
    }

    fn renew_session_if_matching(
        &self,
        failed_session_id: u64,
        intent_digest: [u8; 32],
        now_ns: i64,
    ) -> Result<Option<ClientAuthSession>, (BlockedCode, String)> {
        let _init_guard = self.session_init_lock.lock().map_err(|_| {
            (
                BlockedCode::BlockedDependencyUnavailable,
                "lock de sessão autenticada MCU envenenado".into(),
            )
        })?;
        if let Some(active) = self.load_session() {
            if active.session_id != failed_session_id {
                return Ok(Some(active));
            }
            self.store_session_locked(None);
        }
        self.establish_session_locked(intent_digest, now_ns)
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
        let seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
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
        let seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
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
                torque_nm,
                velocity_radps,
                position_rad,
            } => {
                let proposal = ActionProposal {
                    actuator_id: "control_channel".into(),
                    joint_index: 0,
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

        let intent_digest = proposal.proposal_hash.0;
        let joint_cmd = JointActuationCommand {
            joint_index: proposal.joint_index,
            torque_nm: proposal.requested_torque_nm,
            velocity_radps: proposal.requested_velocity_radps,
            position_rad: proposal.requested_position_rad,
        };

        let (outcome, clamped_joint, used_session) = {
            let mut session_opt = self.ensure_authenticated_session(intent_digest, now_ns)?;
            let mut fast_result: Option<(CycleOutcome, ClampedJointCommand)> = None;

            if let Some(active) = session_opt {
                let seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
                let req_mac = compute_mcu_session_request_mac(
                    &active.session_key,
                    active.session_id,
                    seq,
                    &intent_digest,
                );
                match self.transport.execute_fast_single_joint_cycle(
                    active.session_id,
                    seq,
                    intent_digest,
                    &req_mac,
                    joint_cmd,
                    now_ns,
                ) {
                    Ok(Some(res)) => fast_result = Some(res),
                    Ok(None) => {
                        self.invalidate_session_if_matching(active.session_id);
                        session_opt = None;
                    }
                    Err(McuTransportError::McuRejected(McuCommandError::InvalidProceedToken)) => {
                        // Se preempção de SO deslocou `seq` fora de `SlidingNonceWindow`, retenta uma vez
                        // na mesma sessão antes de refazer o handshake Ed25519.
                        let mut needs_renewal = true;
                        if self.sequence.0.load(Ordering::Relaxed).saturating_sub(seq)
                            >= MCU_SLIDING_NONCE_WINDOW
                        {
                            let fresh_seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
                            let fresh_mac = compute_mcu_session_request_mac(
                                &active.session_key,
                                active.session_id,
                                fresh_seq,
                                &intent_digest,
                            );
                            match self.transport.execute_fast_single_joint_cycle(
                                active.session_id,
                                fresh_seq,
                                intent_digest,
                                &fresh_mac,
                                joint_cmd,
                                now_ns,
                            ) {
                                Ok(Some(res)) => {
                                    fast_result = Some(res);
                                    needs_renewal = false;
                                }
                                Ok(None) => {
                                    self.invalidate_session_if_matching(active.session_id);
                                    session_opt = None;
                                    needs_renewal = false;
                                }
                                Err(McuTransportError::McuRejected(
                                    McuCommandError::InvalidProceedToken,
                                )) => {}
                                Err(err) => {
                                    self.invalidate_session_if_matching(active.session_id);
                                    return Err(Self::map_transport_err(err));
                                }
                            }
                        }

                        if needs_renewal {
                            // A MCU pode ter invalidado a sessão após reset físico; refaz handshake Ed25519 uma vez.
                            session_opt = self.renew_session_if_matching(
                                active.session_id,
                                intent_digest,
                                now_ns,
                            )?;
                            if let Some(renewed) = session_opt {
                                let retry_seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
                                let retry_mac = compute_mcu_session_request_mac(
                                    &renewed.session_key,
                                    renewed.session_id,
                                    retry_seq,
                                    &intent_digest,
                                );
                                fast_result = self
                                    .transport
                                    .execute_fast_single_joint_cycle(
                                        renewed.session_id,
                                        retry_seq,
                                        intent_digest,
                                        &retry_mac,
                                        joint_cmd,
                                        now_ns,
                                    )
                                    .map_err(Self::map_transport_err)?;
                            }
                        }
                    }
                    Err(err) => {
                        self.invalidate_session_if_matching(active.session_id);
                        return Err(Self::map_transport_err(err));
                    }
                }
            }

            if let Some((outcome, clamped_joint)) = fast_result {
                (outcome, clamped_joint, session_opt)
            } else {
                let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
                requested[joint_idx] = joint_cmd;
                let seq = self.sequence.0.fetch_add(1, Ordering::Relaxed) + 1;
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
                let (outcome, clamped_joints) = self
                    .transport
                    .execute_actuation_cycle(&frame, &requested, now_ns)
                    .map_err(Self::map_transport_err)?;
                (outcome, clamped_joints[joint_idx], None)
            }
        };

        if let Some(active) = used_session {
            verify_mcu_session_receipt(
                &outcome.receipt,
                &active.session_key,
                active.session_id,
                &intent_digest,
            )?;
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
    session_key: &[u8; 32],
    session_id: u64,
    expected_intent_digest: &[u8; 32],
) -> Result<(), (BlockedCode, String)> {
    let expected = compute_mcu_session_receipt_mac(session_key, session_id, receipt);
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
const JOURNAL_HEADER_BYTES: usize = 64;
/// Magic de cada registro append-only do journal.
const JOURNAL_ENTRY_MAGIC: &[u8; 4] = b"AAER";
/// Tamanho fixo de cada registro do journal em bytes.
const JOURNAL_ENTRY_BYTES: usize = 160;
/// Capacidade inicial pré-alocada de registros no arquivo binário.
const DEFAULT_JOURNAL_CAPACITY_ENTRIES: u64 = 32_768;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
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
        table[i] = crc;
        i += 1;
    }
    table
};

/// Calcula CRC32C (Castagnoli) em Rust puro sem `unsafe`.
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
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
    buf[7] = 0;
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
    })
}

#[cfg(unix)]
fn write_exact_at(file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn write_exact_at(mut file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)
}

#[cfg(not(unix))]
fn read_exact_at(mut file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

/// Hasher O(1) para digests criptográficos de 32 bytes (nonces autenticados por Ed25519),
/// eliminando o custo de SipHash-1-3 nos shards em memória.
#[derive(Default)]
struct Digest32Hasher(u64);

impl std::hash::Hasher for Digest32Hasher {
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
                acc = acc.wrapping_mul(0x100).wrapping_add(b as u64);
            }
            self.0 = acc;
        }
    }
}

type Digest32BuildHasher = std::hash::BuildHasherDefault<Digest32Hasher>;

/// Número de shards independentes no índice em memória do `MmapNonceJournal`.
const JOURNAL_ENTRY_SHARDS: usize = 256;

struct JournalShard {
    entries: HashMap<[u8; 32], DurableNonceEntry, Digest32BuildHasher>,
    pending_completed: Vec<DurableNonceEntry>,
}

/// Journal binário append-only pré-alocado com CRC32C e escrita paralela lock-free
/// (`pwrite` em offsets disjuntos + `fdatasync` síncrono pré-despacho preservando `AAE-2` e `AAE-3`).
pub struct MmapNonceJournal {
    path: PathBuf,
    file: File,
    capacity_entries: AtomicU64,
    healthy: AtomicBool,
    next_sequence: CachePadded<AtomicU64>,
    grow_lock: Mutex<()>,
    entry_shards: [Mutex<JournalShard>; JOURNAL_ENTRY_SHARDS],
    last_error: Mutex<Option<String>>,
}

impl MmapNonceJournal {
    /// Abre ou inicializa o journal binário pré-alocado, validando todos os checksums CRC32C fail-closed.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        Self::open_with_capacity(path, DEFAULT_JOURNAL_CAPACITY_ENTRIES)
    }

    pub fn open_with_capacity(
        path: impl Into<PathBuf>,
        initial_capacity: u64,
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

        let meta_len = file
            .metadata()
            .map_err(|e| format!("falha ao inspecionar metadados do journal mmap: {e}"))?
            .len();

        let entry_shards: [Mutex<JournalShard>; JOURNAL_ENTRY_SHARDS] = std::array::from_fn(|_| {
            Mutex::new(JournalShard {
                entries: HashMap::with_capacity_and_hasher(64, Digest32BuildHasher::default()),
                pending_completed: Vec::with_capacity(64),
            })
        });

        let (capacity_entries, next_sequence) = if meta_len == 0 {
            let total_bytes =
                (JOURNAL_HEADER_BYTES as u64) + capacity * (JOURNAL_ENTRY_BYTES as u64);
            file.set_len(total_bytes)
                .map_err(|e| format!("falha ao pré-alocar journal mmap: {e}"))?;
            let header = encode_journal_header(capacity);
            write_exact_at(&file, &header, 0)
                .map_err(|e| format!("falha ao gravar cabeçalho do journal mmap: {e}"))?;
            file.sync_data()
                .map_err(|e| format!("falha no fdatasync inicial do journal mmap: {e}"))?;
            (capacity, 0u64)
        } else {
            if meta_len < JOURNAL_HEADER_BYTES as u64 {
                return Err("journal mmap truncado abaixo do tamanho do cabeçalho".into());
            }
            let mut header_buf = [0u8; JOURNAL_HEADER_BYTES];
            read_exact_at(&file, &mut header_buf, 0)
                .map_err(|e| format!("falha ao ler cabeçalho do journal mmap: {e}"))?;
            let cap = decode_journal_header(&header_buf)?;
            let expected_min = (JOURNAL_HEADER_BYTES as u64) + cap * (JOURNAL_ENTRY_BYTES as u64);
            if meta_len < expected_min {
                return Err(format!(
                    "journal mmap truncado: tamanho {meta_len} menor que o esperado {expected_min}"
                ));
            }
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
                let shard_idx = (decoded.nonce.0[0] as usize) & (JOURNAL_ENTRY_SHARDS - 1);
                if let Ok(mut shard) = entry_shards[shard_idx].lock() {
                    shard.entries.insert(decoded.nonce.0, decoded);
                }
                seq += 1;
            }
            (cap, seq)
        };

        Ok(Self {
            path,
            file,
            capacity_entries: AtomicU64::new(capacity_entries),
            healthy: AtomicBool::new(true),
            next_sequence: CachePadded(AtomicU64::new(next_sequence)),
            grow_lock: Mutex::new(()),
            entry_shards,
            last_error: Mutex::new(None),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_last_error(&self) -> String {
        self.last_error
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .unwrap_or_else(|| "journal mmap indisponível".to_owned())
    }

    fn record_error(&self, err: &str) {
        if let Ok(mut guard) = self.last_error.lock() {
            if guard.is_none() {
                *guard = Some(err.to_owned());
            }
        }
        self.healthy.store(false, Ordering::Release);
    }

    fn ensure_capacity_for(&self, needed_end: u64) -> Result<(), String> {
        if needed_end <= self.capacity_entries.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.grow_lock.lock().map_err(|_| {
            let err = "lock de expansão do journal mmap envenenado".to_owned();
            self.record_error(&err);
            err
        })?;
        let current_cap = self.capacity_entries.load(Ordering::Acquire);
        if needed_end <= current_cap {
            return Ok(());
        }
        let mut new_cap = current_cap;
        while new_cap < needed_end {
            new_cap = new_cap.saturating_add(16_384);
        }
        let new_len = (JOURNAL_HEADER_BYTES as u64) + new_cap * (JOURNAL_ENTRY_BYTES as u64);
        self.file.set_len(new_len).map_err(|e| {
            let err = format!("falha ao expandir journal mmap: {e}");
            self.record_error(&err);
            err
        })?;
        let header = encode_journal_header(new_cap);
        write_exact_at(&self.file, &header, 0).map_err(|e| {
            let err = format!("falha ao atualizar cabeçalho do journal mmap: {e}");
            self.record_error(&err);
            err
        })?;
        self.capacity_entries.store(new_cap, Ordering::Release);
        Ok(())
    }

    fn append_entry(&self, entry: &DurableNonceEntry, sync_data: bool) -> Result<(), String> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(self.read_last_error());
        }

        let seq = self.next_sequence.0.fetch_add(1, Ordering::AcqRel);
        let needed_end = seq.saturating_add(1);
        if needed_end > self.capacity_entries.load(Ordering::Acquire) {
            self.ensure_capacity_for(needed_end)?;
        }

        let offset = (JOURNAL_HEADER_BYTES as u64) + seq * (JOURNAL_ENTRY_BYTES as u64);
        let encoded = encode_journal_entry(seq, entry);
        write_exact_at(&self.file, &encoded, offset).map_err(|e| {
            let err = format!("falha ao gravar entrada {seq} no journal mmap: {e}");
            self.record_error(&err);
            err
        })?;

        if sync_data {
            self.file.sync_data().map_err(|e| {
                let err = format!("falha no fdatasync da entrada {seq} no journal mmap: {e}");
                self.record_error(&err);
                err
            })?;
        }

        let shard_idx = (entry.nonce.0[0] as usize) & (JOURNAL_ENTRY_SHARDS - 1);
        let mut shard = self.entry_shards[shard_idx].lock().map_err(|_| {
            let err = "lock de shard do journal mmap envenenado".to_owned();
            self.record_error(&err);
            err
        })?;
        shard.entries.insert(entry.nonce.0, *entry);
        Ok(())
    }

    fn drain_pending(&self, force_sync: bool) -> Result<(), String> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(self.read_last_error());
        }
        let mut to_flush = Vec::new();
        for shard in &self.entry_shards {
            let mut guard = shard.lock().map_err(|_| {
                let err = "lock de shard do journal mmap envenenado".to_owned();
                self.record_error(&err);
                err
            })?;
            if !guard.pending_completed.is_empty() {
                to_flush.append(&mut guard.pending_completed);
            }
        }
        if !to_flush.is_empty() {
            let count = to_flush.len() as u64;
            let first_seq = self.next_sequence.0.fetch_add(count, Ordering::AcqRel);
            let needed_end = first_seq.saturating_add(count);
            if needed_end > self.capacity_entries.load(Ordering::Acquire) {
                self.ensure_capacity_for(needed_end)?;
            }
            let mut buf = Vec::with_capacity(to_flush.len() * JOURNAL_ENTRY_BYTES);
            for (idx, entry) in to_flush.iter().enumerate() {
                let seq = first_seq + (idx as u64);
                buf.extend_from_slice(&encode_journal_entry(seq, entry));
            }
            let offset = (JOURNAL_HEADER_BYTES as u64) + first_seq * (JOURNAL_ENTRY_BYTES as u64);
            write_exact_at(&self.file, &buf, offset).map_err(|e| {
                let err = format!("falha ao descarregar lote COMPLETED no journal mmap: {e}");
                self.record_error(&err);
                err
            })?;
        }
        if force_sync {
            self.file.sync_data().map_err(|e| {
                let err = format!("falha no fdatasync global do journal mmap: {e}");
                self.record_error(&err);
                err
            })?;
        }
        Ok(())
    }
}

impl Drop for MmapNonceJournal {
    fn drop(&mut self) {
        if self.healthy.load(Ordering::Acquire) {
            let _ = self.drain_pending(false);
        }
    }
}

impl DurableNonceJournal for MmapNonceJournal {
    fn health_check(&self) -> Result<(), (BlockedCode, String)> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "journal mmap indisponível ou corrompido".into(),
            ));
        }
        Ok(())
    }

    fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        let mut uncertain = *entry;
        uncertain.state = NonceRecordState::Uncertain;
        self.append_entry(&uncertain, true)
    }

    fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        if !self.healthy.load(Ordering::Acquire) {
            return Err(self.read_last_error());
        }
        let mut completed = *entry;
        completed.state = NonceRecordState::Completed;
        // UNCERTAIN já foi sincronizado via fdatasync antes do despacho; em crash
        // antes do flush em lote de COMPLETED, a recuperação preserva UNCERTAIN fail-closed.
        let shard_idx = (completed.nonce.0[0] as usize) & (JOURNAL_ENTRY_SHARDS - 1);
        let mut shard = self.entry_shards[shard_idx].lock().map_err(|_| {
            let err = "lock de shard do journal mmap envenenado".to_owned();
            self.record_error(&err);
            err
        })?;
        if let Some(existing) = shard.entries.get_mut(&completed.nonce.0) {
            existing.state = NonceRecordState::Completed;
        } else {
            shard.entries.insert(completed.nonce.0, completed);
        }
        shard.pending_completed.push(completed);
        Ok(())
    }

    fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String> {
        self.drain_pending(false)?;
        let mut out = Vec::new();
        for shard in &self.entry_shards {
            let guard = shard
                .lock()
                .map_err(|_| "lock de shard do journal mmap envenenado".to_owned())?;
            out.extend(guard.entries.values().copied());
        }
        Ok(out)
    }

    fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String> {
        self.drain_pending(false)?;
        let mut out = Vec::new();
        for shard in &self.entry_shards {
            let guard = shard
                .lock()
                .map_err(|_| "lock de shard do journal mmap envenenado".to_owned())?;
            out.extend(
                guard
                    .entries
                    .values()
                    .filter(|e| e.state == NonceRecordState::Uncertain)
                    .map(|e| UncertainActionRecord {
                        nonce: e.nonce,
                        proposal_hash: e.proposal_hash,
                        state_hash: e.state_hash,
                        context_id: e.context_id,
                        consumed_at_ns: e.consumed_at_ns,
                    }),
            );
        }
        Ok(out)
    }

    fn sync_all(&self) -> Result<(), String> {
        self.drain_pending(true)
    }

    fn abort_handle(&self) {
        self.healthy.store(false, Ordering::Release);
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

    /// Variante otimizada que reutiliza `binding` pré-computado evitando SHA-256 duplicado.
    fn verify_token_signature_with_binding(
        &self,
        token: &AuthorizationToken,
        _binding: Digest32,
    ) -> Result<(), AuthorizationStoreError> {
        self.verify_token_signature(token)
    }
}

/// Elemento de corpo finito em `GF(2^255 - 19)` representado em 5 limbs de 51 bits (100% Rust seguro).
#[derive(Clone, Copy)]
struct Fe51([u64; 5]);

const FE51_MASK: u64 = (1u64 << 51) - 1;
const FE51_MASK_U128: u128 = (1u128 << 51) - 1;

impl Fe51 {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    #[inline]
    const fn from_u64(v: u64) -> Self {
        Self([v & FE51_MASK, v >> 51, 0, 0, 0])
    }

    #[inline]
    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let l0 = u64::from_le_bytes(bytes[0..8].try_into().unwrap()) & FE51_MASK;
        let l1 = (u64::from_le_bytes(bytes[6..14].try_into().unwrap()) >> 3) & FE51_MASK;
        let l2 = (u64::from_le_bytes(bytes[12..20].try_into().unwrap()) >> 6) & FE51_MASK;
        let l3 = (u64::from_le_bytes(bytes[19..27].try_into().unwrap()) >> 1) & FE51_MASK;
        let l4 = (u64::from_le_bytes(bytes[24..32].try_into().unwrap()) >> 12) & FE51_MASK;
        Self([l0, l1, l2, l3, l4])
    }

    #[inline]
    fn reduce(mut self) -> Self {
        let mut c = self.0[0] >> 51;
        self.0[0] &= FE51_MASK;
        self.0[1] += c;
        c = self.0[1] >> 51;
        self.0[1] &= FE51_MASK;
        self.0[2] += c;
        c = self.0[2] >> 51;
        self.0[2] &= FE51_MASK;
        self.0[3] += c;
        c = self.0[3] >> 51;
        self.0[3] &= FE51_MASK;
        self.0[4] += c;
        c = self.0[4] >> 51;
        self.0[4] &= FE51_MASK;
        self.0[0] += c * 19;
        c = self.0[0] >> 51;
        self.0[0] &= FE51_MASK;
        self.0[1] += c;
        self
    }

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline(always)]
    fn sub_fast(self, rhs: Self) -> Self {
        // Soma 2*p sem reduzir; seguro para rhs vindo de mul() (< 2^52) e mantém saída < 2^53.
        const P0_2: u64 = 2 * ((1u64 << 51) - 19);
        const P1_2: u64 = 2 * ((1u64 << 51) - 1);
        Self([
            (self.0[0] + P0_2) - rhs.0[0],
            (self.0[1] + P1_2) - rhs.0[1],
            (self.0[2] + P1_2) - rhs.0[2],
            (self.0[3] + P1_2) - rhs.0[3],
            (self.0[4] + P1_2) - rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Soma 4*p para evitar underflow mesmo com rhs não reduzido (< 2^53).
        const P0_4: u64 = 4 * ((1u64 << 51) - 19);
        const P1_4: u64 = 4 * ((1u64 << 51) - 1);
        Self([
            (self.0[0] + P0_4) - rhs.0[0],
            (self.0[1] + P1_4) - rhs.0[1],
            (self.0[2] + P1_4) - rhs.0[2],
            (self.0[3] + P1_4) - rhs.0[3],
            (self.0[4] + P1_4) - rhs.0[4],
        ])
        .reduce()
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self.reduce())
    }

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;
        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;
        let b1_19 = (rhs.0[1] * 19) as u128;
        let b2_19 = (rhs.0[2] * 19) as u128;
        let b3_19 = (rhs.0[3] * 19) as u128;
        let b4_19 = (rhs.0[4] * 19) as u128;

        let mut c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        // Propagação paralela de carry em dois ramos independentes (reduz cadeia crítica).
        c1 += c0 >> 51;
        c0 &= FE51_MASK_U128;
        c4 += c3 >> 51;
        c3 &= FE51_MASK_U128;

        c2 += c1 >> 51;
        c1 &= FE51_MASK_U128;
        c0 += (c4 >> 51) * 19;
        c4 &= FE51_MASK_U128;

        c3 += c2 >> 51;
        c2 &= FE51_MASK_U128;
        c1 += c0 >> 51;
        c0 &= FE51_MASK_U128;

        c4 += c3 >> 51;
        c3 &= FE51_MASK_U128;

        Self([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64])
    }

    #[inline(always)]
    fn square(self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;
        let a0_2 = (self.0[0] * 2) as u128;
        let a1_2 = (self.0[1] * 2) as u128;
        let a1_38 = (self.0[1] * 38) as u128;
        let a2_38 = (self.0[2] * 38) as u128;
        let a3_19 = (self.0[3] * 19) as u128;
        let a3_38 = (self.0[3] * 38) as u128;
        let a4_19 = (self.0[4] * 19) as u128;

        let mut c0 = a0 * a0 + a1_38 * a4 + a2_38 * a3;
        let mut c1 = a0_2 * a1 + a2_38 * a4 + a3_19 * a3;
        let mut c2 = a0_2 * a2 + a1 * a1 + a3_38 * a4;
        let mut c3 = a0_2 * a3 + a1_2 * a2 + a4_19 * a4;
        let mut c4 = a0_2 * a4 + a1_2 * a3 + a2 * a2;

        c1 += c0 >> 51;
        c0 &= FE51_MASK_U128;
        c4 += c3 >> 51;
        c3 &= FE51_MASK_U128;

        c2 += c1 >> 51;
        c1 &= FE51_MASK_U128;
        c0 += (c4 >> 51) * 19;
        c4 &= FE51_MASK_U128;

        c3 += c2 >> 51;
        c2 &= FE51_MASK_U128;
        c1 += c0 >> 51;
        c0 &= FE51_MASK_U128;

        c4 += c3 >> 51;
        c3 &= FE51_MASK_U128;

        Self([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64])
    }

    #[inline(never)]
    fn pow2k(mut self, k: u32) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    fn pow22501(self) -> (Self, Self) {
        let t0 = self.square();
        let t1 = t0.square().square();
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.square();
        let t5 = t2.mul(t4);
        let t6 = t5.pow2k(5);
        let t7 = t6.mul(t5);
        let t8 = t7.pow2k(10);
        let t9 = t8.mul(t7);
        let t10 = t9.pow2k(20);
        let t11 = t10.mul(t9);
        let t12 = t11.pow2k(10);
        let t13 = t12.mul(t7);
        let t14 = t13.pow2k(50);
        let t15 = t14.mul(t13);
        let t16 = t15.pow2k(100);
        let t17 = t16.mul(t15);
        let t18 = t17.pow2k(50);
        let t19 = t18.mul(t13);
        (t19, t3)
    }

    fn invert(self) -> Self {
        let (t19, t3) = self.pow22501();
        let t20 = t19.pow2k(5);
        t20.mul(t3)
    }

    #[inline]
    fn is_negative_bit(self) -> u8 {
        let h = self.reduce().0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        ((h[0] + 19 * q) & 1) as u8
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.reduce().0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c = h[0] >> 51;
        h[0] &= FE51_MASK;
        h[1] += c;
        let c = h[1] >> 51;
        h[1] &= FE51_MASK;
        h[2] += c;
        let c = h[2] >> 51;
        h[2] &= FE51_MASK;
        h[3] += c;
        let c = h[3] >> 51;
        h[3] &= FE51_MASK;
        h[4] += c;
        h[4] &= FE51_MASK;

        let mut s = [0u8; 32];
        s[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
        s[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
        s[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
        s[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
        s
    }
}

fn fe51_edwards_d_and_2d() -> (Fe51, Fe51) {
    static CONSTS: OnceLock<(Fe51, Fe51)> = OnceLock::new();
    *CONSTS.get_or_init(|| {
        let d = Fe51::from_u64(121_665)
            .neg()
            .mul(Fe51::from_u64(121_666).invert())
            .reduce();
        let d2 = d.add(d).reduce();
        (d, d2)
    })
}

fn fe51_sqrt_m1() -> Fe51 {
    static SQRT_M1: OnceLock<Fe51> = OnceLock::new();
    *SQRT_M1.get_or_init(|| {
        // sqrt(-1) = 2^((p - 1) / 4) mod p
        let two = Fe51::from_u64(2);
        let (t19, _) = two.pow22501();
        // (p - 1) / 4 = 2^253 - 5; pow22501 gives 2^(2^250 - 1)
        // Compute via direct binary exponentiation for clarity (executed once).
        let _ = t19;
        // p - 1 = 2^255 - 20 => (p - 1) / 4 = 2^253 - 5.
        // 2^253 - 5 in bits: bits 0..253 all 1 except bit 2 (value 4).
        let mut res = Fe51::ONE;
        let mut base = two;
        for bit in 0..253u32 {
            if bit != 2 {
                res = res.mul(base);
            }
            base = base.square();
        }
        res.reduce()
    })
}

#[derive(Clone, Copy)]
struct AffineNiels {
    y_plus_x: Fe51,
    y_minus_x: Fe51,
    xy2d: Fe51,
}

#[derive(Clone, Copy)]
struct ExtendedFePoint {
    x: Fe51,
    y: Fe51,
    z: Fe51,
    t: Fe51,
}

impl ExtendedFePoint {
    const IDENTITY: Self = Self {
        x: Fe51::ZERO,
        y: Fe51::ONE,
        z: Fe51::ONE,
        t: Fe51::ZERO,
    };

    fn from_edwards_point(pt: &EdwardsPoint) -> Self {
        let comp = pt.compress().to_bytes();
        let sign = (comp[31] >> 7) & 1;
        let y = Fe51::from_bytes(&comp);
        let (d, _) = fe51_edwards_d_and_2d();
        let y2 = y.square();
        let u = y2.sub(Fe51::ONE);
        let v = d.mul(y2).add(Fe51::ONE).reduce();
        // x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v3 = v.square().mul(v);
        let v7 = v3.square().mul(v);
        let uv7 = u.mul(v7);
        let (t19, _) = uv7.pow22501();
        // (p - 5) / 8 = 2^252 - 3; t19 = uv7^(2^250 - 1)
        let pow = t19.pow2k(2).mul(uv7); // 2^252 - 4 + 1 = 2^252 - 3
        let mut x = u.mul(v3).mul(pow);
        let check = v.mul(x.square()).to_bytes();
        if check != u.to_bytes() {
            x = x.mul(fe51_sqrt_m1());
        }
        let x_bytes = x.to_bytes();
        if (x_bytes[0] & 1) != sign {
            x = x.neg();
        }
        let x = x.reduce();
        let y = y.reduce();
        Self {
            x,
            y,
            z: Fe51::ONE,
            t: x.mul(y),
        }
    }

    #[inline(never)]
    fn add_affine_niels(&mut self, other: &AffineNiels) {
        let a = self.y.sub_fast(self.x).mul(other.y_minus_x);
        let b = self.y.add(self.x).mul(other.y_plus_x);
        let c = self.t.mul(other.xy2d);
        let d = self.z.add(self.z);
        let e = b.sub_fast(a);
        let f = d.sub_fast(c);
        let g = d.add(c);
        let h = b.add(a);
        self.x = e.mul(f);
        self.y = g.mul(h);
        self.t = e.mul(h);
        self.z = f.mul(g);
    }

    #[inline(never)]
    fn sub_affine_niels(&mut self, other: &AffineNiels) {
        let a = self.y.sub_fast(self.x).mul(other.y_plus_x);
        let b = self.y.add(self.x).mul(other.y_minus_x);
        let c = self.t.mul(other.xy2d);
        let d = self.z.add(self.z);
        let e = b.sub_fast(a);
        let f = d.add(c);
        let g = d.sub_fast(c);
        let h = b.add(a);
        self.x = e.mul(f);
        self.y = g.mul(h);
        self.t = e.mul(h);
        self.z = f.mul(g);
    }

    #[inline]
    fn from_affine_niels(niels: &AffineNiels) -> Self {
        let e = niels.y_plus_x.sub_fast(niels.y_minus_x);
        let h = niels.y_plus_x.add(niels.y_minus_x);
        Self {
            x: e.add(e).reduce(),
            y: h.add(h).reduce(),
            z: Fe51::from_u64(4),
            t: e.mul(h),
        }
    }

    #[inline]
    fn from_neg_affine_niels(niels: &AffineNiels) -> Self {
        let e = niels.y_minus_x.sub_fast(niels.y_plus_x);
        let h = niels.y_minus_x.add(niels.y_plus_x);
        Self {
            x: e.add(e).reduce(),
            y: h.add(h).reduce(),
            z: Fe51::from_u64(4),
            t: e.mul(h),
        }
    }

    fn double_point(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square();
        let c2 = c.add(c);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).square());
        let g = a.sub(b);
        let f = c2.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn to_affine_niels_batch(points: &[Self]) -> Box<[AffineNiels]> {
        let (_, d2) = fe51_edwards_d_and_2d();
        let n = points.len();
        let mut prefix = Vec::with_capacity(n);
        let mut acc = Fe51::ONE;
        for pt in points {
            acc = acc.mul(pt.z);
            prefix.push(acc);
        }
        let mut inv_all = acc.invert();
        let mut out = vec![
            AffineNiels {
                y_plus_x: Fe51::ONE,
                y_minus_x: Fe51::ONE,
                xy2d: Fe51::ZERO,
            };
            n
        ]
        .into_boxed_slice();
        for i in (0..n).rev() {
            let z_inv = if i == 0 {
                inv_all
            } else {
                inv_all.mul(prefix[i - 1])
            };
            inv_all = inv_all.mul(points[i].z);
            let x = points[i].x.mul(z_inv).reduce();
            let y = points[i].y.mul(z_inv).reduce();
            out[i] = AffineNiels {
                y_plus_x: y.add(x).reduce(),
                y_minus_x: y.sub(x),
                xy2d: x.mul(y).mul(d2).reduce(),
            };
        }
        out
    }

    #[inline]
    fn compress(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut s = y.to_bytes();
        s[31] |= x.is_negative_bit() << 7;
        s
    }
}

/// Tabela pré-computada contígua `AffineNiels` de dígitos assinados de 9 bits (`-256..=255`,
/// 28 janelas completas × 256 entradas + janela final de 2 entradas = 7170 entradas, ~860 KB/tabela)
/// com 7 multiplicações de corpo por adição (vs 9 em `EdwardsPoint`) e acesso direto sem indireção.
struct VartimeEdwardsTable {
    entries: Box<[AffineNiels]>,
    top_entries: [AffineNiels; 2],
}

impl VartimeEdwardsTable {
    fn create(point: &EdwardsPoint) -> Self {
        let mut flat = Vec::with_capacity(28 * 256);
        let mut base = ExtendedFePoint::from_edwards_point(point);
        for _ in 0..28 {
            let base_niels = ExtendedFePoint::to_affine_niels_batch(&[base])[0];
            let mut row = Vec::with_capacity(256);
            row.push(base);
            let mut cur = base;
            for _ in 1..256 {
                cur.add_affine_niels(&base_niels);
                row.push(cur);
            }
            // Avança base por 2^9 = 512 (256 * base dobrado).
            base = row[255].double_point();
            flat.extend_from_slice(&ExtendedFePoint::to_affine_niels_batch(&row));
        }
        let top_double = base.double_point();
        let top_batch = ExtendedFePoint::to_affine_niels_batch(&[base, top_double]);
        Self {
            entries: flat.into_boxed_slice(),
            top_entries: [top_batch[0], top_batch[1]],
        }
    }

    #[inline(always)]
    fn extract_9bit_window_padded(padded: &[u8; 36], w: usize) -> u32 {
        let bit_pos = w * 9;
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let word = u32::from_le_bytes([
            padded[byte_idx],
            padded[byte_idx + 1],
            padded[byte_idx + 2],
            0,
        ]);
        (word >> bit_off) & 0x1FF
    }

    #[inline]
    fn mul_scalar_bytes(&self, scalar_bytes: &[u8; 32]) -> ExtendedFePoint {
        let mut padded = [0u8; 36];
        padded[..32].copy_from_slice(scalar_bytes);
        let mut acc = ExtendedFePoint::IDENTITY;
        let mut has_acc = false;
        let mut carry: i32 = 0;
        for w in 0..28 {
            let val = (Self::extract_9bit_window_padded(&padded, w) as i32) + carry;
            let digit = if val >= 256 {
                carry = 1;
                val - 512
            } else {
                carry = 0;
                val
            };
            if digit > 0 {
                let niels = &self.entries[(w << 8) | ((digit - 1) as usize)];
                if has_acc {
                    acc.add_affine_niels(niels);
                } else {
                    acc = ExtendedFePoint::from_affine_niels(niels);
                    has_acc = true;
                }
            } else if digit < 0 {
                let niels = &self.entries[(w << 8) | (((-digit) - 1) as usize)];
                if has_acc {
                    acc.sub_affine_niels(niels);
                } else {
                    acc = ExtendedFePoint::from_neg_affine_niels(niels);
                    has_acc = true;
                }
            }
        }
        // Janela 28 (bits 252..255): para escalar canônico < 2^253, val ∈ {0, 1, 2}.
        let top_val = (Self::extract_9bit_window_padded(&padded, 28) as i32) + carry;
        if top_val > 0 {
            let niels = &self.top_entries[(top_val - 1) as usize];
            if has_acc {
                acc.add_affine_niels(niels);
            } else {
                acc = ExtendedFePoint::from_affine_niels(niels);
            }
        }
        acc
    }

    #[inline]
    fn add_mul_scalar_bytes(
        &self,
        mut acc: ExtendedFePoint,
        scalar_bytes: &[u8; 32],
    ) -> ExtendedFePoint {
        let mut padded = [0u8; 36];
        padded[..32].copy_from_slice(scalar_bytes);
        let mut carry: i32 = 0;
        for w in 0..28 {
            let val = (Self::extract_9bit_window_padded(&padded, w) as i32) + carry;
            let digit = if val >= 256 {
                carry = 1;
                val - 512
            } else {
                carry = 0;
                val
            };
            if digit > 0 {
                acc.add_affine_niels(&self.entries[(w << 8) | ((digit - 1) as usize)]);
            } else if digit < 0 {
                acc.sub_affine_niels(&self.entries[(w << 8) | (((-digit) - 1) as usize)]);
            }
        }
        let top_val = (Self::extract_9bit_window_padded(&padded, 28) as i32) + carry;
        if top_val > 0 {
            acc.add_affine_niels(&self.top_entries[(top_val - 1) as usize]);
        }
        acc
    }
}

fn shared_small_order_encodings() -> &'static [[u8; 32]; 8] {
    static SMALL_ORDER: OnceLock<[[u8; 32]; 8]> = OnceLock::new();
    SMALL_ORDER.get_or_init(|| {
        let mut out = [[0u8; 32]; 8];
        for (idx, pt) in EIGHT_TORSION.iter().enumerate() {
            out[idx] = pt.compress().to_bytes();
        }
        out
    })
}

fn shared_basepoint_vartime_table() -> &'static VartimeEdwardsTable {
    static TABLE: OnceLock<VartimeEdwardsTable> = OnceLock::new();
    TABLE.get_or_init(|| VartimeEdwardsTable::create(&ED25519_BASEPOINT_POINT))
}

/// Implementação concorrente em memória de [`AuthorizationStore`] com verificação
/// estrita Ed25519 (`ed25519-dalek` / `curve25519-dalek`, tabela O(1) pré-computada para
/// o ponto base e a chave pública fixa, lock-free) sobre o vínculo canônico da ação e
/// controle explícito de saúde para testes fail-closed (`AAE-1`, `AAE-4`, `AAE-5`).
pub struct Ed25519AuthorizationStore {
    verifying_key: VerifyingKey,
    verifying_key_bytes: [u8; 32],
    neg_pk_table: Option<VartimeEdwardsTable>,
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
            .map(|point| VartimeEdwardsTable::create(&(-point)));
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
        let payload = compute_token_signing_payload(binding, token.expires_at_ns);
        let Some(neg_pk_table) = self.neg_pk_table.as_ref() else {
            return Err(AuthorizationStoreError::InvalidToken(
                "chave pública Ed25519 de ordem pequena ou inválida".into(),
            ));
        };
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&token.signature[..32]);
        s_bytes.copy_from_slice(&token.signature[32..64]);

        if Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)).is_none() {
            return Err(AuthorizationStoreError::InvalidToken(
                "assinatura Ed25519 do token inválida".into(),
            ));
        }

        let mut hash_buf = [0u8; 64 + AAE_TOKEN_SIGNING_PAYLOAD_LEN];
        hash_buf[0..32].copy_from_slice(&r_bytes);
        hash_buf[32..64].copy_from_slice(&self.verifying_key_bytes);
        hash_buf[64..].copy_from_slice(&payload);
        let mut h = Sha512::new();
        h.update(hash_buf);
        let k = Scalar::from_hash(h);

        let acc = shared_basepoint_vartime_table().mul_scalar_bytes(&s_bytes);
        let expected_r = neg_pk_table.add_mul_scalar_bytes(acc, &k.to_bytes());
        let compressed = expected_r.compress();
        if compressed == r_bytes && !shared_small_order_encodings().contains(&r_bytes) {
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
        if let Some(&joint) = JointId::ALL.get(command.joint_index as usize) {
            if joint.name() == command.actuator_id {
                return Ok(joint);
            }
        }
        JointId::ALL
            .iter()
            .copied()
            .find(|joint| joint.name() == command.actuator_id)
            .ok_or_else(|| format!("junta EtherCAT desconhecida: {}", command.actuator_id))
    }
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
    pub actuator_response: Vec<u8>,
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
             status TEXT NOT NULL DEFAULT 'UNCERTAIN'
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

    // Migração idempotente caso um banco antigo não possua a coluna `status`.
    let has_status_col: bool = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(aae_consumed_nonces)")
            .map_err(|e| format!("falha ao inspecionar colunas de aae_consumed_nonces: {e}"))?;
        let cols = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| format!("falha ao ler colunas de aae_consumed_nonces: {e}"))?;
        let mut found = false;
        for col in cols {
            if col.map_err(|e| e.to_string())? == "status" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_status_col {
        conn.execute(
            "ALTER TABLE aae_consumed_nonces ADD COLUMN status TEXT NOT NULL DEFAULT 'COMPLETED'",
            [],
        )
        .map_err(|e| format!("falha ao migrar coluna status em aae_consumed_nonces: {e}"))?;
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
                "INSERT INTO aae_consumed_nonces(nonce, proposal_hash, state_hash, context_id, consumed_at_ns, status)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(nonce) DO UPDATE SET status = excluded.status",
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
            "SELECT nonce, proposal_hash, state_hash, context_id, consumed_at_ns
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
            ))
        })
        .map_err(|e| format!("falha ao ler ações UNCERTAIN no SQLite: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        let (n, p, s, c, ts) = row.map_err(|e| e.to_string())?;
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
        out.push(UncertainActionRecord {
            nonce: Digest32(nonce),
            proposal_hash: Digest32(proposal_hash),
            state_hash: Digest32(state_hash),
            context_id: Digest32(context_id),
            consumed_at_ns: ts,
        });
    }
    Ok(out)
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
    nonce_shards: [Mutex<HashSet<Digest32, Digest32BuildHasher>>; NONCE_SHARDS],
    sqlite_conn: Mutex<Option<Connection>>,
    nonce_db_healthy: Arc<AtomicBool>,
    kill_switch_state: Arc<AtomicU8>,
    kill_switch_shm: KillSwitchShm,
    nonce_db_path: PathBuf,
    journal_path: PathBuf,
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
    pub fn open(
        config: HybridNonceWalConfig,
        safety_plane: S,
        authorization_store: A,
        dispatcher: D,
    ) -> Result<Self, String> {
        let journal_path = journal_path_for_db(&config.nonce_db_path);
        let journal = MmapNonceJournal::open(&journal_path)?;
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

        let nonce_shards: [Mutex<HashSet<Digest32, Digest32BuildHasher>>; NONCE_SHARDS] =
            std::array::from_fn(|_| {
                Mutex::new(HashSet::with_capacity_and_hasher(
                    64,
                    Digest32BuildHasher::default(),
                ))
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

        Ok(Self {
            safety_plane,
            authorization_store,
            dispatcher,
            journal,
            nonce_shards,
            sqlite_conn: Mutex::new(Some(conn)),
            nonce_db_healthy,
            kill_switch_state,
            kill_switch_shm,
            nonce_db_path: config.nonce_db_path,
            journal_path,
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
                self.kill_switch_state.store(code, Ordering::Release);
                if let Err(err) =
                    self.kill_switch_shm
                        .write_state(code, state.epoch, state.updated_at_ns)
                {
                    self.kill_switch_state
                        .store(KS_UNAVAILABLE, Ordering::Release);
                    self.nonce_db_healthy.store(false, Ordering::Release);
                    return Err(err);
                }
            }
            Err(err) if err.contains("kill_switch_state_") => {
                self.kill_switch_state
                    .store(KS_UNAVAILABLE, Ordering::Release);
                self.nonce_db_healthy.store(false, Ordering::Release);
                let _ = self.kill_switch_shm.write_state(KS_UNAVAILABLE, 0, now_ns);
            }
            Err(_) => {}
        }
        res
    }

    /// Lê o estado persistido do kill switch global no SQLite.
    pub fn global_kill_switch_state(&self) -> Result<GlobalKillSwitchState, String> {
        let mut guard = self.sqlite_conn.lock().map_err(|_| {
            self.nonce_db_healthy.store(false, Ordering::Release);
            "lock de SQLite envenenado ao ler kill switch".to_owned()
        })?;
        let Some(conn) = guard.as_mut() else {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return Err("handle SQLite desconectado ao ler kill switch".to_owned());
        };
        let res = read_kill_switch_state(conn);
        if let Ok(state) = &res {
            let code = if state.engaged {
                KS_ENGAGED
            } else {
                KS_DISENGAGED
            };
            self.kill_switch_state.store(code, Ordering::Release);
            let _ = self
                .kill_switch_shm
                .write_state(code, state.epoch, state.updated_at_ns);
        } else {
            self.kill_switch_state
                .store(KS_UNAVAILABLE, Ordering::Release);
            self.nonce_db_healthy.store(false, Ordering::Release);
            let _ = self.kill_switch_shm.write_state(KS_UNAVAILABLE, 0, 0);
        }
        res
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
        let ks = read_kill_switch_code(conn);
        self.kill_switch_state.store(ks, Ordering::Release);
        match ks {
            KS_DISENGAGED => Ok(()),
            KS_ENGAGED => Err((
                BlockedCode::BlockedKillSwitch,
                "kill switch global engajado".into(),
            )),
            _ => {
                self.nonce_db_healthy.store(false, Ordering::Release);
                Err((
                    BlockedCode::BlockedDependencyUnavailable,
                    "estado do kill switch indisponível ou corrompido".into(),
                ))
            }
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

    /// Executa o pipeline normativo `safety (MCU) -> token -> nonce (journal mmap) -> dispatch` com gate fail-closed.
    pub fn execute(
        &self,
        proposal: &ActionProposal,
        token: &AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
    ) -> ExecutionDecision {
        // Gate 0: Fail-closed kill switch (espelho cross-process 64B O(1) + atômico local)
        // e watchdog de dependências críticas (AAE-5).
        let shm_ks = match self.kill_switch_shm.read_state() {
            Ok((state, _epoch)) => {
                self.kill_switch_state.store(state, Ordering::Release);
                state
            }
            Err(_) => {
                self.kill_switch_state
                    .store(KS_UNAVAILABLE, Ordering::Release);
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

        let binding = token_binding;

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

        let journal_entry = DurableNonceEntry {
            nonce: proposal.nonce,
            proposal_hash: proposal.proposal_hash,
            state_hash: observed_state_hash,
            context_id: proposal.context_id,
            consumed_at_ns: now_ns,
            state: NonceRecordState::Uncertain,
        };
        if let Err(err) = self.journal.reserve_uncertain(&journal_entry) {
            self.nonce_db_healthy.store(false, Ordering::Release);
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: format!("falha ao sincronizar reserva UNCERTAIN no journal mmap: {err}"),
            };
        }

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
                ExecutionDecision::Approved(ExecutionReceipt {
                    binding,
                    requested_torque_nm: safe_command.requested_torque_nm,
                    applied_torque_nm: safe_command.applied_torque_nm,
                    applied_velocity_radps: safe_command.applied_velocity_radps,
                    applied_position_rad: safe_command.applied_position_rad,
                    clamped: safe_command.clamped,
                    watchdog_stage: safe_command.watchdog_stage,
                    safety_evaluated_before_token: true,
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
            joint_index: 0,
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
        };
        let completed_entry = DurableNonceEntry {
            nonce: Digest32([0xA2; 32]),
            proposal_hash: Digest32([0xB2; 32]),
            state_hash: Digest32([0xC2; 32]),
            context_id: Digest32([0xD2; 32]),
            consumed_at_ns: 2_000,
            state: NonceRecordState::Uncertain,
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
            joint_index: 0,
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
        };
        let entry_completed = DurableNonceEntry {
            nonce: Digest32([0xF1; 32]),
            proposal_hash: Digest32([0xF2; 32]),
            state_hash: Digest32([0xF3; 32]),
            context_id: Digest32([0xF4; 32]),
            consumed_at_ns: 20_000,
            state: NonceRecordState::Uncertain,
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
}
