//! Contrato binário versionado e transporte lock-free em memória compartilhada POSIX (`shm`)
//! com anel SPSC entre `McuSafetyPlaneClient` e processo MCU isolado (`CG-7`).
//!
//! Todo código `unsafe` de `shm_open`/`mmap`/`munmap`/`shm_unlink` permanece encapsulado
//! exclusivamente neste módulo, preservando `#![deny(unsafe_code)]` em `lib.rs` e
//! `#![forbid(unsafe_code)]` em `arkhe-safety-transport`.

#![allow(unsafe_code)]

use crate::authorized_action_executor::{McuTransport, McuTransportError};
use arkhe_gate::{SafetyLimits, WatchdogStage};
use arkhe_safety_mcu::{
    CanFdCommandKind, CanFdIntentFrame, ClampedJointCommand, CycleOutcome, EtherCatMailboxReceipt,
    JointActuationCommand, McuCommandError, ProceedToken, SafetyMcuController,
    DOF_COUNT as MCU_DOF_COUNT, REJECTED_WATCHDOG_DE_ENERGIZED,
};
use arkhe_safety_transport::{
    bind_restricted_unix_listener, parse_verifying_key_hex, read_peer_credentials, PeerCredentials,
    PeerUidPolicy,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::io::{BufRead, BufReader, Write};
use std::mem::size_of;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Magic canônico do cabeçalho da região SHM do canal MCU.
pub const SHM_MAGIC: [u8; 8] = *b"ARKHMCU1";

/// Versão canônica do layout binário do anel SPSC SHM.
pub const SHM_PROTOCOL_VERSION: u32 = 1;

/// Capacidade fixa (potência de 2) dos anéis SPSC de requisição e resposta em SHM.
pub const SHM_RING_CAPACITY: usize = 16;

/// Separação de domínio Ed25519 para autenticação do handshake inicial via `arkhe-safety-transport`.
pub const SHM_HANDSHAKE_DOMAIN: &[u8; 20] = b"AKG:SHM:HANDSHAKE:v1";

/// Estados atômicos unificados do kill switch no cabeçalho SHM.
pub const SHM_KS_DISENGAGED: u8 = 0;
pub const SHM_KS_ENGAGED: u8 = 1;
pub const SHM_KS_UNAVAILABLE: u8 = 2;

/// Operação enviada no anel SPSC cliente -> MCU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ShmRequestOp {
    SendControlFrame = 1,
    TickWatchdog = 2,
    ExecuteActuationCycle = 3,
    PhysicalKeyResetEstop = 4,
    TripHardwareEstop = 5,
    AdvanceTimerMs = 6,
    Shutdown = 7,
}

impl ShmRequestOp {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::SendControlFrame),
            2 => Some(Self::TickWatchdog),
            3 => Some(Self::ExecuteActuationCycle),
            4 => Some(Self::PhysicalKeyResetEstop),
            5 => Some(Self::TripHardwareEstop),
            6 => Some(Self::AdvanceTimerMs),
            7 => Some(Self::Shutdown),
            _ => None,
        }
    }
}

/// Estado retornado no anel SPSC MCU -> cliente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ShmResponseStatus {
    Ok = 0,
    AuthorityViolation = 1,
    HardwareEStopActive = 2,
    WatchdogDeEnergized = 3,
    InvalidProceedToken = 4,
    NonFiniteCommand = 5,
    BusError = 6,
}

impl ShmResponseStatus {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::AuthorityViolation),
            2 => Some(Self::HardwareEStopActive),
            3 => Some(Self::WatchdogDeEnergized),
            4 => Some(Self::InvalidProceedToken),
            5 => Some(Self::NonFiniteCommand),
            6 => Some(Self::BusError),
            _ => None,
        }
    }
}

/// Limites físicos imutáveis por junta em layout C para memória compartilhada.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[repr(C)]
pub struct ShmSafetyLimits {
    pub max_torque_nm: f64,
    pub max_velocity_radps: f64,
    pub min_position_rad: f64,
    pub max_position_rad: f64,
}

impl From<SafetyLimits> for ShmSafetyLimits {
    fn from(v: SafetyLimits) -> Self {
        Self {
            max_torque_nm: v.max_torque_nm(),
            max_velocity_radps: v.max_velocity_radps(),
            min_position_rad: v.min_position_rad(),
            max_position_rad: v.max_position_rad(),
        }
    }
}

impl From<ShmSafetyLimits> for SafetyLimits {
    fn from(v: ShmSafetyLimits) -> Self {
        SafetyLimits::new(
            v.max_torque_nm,
            v.max_velocity_radps,
            v.min_position_rad,
            v.max_position_rad,
        )
    }
}

/// Representação binária fixa de [`ProceedToken`] para transferência zero-copy em SHM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ShmProceedToken {
    pub intent_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub nonce: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature: [u8; 64],
}

impl Default for ShmProceedToken {
    fn default() -> Self {
        Self {
            intent_digest: [0u8; 32],
            policy_digest: [0u8; 32],
            nonce: 0,
            issued_at_ms: 0,
            expires_at_ms: 0,
            signature: [0u8; 64],
        }
    }
}

impl From<ProceedToken> for ShmProceedToken {
    fn from(v: ProceedToken) -> Self {
        Self {
            intent_digest: v.intent_digest,
            policy_digest: v.policy_digest,
            nonce: v.nonce,
            issued_at_ms: v.issued_at_ms,
            expires_at_ms: v.expires_at_ms,
            signature: v.signature,
        }
    }
}

impl From<ShmProceedToken> for ProceedToken {
    fn from(v: ShmProceedToken) -> Self {
        Self {
            intent_digest: v.intent_digest,
            policy_digest: v.policy_digest,
            nonce: v.nonce,
            issued_at_ms: v.issued_at_ms,
            expires_at_ms: v.expires_at_ms,
            signature: v.signature,
        }
    }
}

/// Representação binária fixa de [`JointActuationCommand`] em SHM.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[repr(C)]
pub struct ShmJointActuationCommand {
    pub joint_index: u8,
    pub _pad: [u8; 7],
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
}

impl From<JointActuationCommand> for ShmJointActuationCommand {
    fn from(v: JointActuationCommand) -> Self {
        Self {
            joint_index: v.joint_index,
            _pad: [0u8; 7],
            torque_nm: v.torque_nm,
            velocity_radps: v.velocity_radps,
            position_rad: v.position_rad,
        }
    }
}

impl From<ShmJointActuationCommand> for JointActuationCommand {
    fn from(v: ShmJointActuationCommand) -> Self {
        Self {
            joint_index: v.joint_index,
            torque_nm: v.torque_nm,
            velocity_radps: v.velocity_radps,
            position_rad: v.position_rad,
        }
    }
}

/// Representação binária fixa de [`ClampedJointCommand`] em SHM.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[repr(C)]
pub struct ShmClampedJointCommand {
    pub joint_index: u8,
    pub was_clamped: u8,
    pub stage: u8,
    pub _pad: [u8; 5],
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
}

impl From<ClampedJointCommand> for ShmClampedJointCommand {
    fn from(v: ClampedJointCommand) -> Self {
        Self {
            joint_index: v.joint_index,
            was_clamped: u8::from(v.was_clamped),
            stage: v.stage.as_u8(),
            _pad: [0u8; 5],
            torque_nm: v.torque_nm,
            velocity_radps: v.velocity_radps,
            position_rad: v.position_rad,
        }
    }
}

impl ShmClampedJointCommand {
    pub fn into_clamped(self) -> ClampedJointCommand {
        ClampedJointCommand {
            joint_index: self.joint_index,
            torque_nm: self.torque_nm,
            velocity_radps: self.velocity_radps,
            position_rad: self.position_rad,
            was_clamped: self.was_clamped != 0,
            stage: decode_watchdog_stage(self.stage),
        }
    }
}

/// Representação binária fixa de [`EtherCatMailboxReceipt`] em SHM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ShmEtherCatMailboxReceipt {
    pub cycle_seq: u64,
    pub mcu_uptime_ms: u64,
    pub intent_digest: [u8; 32],
    pub stage: u8,
    pub estop_tripped: u8,
    pub contactor_energized: u8,
    pub clamped_joints_count: u8,
    pub actuation_permitted: u8,
    pub _pad: [u8; 3],
    pub mcu_signature: [u8; 64],
}

impl Default for ShmEtherCatMailboxReceipt {
    fn default() -> Self {
        Self {
            cycle_seq: 0,
            mcu_uptime_ms: 0,
            intent_digest: [0u8; 32],
            stage: WatchdogStage::DeEnergized.as_u8(),
            estop_tripped: 1,
            contactor_energized: 0,
            clamped_joints_count: 0,
            actuation_permitted: 0,
            _pad: [0u8; 3],
            mcu_signature: [0u8; 64],
        }
    }
}

impl From<EtherCatMailboxReceipt> for ShmEtherCatMailboxReceipt {
    fn from(v: EtherCatMailboxReceipt) -> Self {
        Self {
            cycle_seq: v.cycle_seq,
            mcu_uptime_ms: v.mcu_uptime_ms,
            intent_digest: v.intent_digest,
            stage: v.stage.as_u8(),
            estop_tripped: u8::from(v.estop_tripped),
            contactor_energized: u8::from(v.contactor_energized),
            clamped_joints_count: v.clamped_joints_count,
            actuation_permitted: u8::from(v.actuation_permitted),
            _pad: [0u8; 3],
            mcu_signature: v.mcu_signature,
        }
    }
}

impl From<ShmEtherCatMailboxReceipt> for EtherCatMailboxReceipt {
    fn from(v: ShmEtherCatMailboxReceipt) -> Self {
        Self {
            cycle_seq: v.cycle_seq,
            mcu_uptime_ms: v.mcu_uptime_ms,
            intent_digest: v.intent_digest,
            stage: decode_watchdog_stage(v.stage),
            estop_tripped: v.estop_tripped != 0,
            contactor_energized: v.contactor_energized != 0,
            clamped_joints_count: v.clamped_joints_count,
            actuation_permitted: v.actuation_permitted != 0,
            mcu_signature: v.mcu_signature,
        }
    }
}

/// Decodifica `WatchdogStage` fail-closed (qualquer valor desconhecido retorna `DeEnergized`).
#[inline]
pub const fn decode_watchdog_stage(raw: u8) -> WatchdogStage {
    match raw {
        0 => WatchdogStage::Nominal,
        1 => WatchdogStage::ActiveStop,
        2 => WatchdogStage::GuidedFalling,
        _ => WatchdogStage::DeEnergized,
    }
}

/// Decodifica `CanFdCommandKind` a partir do byte de protocolo SHM.
#[inline]
pub const fn decode_can_fd_command_kind(raw: u8) -> Option<CanFdCommandKind> {
    match raw {
        1 => Some(CanFdCommandKind::Heartbeat),
        2 => Some(CanFdCommandKind::Actuate33Dof),
        3 => Some(CanFdCommandKind::DisableSafetyPlane),
        4 => Some(CanFdCommandKind::ModifyLimits),
        5 => Some(CanFdCommandKind::ConfirmStablePosture),
        _ => None,
    }
}

/// Índices atômicos alinhados em cache-line (64 bytes) para eliminar false sharing no anel SPSC.
#[repr(C, align(64))]
pub struct CacheLinePaddedAtomicU64 {
    pub value: AtomicU64,
}

impl CacheLinePaddedAtomicU64 {
    pub const fn new(v: u64) -> Self {
        Self {
            value: AtomicU64::new(v),
        }
    }
}

/// Cabeçalho compartilhado da região SHM com registrador atômico unificado de kill switch.
#[repr(C, align(64))]
pub struct ShmHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub dof_count: u32,
    pub ring_capacity: u32,
    pub _pad0: u32,
    /// Registrador atômico unificado do kill switch (`SHM_KS_DISENGAGED`, `SHM_KS_ENGAGED`, `SHM_KS_UNAVAILABLE`).
    pub kill_switch_state: AtomicU8,
    pub mcu_ready: AtomicU8,
    pub watchdog_stage: AtomicU8,
    pub contactor_energized: AtomicU8,
    pub _pad1: [u8; 4],
    pub kill_switch_epoch: AtomicU64,
    pub uptime_ms: AtomicU64,
    pub authority_violations: AtomicU64,
    pub clamp_activations: AtomicU64,
    pub mcu_verifying_key: [u8; 32],
    pub joint_limits: [ShmSafetyLimits; MCU_DOF_COUNT],
}

/// Slot de requisição no anel SPSC cliente -> MCU.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(64))]
pub struct ShmRequestSlot {
    pub req_id: u64,
    pub now_ns: i64,
    pub sequence: u64,
    pub timer_ticks_ms: u64,
    pub op: u8,
    pub cmd_kind: u8,
    pub has_proceed_token: u8,
    pub _pad: [u8; 5],
    pub intent_digest: [u8; 32],
    pub proceed_token: ShmProceedToken,
    pub requested: [ShmJointActuationCommand; MCU_DOF_COUNT],
}

impl Default for ShmRequestSlot {
    fn default() -> Self {
        Self {
            req_id: 0,
            now_ns: 0,
            sequence: 0,
            timer_ticks_ms: 0,
            op: 0,
            cmd_kind: 0,
            has_proceed_token: 0,
            _pad: [0u8; 5],
            intent_digest: [0u8; 32],
            proceed_token: ShmProceedToken::default(),
            requested: [ShmJointActuationCommand::default(); MCU_DOF_COUNT],
        }
    }
}

impl ShmRequestSlot {
    pub fn from_can_fd_frame(
        req_id: u64,
        op: ShmRequestOp,
        frame: &CanFdIntentFrame,
        requested: Option<&[JointActuationCommand; MCU_DOF_COUNT]>,
        now_ns: i64,
    ) -> Self {
        let mut slot = Self {
            req_id,
            now_ns,
            sequence: frame.sequence,
            timer_ticks_ms: 0,
            op: op as u8,
            cmd_kind: frame.kind as u8,
            has_proceed_token: u8::from(frame.proceed_token.is_some()),
            _pad: [0u8; 5],
            intent_digest: frame.intent_digest,
            proceed_token: frame.proceed_token.map(Into::into).unwrap_or_default(),
            requested: [ShmJointActuationCommand::default(); MCU_DOF_COUNT],
        };
        if let Some(joints) = requested {
            for (dst, src) in slot.requested.iter_mut().zip(joints.iter()) {
                *dst = (*src).into();
            }
        }
        slot
    }

    pub fn to_can_fd_frame(&self) -> Option<CanFdIntentFrame> {
        let kind = decode_can_fd_command_kind(self.cmd_kind)?;
        Some(CanFdIntentFrame {
            kind,
            sequence: self.sequence,
            intent_digest: self.intent_digest,
            proceed_token: (self.has_proceed_token != 0).then(|| self.proceed_token.into()),
        })
    }
}

/// Slot de resposta no anel SPSC MCU -> cliente.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(64))]
pub struct ShmResponseSlot {
    pub req_id: u64,
    pub cycle_seq: u64,
    pub mcu_uptime_ms: u64,
    pub status: u8,
    pub stage: u8,
    pub contactor_energized: u8,
    pub actuation_permitted: u8,
    pub clamped_joints_count: u8,
    pub _pad: [u8; 3],
    pub receipt: ShmEtherCatMailboxReceipt,
    pub clamped: [ShmClampedJointCommand; MCU_DOF_COUNT],
}

impl Default for ShmResponseSlot {
    fn default() -> Self {
        Self {
            req_id: 0,
            cycle_seq: 0,
            mcu_uptime_ms: 0,
            status: ShmResponseStatus::BusError as u8,
            stage: WatchdogStage::DeEnergized.as_u8(),
            contactor_energized: 0,
            actuation_permitted: 0,
            clamped_joints_count: 0,
            _pad: [0u8; 3],
            receipt: ShmEtherCatMailboxReceipt::default(),
            clamped: [ShmClampedJointCommand::default(); MCU_DOF_COUNT],
        }
    }
}

/// Região completa mapeada em memória compartilhada POSIX (`0o600`).
#[repr(C, align(64))]
pub struct ShmRingRegion {
    pub header: ShmHeader,
    pub req_head: CacheLinePaddedAtomicU64,
    pub req_tail: CacheLinePaddedAtomicU64,
    pub resp_head: CacheLinePaddedAtomicU64,
    pub resp_tail: CacheLinePaddedAtomicU64,
    pub req_slots: [ShmRequestSlot; SHM_RING_CAPACITY],
    pub resp_slots: [ShmResponseSlot; SHM_RING_CAPACITY],
}

/// Mensagem de requisição do handshake inicial sobre socket Unix autenticado (`SO_PEERCRED`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShmHandshakeRequest {
    pub protocol_version: u32,
    pub dof_count: u32,
    pub governance_verifying_key_hex: String,
    pub client_nonce_hex: String,
}

/// Mensagem de resposta do handshake inicial assinada pela chave Ed25519 da MCU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShmHandshakeResponse {
    pub ok: bool,
    pub protocol_version: u32,
    pub dof_count: u32,
    pub shm_name: String,
    pub mcu_verifying_key_hex: String,
    pub signature_hex: String,
    pub error: Option<String>,
}

/// Calcula o payload canônico assinado pela MCU durante o handshake inicial.
pub fn handshake_signing_message(
    protocol_version: u32,
    dof_count: u32,
    shm_name: &str,
    client_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(20 + 4 + 4 + 32 + shm_name.len());
    msg.extend_from_slice(SHM_HANDSHAKE_DOMAIN);
    msg.extend_from_slice(&protocol_version.to_le_bytes());
    msg.extend_from_slice(&dof_count.to_le_bytes());
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(shm_name.as_bytes());
    msg
}

struct ShmMapping {
    ptr: *mut ShmRingRegion,
    len: usize,
    fd: libc::c_int,
    shm_name: String,
    c_name: CString,
    unlink_on_drop: bool,
}

// SAFETY: acessos cross-process à região SHM utilizam exclusivamente operações atômicas
// (`Acquire`/`Release`) e protocolo SPSC com propriedade exclusiva de slot por índice.
unsafe impl Send for ShmMapping {}
unsafe impl Sync for ShmMapping {}

impl ShmMapping {
    fn validate_name(shm_name: &str) -> Result<CString, McuTransportError> {
        if !shm_name.starts_with('/') || shm_name.len() < 2 || shm_name[1..].contains('/') {
            return Err(McuTransportError::BusError(format!(
                "nome POSIX shm inválido (deve iniciar com '/' sem subdiretórios): {shm_name}"
            )));
        }
        CString::new(shm_name)
            .map_err(|_| McuTransportError::BusError("nome POSIX shm contém byte nulo".to_owned()))
    }

    fn create(shm_name: &str) -> Result<Self, McuTransportError> {
        let c_name = Self::validate_name(shm_name)?;
        let len = size_of::<ShmRingRegion>();

        // SAFETY: `c_name` é um CString válido; permissões estritas `0o600` são verificadas via `fstat`.
        let fd = unsafe {
            libc::shm_open(
                c_name.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                0o600 as libc::mode_t,
            )
        };
        if fd < 0 {
            return Err(McuTransportError::BusError(format!(
                "falha em shm_open(O_CREAT) para {shm_name}: {}",
                std::io::Error::last_os_error()
            )));
        }

        let chmod_rc = unsafe { libc::fchmod(fd, 0o600 as libc::mode_t) };
        if chmod_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::shm_unlink(c_name.as_ptr());
            }
            return Err(McuTransportError::BusError(format!(
                "falha ao aplicar fchmod(0o600) em {shm_name}: {err}"
            )));
        }

        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe { libc::fstat(fd, &mut stat) };
        if stat_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::shm_unlink(c_name.as_ptr());
            }
            return Err(McuTransportError::BusError(format!(
                "falha ao verificar fstat em {shm_name}: {err}"
            )));
        }
        let mode = (stat.st_mode as u32) & 0o777;
        if mode != 0o600 {
            unsafe {
                libc::close(fd);
                libc::shm_unlink(c_name.as_ptr());
            }
            return Err(McuTransportError::BusError(format!(
                "permissões inseguras na região SHM {shm_name}: esperado 0o600, obtido 0o{mode:03o}"
            )));
        }

        let trunc_rc = unsafe { libc::ftruncate(fd, len as libc::off_t) };
        if trunc_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::shm_unlink(c_name.as_ptr());
            }
            return Err(McuTransportError::BusError(format!(
                "falha em ftruncate({len}) para {shm_name}: {err}"
            )));
        }

        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::shm_unlink(c_name.as_ptr());
            }
            return Err(McuTransportError::BusError(format!(
                "falha em mmap(MAP_SHARED) para {shm_name}: {err}"
            )));
        }

        unsafe {
            ptr::write_bytes(ptr as *mut u8, 0, len);
        }

        Ok(Self {
            ptr: ptr as *mut ShmRingRegion,
            len,
            fd,
            shm_name: shm_name.to_owned(),
            c_name,
            unlink_on_drop: true,
        })
    }

    fn open_existing(shm_name: &str) -> Result<Self, McuTransportError> {
        let c_name = Self::validate_name(shm_name)?;
        let len = size_of::<ShmRingRegion>();

        let fd = unsafe { libc::shm_open(c_name.as_ptr(), libc::O_RDWR, 0) };
        if fd < 0 {
            return Err(McuTransportError::Disconnected(format!(
                "falha em shm_open para {shm_name}: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe { libc::fstat(fd, &mut stat) };
        if stat_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(McuTransportError::BusError(format!(
                "falha em fstat para {shm_name}: {err}"
            )));
        }
        let mode = (stat.st_mode as u32) & 0o777;
        if mode != 0o600 {
            unsafe {
                libc::close(fd);
            }
            return Err(McuTransportError::BusError(format!(
                "permissões inseguras na região SHM {shm_name}: esperado 0o600, obtido 0o{mode:03o}"
            )));
        }
        if (stat.st_size as usize) < len {
            unsafe {
                libc::close(fd);
            }
            return Err(McuTransportError::BusError(format!(
                "região SHM {shm_name} truncada: {} < {len}",
                stat.st_size
            )));
        }

        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(McuTransportError::BusError(format!(
                "falha em mmap(MAP_SHARED) para {shm_name}: {err}"
            )));
        }

        let mapping = Self {
            ptr: ptr as *mut ShmRingRegion,
            len,
            fd,
            shm_name: shm_name.to_owned(),
            c_name,
            unlink_on_drop: false,
        };

        let header = &mapping.region().header;
        if header.magic != SHM_MAGIC
            || header.version != SHM_PROTOCOL_VERSION
            || header.dof_count != MCU_DOF_COUNT as u32
            || header.ring_capacity != SHM_RING_CAPACITY as u32
        {
            return Err(McuTransportError::BusError(
                "cabeçalho binário SHM incompatível ou corrompido".to_owned(),
            ));
        }

        Ok(mapping)
    }

    #[inline]
    fn region(&self) -> &ShmRingRegion {
        // SAFETY: `self.ptr` aponta para um `ShmRingRegion` válido e alinhado em página.
        unsafe { &*self.ptr }
    }

    #[inline]
    fn req_slot_ptr(&self, idx: usize) -> *mut ShmRequestSlot {
        // SAFETY: `idx < SHM_RING_CAPACITY` é garantido por máscara de potência de 2.
        unsafe { ptr::addr_of_mut!((*self.ptr).req_slots[idx]) }
    }

    #[inline]
    fn resp_slot_ptr(&self, idx: usize) -> *mut ShmResponseSlot {
        // SAFETY: `idx < SHM_RING_CAPACITY` é garantido por máscara de potência de 2.
        unsafe { ptr::addr_of_mut!((*self.ptr).resp_slots[idx]) }
    }
}

impl Drop for ShmMapping {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
            if self.fd >= 0 {
                libc::close(self.fd);
            }
            if self.unlink_on_drop {
                libc::shm_unlink(self.c_name.as_ptr());
            }
        }
    }
}

/// Handle leve para leitura e atualização atômica do kill switch no cabeçalho SHM.
///
/// Compartilhado entre processo supervisor externo, processo MCU isolado e Gate 0 do
/// `AuthorizedActionExecutor`.
#[derive(Clone)]
pub struct SharedKillSwitchHandle {
    mapping: Arc<ShmMapping>,
}

impl SharedKillSwitchHandle {
    /// Abre uma região SHM existente (`0o600` verificado) para observar ou acionar o kill switch global.
    pub fn open(shm_name: &str) -> Result<Self, McuTransportError> {
        let mapping = Arc::new(ShmMapping::open_existing(shm_name)?);
        Ok(Self { mapping })
    }

    fn from_mapping(mapping: Arc<ShmMapping>) -> Self {
        Self { mapping }
    }

    pub fn shm_name(&self) -> &str {
        &self.mapping.shm_name
    }

    /// Leitura atômica única (`Ordering::Acquire`) consumida diretamente pelo Gate 0 em `execute()`.
    #[inline]
    pub fn load_state(&self) -> u8 {
        self.mapping
            .region()
            .header
            .kill_switch_state
            .load(Ordering::Acquire)
    }

    #[inline]
    pub fn load_epoch(&self) -> u64 {
        self.mapping
            .region()
            .header
            .kill_switch_epoch
            .load(Ordering::Acquire)
    }

    /// Atualiza atomicamente o registrador do kill switch no cabeçalho SHM.
    #[inline]
    pub fn store_state(&self, state: u8, epoch: u64) {
        let header = &self.mapping.region().header;
        header.kill_switch_epoch.store(epoch, Ordering::Release);
        header.kill_switch_state.store(state, Ordering::Release);
    }

    /// Engaja o kill switch global atomicamente no cabeçalho SHM.
    #[inline]
    pub fn engage(&self, epoch: u64) {
        self.store_state(SHM_KS_ENGAGED, epoch);
    }

    /// Desengaja o kill switch global atomicamente no cabeçalho SHM.
    #[inline]
    pub fn disengage(&self, epoch: u64) {
        self.store_state(SHM_KS_DISENGAGED, epoch);
    }

    /// Marca o kill switch como indisponível (fail-closed) no cabeçalho SHM.
    #[inline]
    pub fn mark_unavailable(&self) {
        self.mapping
            .region()
            .header
            .kill_switch_state
            .store(SHM_KS_UNAVAILABLE, Ordering::Release);
    }
}

/// Servidor da MCU isolada operando em processo separado sobre anel SPSC em memória compartilhada.
pub struct SharedMemoryMcuServer {
    mapping: Arc<ShmMapping>,
    handshake_socket_path: PathBuf,
    mcu: SafetyMcuController,
    mcu_signing_key: SigningKey,
    governance_verifying_key: VerifyingKey,
    peer_uid_policy: PeerUidPolicy,
    last_now_ns: i64,
}

impl SharedMemoryMcuServer {
    /// Cria a região POSIX SHM (`0o600` verificado), inicializa os limites por junta no cabeçalho
    /// e prepara o servidor MCU isolado (iniciando fail-closed em `DeEnergized`).
    pub fn create(
        shm_name: &str,
        handshake_socket_path: impl Into<PathBuf>,
        joint_limits: [SafetyLimits; MCU_DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
        peer_uid_policy: PeerUidPolicy,
        initial_now_ns: i64,
    ) -> Result<Self, McuTransportError> {
        let mapping = Arc::new(ShmMapping::create(shm_name)?);
        let mcu = SafetyMcuController::new_stm32h7(
            joint_limits,
            mcu_signing_key.clone(),
            governance_verifying_key,
        );

        // SAFETY: inicialização exclusiva antes de anunciar o canal no handshake.
        unsafe {
            let region = &mut *mapping.ptr;
            region.header.magic = SHM_MAGIC;
            region.header.version = SHM_PROTOCOL_VERSION;
            region.header.dof_count = MCU_DOF_COUNT as u32;
            region.header.ring_capacity = SHM_RING_CAPACITY as u32;
            region
                .header
                .kill_switch_state
                .store(SHM_KS_ENGAGED, Ordering::Release);
            region.header.kill_switch_epoch.store(0, Ordering::Release);
            region
                .header
                .watchdog_stage
                .store(mcu.stage().as_u8(), Ordering::Release);
            region
                .header
                .contactor_energized
                .store(u8::from(mcu.is_contactor_energized()), Ordering::Release);
            region
                .header
                .uptime_ms
                .store(mcu.uptime_ms(), Ordering::Release);
            region
                .header
                .authority_violations
                .store(mcu.authority_violations(), Ordering::Release);
            region
                .header
                .clamp_activations
                .store(mcu.clamp_activations(), Ordering::Release);
            region.header.mcu_verifying_key = mcu_signing_key.verifying_key().to_bytes();
            for (dst, src) in region
                .header
                .joint_limits
                .iter_mut()
                .zip(joint_limits.iter())
            {
                *dst = (*src).into();
            }
            region.header.mcu_ready.store(1, Ordering::Release);
        }

        Ok(Self {
            mapping,
            handshake_socket_path: handshake_socket_path.into(),
            mcu,
            mcu_signing_key,
            governance_verifying_key,
            peer_uid_policy,
            last_now_ns: initial_now_ns,
        })
    }

    pub fn shm_name(&self) -> &str {
        &self.mapping.shm_name
    }

    pub fn kill_switch_handle(&self) -> SharedKillSwitchHandle {
        SharedKillSwitchHandle::from_mapping(Arc::clone(&self.mapping))
    }

    /// Rearma o contator físico da MCU (chave física externa de bancada/operador).
    pub fn physical_key_reset_estop(&mut self) {
        self.mcu.physical_key_reset_estop();
        self.drain_audit_and_publish_header();
    }

    /// Executa o handshake inicial autenticado via `arkhe-safety-transport` (`0o600` + `SO_PEERCRED`
    /// + verificação Ed25519) e encerra o socket Unix antes de iniciar o laço SPSC SHM.
    pub fn accept_authenticated_handshake(&self) -> Result<PeerCredentials, McuTransportError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| {
                McuTransportError::BusError(format!("falha ao criar runtime handshake: {e}"))
            })?;

        rt.block_on(async {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};

            let listener =
                bind_restricted_unix_listener(&self.handshake_socket_path).map_err(|e| {
                    McuTransportError::BusError(format!("falha no socket de handshake: {e}"))
                })?;

            let (stream, _) = listener.accept().await.map_err(|e| {
                McuTransportError::BusError(format!("falha ao aceitar cliente de handshake: {e}"))
            })?;

            let creds = read_peer_credentials(&stream).map_err(|e| {
                McuTransportError::BusError(format!("falha ao ler SO_PEERCRED: {e}"))
            })?;
            self.peer_uid_policy.classify(creds.uid).map_err(|e| {
                McuTransportError::BusError(format!("peer não autorizado via SO_PEERCRED: {e}"))
            })?;

            let (read_half, mut write_half) = stream.into_split();
            let mut reader = TokioBufReader::new(read_half);
            let mut line = String::new();
            let read_len = reader.read_line(&mut line).await.map_err(|e| {
                McuTransportError::BusError(format!("falha ao ler requisição de handshake: {e}"))
            })?;
            if read_len == 0 {
                return Err(McuTransportError::Disconnected(
                    "conexão de handshake encerrada antes da requisição".into(),
                ));
            }

            let req: ShmHandshakeRequest = serde_json::from_str(line.trim()).map_err(|e| {
                McuTransportError::BusError(format!("JSON inválido no handshake SHM: {e}"))
            })?;

            let expected_gov_vk = self.governance_verifying_key;
            let client_gov_vk = parse_verifying_key_hex(&req.governance_verifying_key_hex)
                .map_err(|e| {
                    McuTransportError::BusError(format!(
                        "chave pública de governança inválida no handshake: {e}"
                    ))
                })?;

            let nonce_bytes = hex::decode(req.client_nonce_hex.trim()).map_err(|e| {
                McuTransportError::BusError(format!("client_nonce hex inválido: {e}"))
            })?;
            let client_nonce: [u8; 32] = nonce_bytes.try_into().map_err(|_| {
                McuTransportError::BusError("client_nonce deve possuir 32 bytes".into())
            })?;

            let resp = if req.protocol_version != SHM_PROTOCOL_VERSION
                || req.dof_count != MCU_DOF_COUNT as u32
                || client_gov_vk != expected_gov_vk
            {
                ShmHandshakeResponse {
                    ok: false,
                    protocol_version: SHM_PROTOCOL_VERSION,
                    dof_count: MCU_DOF_COUNT as u32,
                    shm_name: String::new(),
                    mcu_verifying_key_hex: String::new(),
                    signature_hex: String::new(),
                    error: Some("incompatibilidade de versão, DOF ou chave de governança".into()),
                }
            } else {
                let msg = handshake_signing_message(
                    SHM_PROTOCOL_VERSION,
                    MCU_DOF_COUNT as u32,
                    &self.mapping.shm_name,
                    &client_nonce,
                );
                let sig = self.mcu_signing_key.sign(&msg).to_bytes();
                ShmHandshakeResponse {
                    ok: true,
                    protocol_version: SHM_PROTOCOL_VERSION,
                    dof_count: MCU_DOF_COUNT as u32,
                    shm_name: self.mapping.shm_name.clone(),
                    mcu_verifying_key_hex: hex::encode(
                        self.mcu_signing_key.verifying_key().as_bytes(),
                    ),
                    signature_hex: hex::encode(sig),
                    error: None,
                }
            };

            let mut out = serde_json::to_vec(&resp).map_err(|e| {
                McuTransportError::BusError(format!("falha ao serializar resposta handshake: {e}"))
            })?;
            out.push(b'\n');
            write_half.write_all(&out).await.map_err(|e| {
                McuTransportError::BusError(format!("falha ao enviar resposta handshake: {e}"))
            })?;
            let _ = write_half.shutdown().await;
            let _ = std::fs::remove_file(&self.handshake_socket_path);

            if !resp.ok {
                return Err(McuTransportError::BusError(
                    resp.error.unwrap_or_else(|| "handshake rejeitado".into()),
                ));
            }
            Ok(creds)
        })
    }

    /// Consome o anel SPSC SHM em loop até receber `ShmRequestOp::Shutdown`.
    pub fn serve_until_shutdown(&mut self) {
        let mask = (SHM_RING_CAPACITY - 1) as u64;
        let mut idle_spins = 0u32;

        loop {
            let region = self.mapping.region();
            let head = region.req_head.value.load(Ordering::Acquire);
            let tail = region.req_tail.value.load(Ordering::Relaxed);
            if head == tail {
                idle_spins = idle_spins.saturating_add(1);
                if idle_spins < 512 {
                    std::hint::spin_loop();
                } else if idle_spins < 1024 {
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(Duration::from_micros(50));
                }
                continue;
            }
            idle_spins = 0;

            let req_idx = (tail & mask) as usize;
            // SAFETY: `head > tail` com `Acquire` garante que o produtor concluiu a escrita deste slot.
            let req = unsafe { ptr::read(self.mapping.req_slot_ptr(req_idx)) };
            region
                .req_tail
                .value
                .store(tail.wrapping_add(1), Ordering::Release);

            let (resp, should_shutdown) = self.process_request(&req);

            let region = self.mapping.region();
            loop {
                let r_head = region.resp_head.value.load(Ordering::Relaxed);
                let r_tail = region.resp_tail.value.load(Ordering::Acquire);
                if r_head.wrapping_sub(r_tail) < SHM_RING_CAPACITY as u64 {
                    let resp_idx = (r_head & mask) as usize;
                    // SAFETY: slot livre no anel SPSC de resposta sob propriedade exclusiva da MCU.
                    unsafe {
                        ptr::write(self.mapping.resp_slot_ptr(resp_idx), resp);
                    }
                    region
                        .resp_head
                        .value
                        .store(r_head.wrapping_add(1), Ordering::Release);
                    break;
                }
                std::hint::spin_loop();
            }

            if should_shutdown {
                self.mapping
                    .region()
                    .header
                    .mcu_ready
                    .store(0, Ordering::Release);
                break;
            }
        }
    }

    fn sync_clock(&mut self, now_ns: i64) {
        let delta_ns = now_ns.saturating_sub(self.last_now_ns);
        if delta_ns > 0 {
            let delta_ms = (delta_ns as u64) / 1_000_000;
            if delta_ms > 0 {
                let bounded = delta_ms.min(2_005);
                self.mcu.advance_hardware_timer_ms(bounded);
                self.last_now_ns = now_ns;
                self.drain_audit_and_publish_header();
            }
        }
    }

    fn drain_audit_and_publish_header(&mut self) {
        while self.mcu.drain_next_audit_frame().is_some() {}
        let header = &self.mapping.region().header;
        header
            .watchdog_stage
            .store(self.mcu.stage().as_u8(), Ordering::Release);
        header.contactor_energized.store(
            u8::from(self.mcu.is_contactor_energized()),
            Ordering::Release,
        );
        header
            .uptime_ms
            .store(self.mcu.uptime_ms(), Ordering::Release);
        header
            .authority_violations
            .store(self.mcu.authority_violations(), Ordering::Release);
        header
            .clamp_activations
            .store(self.mcu.clamp_activations(), Ordering::Release);
    }

    fn process_request(&mut self, req: &ShmRequestSlot) -> (ShmResponseSlot, bool) {
        let mut resp = ShmResponseSlot {
            req_id: req.req_id,
            status: ShmResponseStatus::Ok as u8,
            ..ShmResponseSlot::default()
        };

        let Some(op) = ShmRequestOp::from_u8(req.op) else {
            resp.status = ShmResponseStatus::BusError as u8;
            return (resp, false);
        };

        match op {
            ShmRequestOp::Shutdown => {
                self.drain_audit_and_publish_header();
                resp.stage = self.mcu.stage().as_u8();
                resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                resp.mcu_uptime_ms = self.mcu.uptime_ms();
                return (resp, true);
            }
            ShmRequestOp::PhysicalKeyResetEstop => {
                self.mcu.physical_key_reset_estop();
                self.drain_audit_and_publish_header();
                resp.stage = self.mcu.stage().as_u8();
                resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                resp.mcu_uptime_ms = self.mcu.uptime_ms();
                return (resp, false);
            }
            ShmRequestOp::TripHardwareEstop => {
                self.mcu.on_hardware_estop_trip();
                self.drain_audit_and_publish_header();
                resp.stage = self.mcu.stage().as_u8();
                resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                resp.mcu_uptime_ms = self.mcu.uptime_ms();
                return (resp, false);
            }
            ShmRequestOp::AdvanceTimerMs => {
                let stage = self.mcu.advance_hardware_timer_ms(req.timer_ticks_ms);
                self.drain_audit_and_publish_header();
                resp.stage = stage.as_u8();
                resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                resp.mcu_uptime_ms = self.mcu.uptime_ms();
                return (resp, false);
            }
            ShmRequestOp::TickWatchdog => {
                self.sync_clock(req.now_ns);
                self.drain_audit_and_publish_header();
                resp.stage = self.mcu.stage().as_u8();
                resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                resp.mcu_uptime_ms = self.mcu.uptime_ms();
                return (resp, false);
            }
            ShmRequestOp::SendControlFrame => {
                let Some(frame) = req.to_can_fd_frame() else {
                    resp.status = ShmResponseStatus::BusError as u8;
                    return (resp, false);
                };
                self.sync_clock(req.now_ns);
                match self.mcu.handle_can_fd_frame(&frame) {
                    Ok(stage) => {
                        resp.stage = stage.as_u8();
                    }
                    Err(err) => {
                        resp.status = encode_mcu_error(err) as u8;
                    }
                }
                self.drain_audit_and_publish_header();
                resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                resp.mcu_uptime_ms = self.mcu.uptime_ms();
                return (resp, false);
            }
            ShmRequestOp::ExecuteActuationCycle => {
                let Some(frame) = req.to_can_fd_frame() else {
                    resp.status = ShmResponseStatus::BusError as u8;
                    return (resp, false);
                };
                self.sync_clock(req.now_ns);
                let requested: [JointActuationCommand; MCU_DOF_COUNT] =
                    std::array::from_fn(|i| req.requested[i].into());
                let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
                match self
                    .mcu
                    .execute_33dof_cycle(Some(&frame), &requested, &mut clamped_out)
                {
                    Ok(outcome) => {
                        resp.status = ShmResponseStatus::Ok as u8;
                        resp.cycle_seq = outcome.cycle_seq;
                        resp.mcu_uptime_ms = outcome.mcu_uptime_ms;
                        resp.stage = outcome.stage.as_u8();
                        resp.contactor_energized = u8::from(outcome.contactor_energized);
                        resp.actuation_permitted = u8::from(outcome.actuation_permitted);
                        resp.clamped_joints_count = outcome.clamped_joints_count as u8;
                        resp.receipt = outcome.receipt.into();
                        for (dst, src) in resp.clamped.iter_mut().zip(clamped_out.iter()) {
                            *dst = (*src).into();
                        }
                    }
                    Err(err) => {
                        resp.status = encode_mcu_error(err) as u8;
                        resp.stage = self.mcu.stage().as_u8();
                        resp.contactor_energized = u8::from(self.mcu.is_contactor_energized());
                        resp.mcu_uptime_ms = self.mcu.uptime_ms();
                    }
                }
                self.drain_audit_and_publish_header();
                return (resp, false);
            }
        }
    }
}

impl Drop for SharedMemoryMcuServer {
    fn drop(&mut self) {
        self.mapping
            .region()
            .header
            .mcu_ready
            .store(0, Ordering::Release);
        let _ = std::fs::remove_file(&self.handshake_socket_path);
    }
}

fn encode_mcu_error(err: McuCommandError) -> ShmResponseStatus {
    match err {
        McuCommandError::AuthorityViolation(_) => ShmResponseStatus::AuthorityViolation,
        McuCommandError::HardwareEStopActive(_) => ShmResponseStatus::HardwareEStopActive,
        McuCommandError::WatchdogDeEnergized(_) => ShmResponseStatus::WatchdogDeEnergized,
        McuCommandError::InvalidProceedToken => ShmResponseStatus::InvalidProceedToken,
        McuCommandError::NonFiniteCommand => ShmResponseStatus::NonFiniteCommand,
        McuCommandError::DualChannelTorqueRejected(_) => ShmResponseStatus::BusError,
    }
}

fn decode_mcu_error(status: ShmResponseStatus) -> McuTransportError {
    match status {
        ShmResponseStatus::AuthorityViolation => McuTransportError::McuRejected(
            McuCommandError::AuthorityViolation(arkhe_gate::REJECTED_AUTHORITY_VIOLATION),
        ),
        ShmResponseStatus::HardwareEStopActive => McuTransportError::McuRejected(
            McuCommandError::HardwareEStopActive(arkhe_safety_mcu::REJECTED_HARDWARE_ESTOP),
        ),
        ShmResponseStatus::WatchdogDeEnergized => McuTransportError::McuRejected(
            McuCommandError::WatchdogDeEnergized(REJECTED_WATCHDOG_DE_ENERGIZED),
        ),
        ShmResponseStatus::InvalidProceedToken => {
            McuTransportError::McuRejected(McuCommandError::InvalidProceedToken)
        }
        ShmResponseStatus::NonFiniteCommand => {
            McuTransportError::McuRejected(McuCommandError::NonFiniteCommand)
        }
        ShmResponseStatus::BusError | ShmResponseStatus::Ok => {
            McuTransportError::BusError("erro de protocolo no canal SHM MCU".into())
        }
    }
}

/// Transporte lock-free de produção sobre memória compartilhada POSIX (`0o600`) com anel SPSC
/// e handshake inicial autenticado via `SO_PEERCRED` (`arkhe-safety-transport`, `CG-7`).
pub struct SharedMemoryMcuTransport {
    mapping: Arc<ShmMapping>,
    kill_switch: Arc<SharedKillSwitchHandle>,
    mcu_verifying_key: VerifyingKey,
    timeout: Duration,
    next_req_id: AtomicU64,
    ring_producer_lock: Mutex<()>,
}

impl SharedMemoryMcuTransport {
    /// Executa handshake autenticado por `SO_PEERCRED` e Ed25519 via socket Unix restrito (`0o600`),
    /// mapeia a região POSIX SHM e encerra o socket Unix antes de operar no caminho quente lock-free.
    pub fn connect(
        handshake_socket_path: &Path,
        governance_verifying_key: VerifyingKey,
        expected_mcu_verifying_key: VerifyingKey,
        timeout: Duration,
    ) -> Result<Self, McuTransportError> {
        let deadline = Instant::now() + timeout;
        let mut stream = loop {
            match StdUnixStream::connect(handshake_socket_path) {
                Ok(s) => break s,
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(McuTransportError::Disconnected(format!(
                            "falha ao conectar ao socket de handshake MCU {}: {err}",
                            handshake_socket_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let client_nonce = *uuid::Uuid::new_v4().as_bytes();
        let mut nonce32 = [0u8; 32];
        nonce32[0..16].copy_from_slice(&client_nonce);
        nonce32[16..32].copy_from_slice(uuid::Uuid::new_v4().as_bytes());

        let req = ShmHandshakeRequest {
            protocol_version: SHM_PROTOCOL_VERSION,
            dof_count: MCU_DOF_COUNT as u32,
            governance_verifying_key_hex: hex::encode(governance_verifying_key.as_bytes()),
            client_nonce_hex: hex::encode(nonce32),
        };
        let mut payload = serde_json::to_vec(&req).map_err(|e| {
            McuTransportError::BusError(format!("falha ao serializar handshake SHM: {e}"))
        })?;
        payload.push(b'\n');
        stream.write_all(&payload).map_err(|e| {
            McuTransportError::Disconnected(format!("falha ao enviar handshake SHM: {e}"))
        })?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let read_len = reader.read_line(&mut line).map_err(|e| {
            McuTransportError::Disconnected(format!("falha ao ler resposta de handshake SHM: {e}"))
        })?;
        if read_len == 0 {
            return Err(McuTransportError::Disconnected(
                "servidor MCU encerrou handshake sem resposta".into(),
            ));
        }

        let resp: ShmHandshakeResponse = serde_json::from_str(line.trim()).map_err(|e| {
            McuTransportError::BusError(format!("resposta JSON inválida no handshake SHM: {e}"))
        })?;
        if !resp.ok {
            return Err(McuTransportError::BusError(
                resp.error
                    .unwrap_or_else(|| "handshake SHM rejeitado pela MCU".into()),
            ));
        }
        if resp.protocol_version != SHM_PROTOCOL_VERSION || resp.dof_count != MCU_DOF_COUNT as u32 {
            return Err(McuTransportError::BusError(
                "versão ou DOF incompatível na resposta de handshake SHM".into(),
            ));
        }

        let server_vk = parse_verifying_key_hex(&resp.mcu_verifying_key_hex).map_err(|e| {
            McuTransportError::BusError(format!("chave pública MCU inválida no handshake: {e}"))
        })?;
        if server_vk != expected_mcu_verifying_key {
            return Err(McuTransportError::BusError(
                "chave pública Ed25519 da MCU diverge da chave esperada".into(),
            ));
        }

        let sig_bytes = hex::decode(resp.signature_hex.trim()).map_err(|e| {
            McuTransportError::BusError(format!("assinatura hex inválida no handshake: {e}"))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            McuTransportError::BusError("assinatura de handshake deve possuir 64 bytes".into())
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = handshake_signing_message(
            resp.protocol_version,
            resp.dof_count,
            &resp.shm_name,
            &nonce32,
        );
        expected_mcu_verifying_key.verify(&msg, &sig).map_err(|_| {
            McuTransportError::BusError("assinatura Ed25519 do handshake SHM inválida".into())
        })?;

        // Fecha o socket Unix antes de abrir a região SHM.
        drop(reader);

        let mapping = Arc::new(ShmMapping::open_existing(&resp.shm_name)?);
        if mapping.region().header.mcu_verifying_key != expected_mcu_verifying_key.to_bytes() {
            return Err(McuTransportError::BusError(
                "chave pública no cabeçalho SHM diverge da chave autenticada no handshake".into(),
            ));
        }
        let kill_switch = Arc::new(SharedKillSwitchHandle::from_mapping(Arc::clone(&mapping)));

        Ok(Self {
            mapping,
            kill_switch,
            mcu_verifying_key: expected_mcu_verifying_key,
            timeout,
            next_req_id: AtomicU64::new(1),
            ring_producer_lock: Mutex::new(()),
        })
    }

    pub fn shm_name(&self) -> &str {
        &self.mapping.shm_name
    }

    pub fn kill_switch_handle(&self) -> Arc<SharedKillSwitchHandle> {
        Arc::clone(&self.kill_switch)
    }

    pub fn physical_key_reset_estop(&self) -> Result<WatchdogStage, McuTransportError> {
        let req = ShmRequestSlot {
            req_id: self.next_req_id.fetch_add(1, Ordering::Relaxed),
            op: ShmRequestOp::PhysicalKeyResetEstop as u8,
            ..ShmRequestSlot::default()
        };
        let resp = self.exchange(req)?;
        Ok(decode_watchdog_stage(resp.stage))
    }

    pub fn trip_hardware_estop(&self) -> Result<WatchdogStage, McuTransportError> {
        let req = ShmRequestSlot {
            req_id: self.next_req_id.fetch_add(1, Ordering::Relaxed),
            op: ShmRequestOp::TripHardwareEstop as u8,
            ..ShmRequestSlot::default()
        };
        let resp = self.exchange(req)?;
        Ok(decode_watchdog_stage(resp.stage))
    }

    pub fn shutdown_server(&self) -> Result<(), McuTransportError> {
        let req = ShmRequestSlot {
            req_id: self.next_req_id.fetch_add(1, Ordering::Relaxed),
            op: ShmRequestOp::Shutdown as u8,
            ..ShmRequestSlot::default()
        };
        let _ = self.exchange(req)?;
        Ok(())
    }

    fn ensure_ready(&self) -> Result<(), McuTransportError> {
        if self
            .mapping
            .region()
            .header
            .mcu_ready
            .load(Ordering::Acquire)
            == 0
        {
            return Err(McuTransportError::Disconnected(
                "processo MCU isolado desconectado do canal SHM".into(),
            ));
        }
        Ok(())
    }

    fn exchange(&self, req: ShmRequestSlot) -> Result<ShmResponseSlot, McuTransportError> {
        self.ensure_ready()?;
        let _guard = self.ring_producer_lock.lock().map_err(|_| {
            McuTransportError::BusError("lock produtor do anel SPSC SHM envenenado".into())
        })?;
        let mask = (SHM_RING_CAPACITY - 1) as u64;
        let region = self.mapping.region();
        let deadline = Instant::now() + self.timeout;

        loop {
            self.ensure_ready()?;
            let head = region.req_head.value.load(Ordering::Relaxed);
            let tail = region.req_tail.value.load(Ordering::Acquire);
            if head.wrapping_sub(tail) < SHM_RING_CAPACITY as u64 {
                let idx = (head & mask) as usize;
                // SAFETY: slot livre sob propriedade exclusiva do produtor SPSC.
                unsafe {
                    ptr::write(self.mapping.req_slot_ptr(idx), req);
                }
                region
                    .req_head
                    .value
                    .store(head.wrapping_add(1), Ordering::Release);
                break;
            }
            if Instant::now() >= deadline {
                return Err(McuTransportError::Timeout(
                    "timeout aguardando slot livre no anel SPSC SHM".into(),
                ));
            }
            std::hint::spin_loop();
        }

        let mut spins = 0u32;
        loop {
            let r_head = region.resp_head.value.load(Ordering::Acquire);
            let r_tail = region.resp_tail.value.load(Ordering::Relaxed);
            if r_head != r_tail {
                let idx = (r_tail & mask) as usize;
                // SAFETY: `r_head > r_tail` com `Acquire` garante escrita completa pela MCU.
                let resp = unsafe { ptr::read(self.mapping.resp_slot_ptr(idx)) };
                region
                    .resp_tail
                    .value
                    .store(r_tail.wrapping_add(1), Ordering::Release);
                if resp.req_id != req.req_id {
                    return Err(McuTransportError::BusError(format!(
                        "dessincronização de req_id no anel SPSC SHM: esperado {}, obtido {}",
                        req.req_id, resp.req_id
                    )));
                }
                return Ok(resp);
            }
            if region.header.mcu_ready.load(Ordering::Acquire) == 0 {
                return Err(McuTransportError::Disconnected(
                    "processo MCU isolado encerrou durante operação SHM".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(McuTransportError::Timeout(
                    "timeout aguardando EtherCatMailboxReceipt no anel SPSC SHM".into(),
                ));
            }
            spins = spins.saturating_add(1);
            if spins < 512 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
    }
}

impl McuTransport for SharedMemoryMcuTransport {
    fn health_check(&self) -> Result<(), McuTransportError> {
        self.ensure_ready()
    }

    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], McuTransportError> {
        self.ensure_ready()?;
        let header = &self.mapping.region().header;
        Ok(std::array::from_fn(|i| header.joint_limits[i].into()))
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, McuTransportError> {
        self.ensure_ready()?;
        let raw = self
            .mapping
            .region()
            .header
            .watchdog_stage
            .load(Ordering::Acquire);
        Ok(decode_watchdog_stage(raw))
    }

    fn authority_violations(&self) -> Result<u64, McuTransportError> {
        self.ensure_ready()?;
        Ok(self
            .mapping
            .region()
            .header
            .authority_violations
            .load(Ordering::Acquire))
    }

    fn clamp_activations(&self) -> Result<u64, McuTransportError> {
        self.ensure_ready()?;
        Ok(self
            .mapping
            .region()
            .header
            .clamp_activations
            .load(Ordering::Acquire))
    }

    fn mcu_verifying_key(&self) -> Result<VerifyingKey, McuTransportError> {
        self.ensure_ready()?;
        Ok(self.mcu_verifying_key)
    }

    fn uptime_ms(&self) -> Result<u64, McuTransportError> {
        self.ensure_ready()?;
        Ok(self
            .mapping
            .region()
            .header
            .uptime_ms
            .load(Ordering::Acquire))
    }

    fn send_control_frame(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<WatchdogStage, McuTransportError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let slot = ShmRequestSlot::from_can_fd_frame(
            req_id,
            ShmRequestOp::SendControlFrame,
            frame,
            None,
            now_ns,
        );
        let resp = self.exchange(slot)?;
        let status = ShmResponseStatus::from_u8(resp.status).unwrap_or(ShmResponseStatus::BusError);
        if status != ShmResponseStatus::Ok {
            return Err(decode_mcu_error(status));
        }
        Ok(decode_watchdog_stage(resp.stage))
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, McuTransportError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let slot = ShmRequestSlot {
            req_id,
            now_ns,
            op: ShmRequestOp::TickWatchdog as u8,
            ..ShmRequestSlot::default()
        };
        let resp = self.exchange(slot)?;
        let status = ShmResponseStatus::from_u8(resp.status).unwrap_or(ShmResponseStatus::BusError);
        if status != ShmResponseStatus::Ok {
            return Err(decode_mcu_error(status));
        }
        Ok(decode_watchdog_stage(resp.stage))
    }

    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        now_ns: i64,
    ) -> Result<(CycleOutcome, [ClampedJointCommand; MCU_DOF_COUNT]), McuTransportError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let slot = ShmRequestSlot::from_can_fd_frame(
            req_id,
            ShmRequestOp::ExecuteActuationCycle,
            frame,
            Some(requested),
            now_ns,
        );
        let resp = self.exchange(slot)?;
        let status = ShmResponseStatus::from_u8(resp.status).unwrap_or(ShmResponseStatus::BusError);
        if status != ShmResponseStatus::Ok {
            return Err(decode_mcu_error(status));
        }
        let outcome = CycleOutcome {
            cycle_seq: resp.cycle_seq,
            mcu_uptime_ms: resp.mcu_uptime_ms,
            stage: decode_watchdog_stage(resp.stage),
            contactor_energized: resp.contactor_energized != 0,
            clamped_joints_count: resp.clamped_joints_count as usize,
            actuation_permitted: resp.actuation_permitted != 0,
            receipt: resp.receipt.into(),
        };
        let clamped: [ClampedJointCommand; MCU_DOF_COUNT] =
            std::array::from_fn(|i| resp.clamped[i].into_clamped());
        Ok((outcome, clamped))
    }

    fn shared_kill_switch(&self) -> Option<Arc<SharedKillSwitchHandle>> {
        Some(Arc::clone(&self.kill_switch))
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn shm_binary_layout_is_versioned_and_cache_line_aligned() {
        assert_eq!(&SHM_MAGIC, b"ARKHMCU1");
        assert_eq!(SHM_PROTOCOL_VERSION, 1);
        assert!(SHM_RING_CAPACITY.is_power_of_two());
        assert_eq!(align_of::<ShmHeader>(), 64);
        assert_eq!(align_of::<CacheLinePaddedAtomicU64>(), 64);
        assert_eq!(align_of::<ShmRequestSlot>(), 64);
        assert_eq!(align_of::<ShmResponseSlot>(), 64);
        assert_eq!(align_of::<ShmRingRegion>(), 64);
        assert!(size_of::<ShmRingRegion>() >= size_of::<ShmHeader>());
    }

    #[test]
    fn shm_wire_structs_roundtrip_can_fd_frame_and_receipt() {
        let token = ProceedToken {
            intent_digest: [0x11; 32],
            policy_digest: [0x22; 32],
            nonce: 42,
            issued_at_ms: 100,
            expires_at_ms: 5_100,
            signature: [0x33; 64],
        };
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 7,
            intent_digest: [0x11; 32],
            proceed_token: Some(token),
        };
        let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
        requested[32] = JointActuationCommand {
            joint_index: 32,
            torque_nm: 12.5,
            velocity_radps: 1.25,
            position_rad: -0.5,
        };
        let slot = ShmRequestSlot::from_can_fd_frame(
            99,
            ShmRequestOp::ExecuteActuationCycle,
            &frame,
            Some(&requested),
            123_456,
        );
        let decoded_frame = slot.to_can_fd_frame().expect("roundtrip CanFdIntentFrame");
        assert_eq!(decoded_frame, frame);
        let decoded_joint: JointActuationCommand = slot.requested[32].into();
        assert_eq!(decoded_joint, requested[32]);

        let receipt = EtherCatMailboxReceipt {
            cycle_seq: 11,
            mcu_uptime_ms: 250,
            intent_digest: [0x11; 32],
            stage: WatchdogStage::Nominal,
            estop_tripped: false,
            contactor_energized: true,
            clamped_joints_count: 1,
            actuation_permitted: true,
            mcu_signature: [0x77; 64],
        };
        let shm_receipt: ShmEtherCatMailboxReceipt = receipt.into();
        let decoded_receipt: EtherCatMailboxReceipt = shm_receipt.into();
        assert_eq!(decoded_receipt, receipt);
    }
}
