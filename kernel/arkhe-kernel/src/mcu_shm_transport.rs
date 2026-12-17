//! Contrato binário versionado e transporte lock-free em memória compartilhada POSIX (`shm`)
//! com anel SPSC entre `McuSafetyPlaneClient` e processo MCU isolado (`CG-7`).
//!
//! Todo código `unsafe` de `shm_open`/`mmap`/`munmap`/`shm_unlink` permanece encapsulado
//! exclusivamente neste módulo, preservando `#![deny(unsafe_code)]` em `lib.rs` e
//! `#![forbid(unsafe_code)]` em `arkhe-safety-transport`.

use arkhe_gate::{SafetyLimits, WatchdogStage};
use arkhe_safety_mcu::{
    CanFdCommandKind, CanFdIntentFrame, ClampedJointCommand, EtherCatMailboxReceipt,
    JointActuationCommand, ProceedToken, DOF_COUNT as MCU_DOF_COUNT,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, AtomicU8};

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

/// Transporte lock-free sobre memória compartilhada POSIX (`0o600`) com anel SPSC (`CG-7`).
///
/// A implementação completa do canal POSIX SHM e handshake `SO_PEERCRED` é conectada no Commit 3.
pub struct SharedMemoryMcuTransport {
    _private: (),
}

impl crate::authorized_action_executor::McuTransport for SharedMemoryMcuTransport {
    fn health_check(&self) -> Result<(), crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn joint_limits(
        &self,
    ) -> Result<[SafetyLimits; MCU_DOF_COUNT], crate::authorized_action_executor::McuTransportError>
    {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn watchdog_stage(
        &self,
    ) -> Result<WatchdogStage, crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn authority_violations(
        &self,
    ) -> Result<u64, crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn clamp_activations(
        &self,
    ) -> Result<u64, crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn mcu_verifying_key(
        &self,
    ) -> Result<ed25519_dalek::VerifyingKey, crate::authorized_action_executor::McuTransportError>
    {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn uptime_ms(&self) -> Result<u64, crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn send_control_frame(
        &self,
        _frame: &CanFdIntentFrame,
        _now_ns: i64,
    ) -> Result<WatchdogStage, crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn tick_watchdog(
        &self,
        _now_ns: i64,
    ) -> Result<WatchdogStage, crate::authorized_action_executor::McuTransportError> {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
    }

    fn execute_actuation_cycle(
        &self,
        _frame: &CanFdIntentFrame,
        _requested: &[JointActuationCommand; MCU_DOF_COUNT],
        _now_ns: i64,
    ) -> Result<
        (
            arkhe_safety_mcu::CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
        ),
        crate::authorized_action_executor::McuTransportError,
    > {
        Err(
            crate::authorized_action_executor::McuTransportError::Disconnected(
                "canal SHM MCU ainda não conectado".into(),
            ),
        )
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
