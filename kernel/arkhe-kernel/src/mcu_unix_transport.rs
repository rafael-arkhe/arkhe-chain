//! Transporte IPC de produção sobre Unix Domain Socket (`0o600` + `SO_PEERCRED`) para isolamento
//! real de processo da MCU de segurança (`CG-7`).
//!
//! Reutiliza integralmente `arkhe-safety-transport` para:
//! - restrição e verificação de permissões `0o600` (`bind_restricted_unix_listener`);
//! - autenticação de credenciais de kernel `SO_PEERCRED` (`PeerUidPolicy`, `read_peer_credentials`);
//! - carregamento obrigatório e fail-closed de chaves Ed25519 (`load_required_signing_key`,
//!   `load_required_verifying_key`).

use crate::authorized_action_executor::{McuSafetyPlaneClient, McuTransport, McuTransportError};
use arkhe_gate::{SafetyLimits, WatchdogStage};
use arkhe_safety_mcu::{
    ActuatorTopology, BrakeState, CanFdCommandKind, CanFdIntentFrame, ClampedJointCommand,
    CycleOutcome, DualChannelAdmitReceipt, DualChannelTorqueSample, EtherCatMailboxReceipt,
    HardwareEStopState, JointActuationCommand, McuCommandError, ProceedToken, SafetyLayerDecision,
    SafetyLayerViolation, SafetyMcuController, TorqueChannelKind, TorqueChannelReading,
    DOF_COUNT as MCU_DOF_COUNT, REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP,
    REJECTED_WATCHDOG_DE_ENERGIZED,
};
use arkhe_safety_transport::{
    load_required_signing_key, load_required_verifying_key, PeerUidPolicy, TransportError,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Variável de ambiente padrão para a seed Ed25519 de governança (hexadecimal).
pub const MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV: &str = "ARKHE_MCU_GOVERNANCE_SIGNING_KEY_HEX";
/// Variável de ambiente padrão para o arquivo de seed Ed25519 de governança.
pub const MCU_GOVERNANCE_SIGNING_KEY_FILE_ENV: &str = "ARKHE_MCU_GOVERNANCE_SIGNING_KEY_FILE";
/// Variável de ambiente padrão para a chave pública Ed25519 da MCU (hexadecimal).
pub const MCU_VERIFYING_KEY_HEX_ENV: &str = "ARKHE_MCU_VERIFYING_KEY_HEX";
/// Variável de ambiente padrão para o arquivo de chave pública Ed25519 da MCU.
pub const MCU_VERIFYING_KEY_FILE_ENV: &str = "ARKHE_MCU_VERIFYING_KEY_FILE";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireSafetyLimits {
    max_torque_nm: f64,
    max_velocity_radps: f64,
    min_position_rad: f64,
    max_position_rad: f64,
}

impl From<SafetyLimits> for WireSafetyLimits {
    fn from(v: SafetyLimits) -> Self {
        Self {
            max_torque_nm: v.max_torque_nm(),
            max_velocity_radps: v.max_velocity_radps(),
            min_position_rad: v.min_position_rad(),
            max_position_rad: v.max_position_rad(),
        }
    }
}

impl From<WireSafetyLimits> for SafetyLimits {
    fn from(v: WireSafetyLimits) -> Self {
        SafetyLimits::new(
            v.max_torque_nm,
            v.max_velocity_radps,
            v.min_position_rad,
            v.max_position_rad,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireProceedToken {
    intent_digest: [u8; 32],
    policy_digest: [u8; 32],
    nonce: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: Vec<u8>,
}

impl From<ProceedToken> for WireProceedToken {
    fn from(t: ProceedToken) -> Self {
        Self {
            intent_digest: t.intent_digest,
            policy_digest: t.policy_digest,
            nonce: t.nonce,
            issued_at_ms: t.issued_at_ms,
            expires_at_ms: t.expires_at_ms,
            signature: t.signature.to_vec(),
        }
    }
}

impl TryFrom<WireProceedToken> for ProceedToken {
    type Error = String;
    fn try_from(t: WireProceedToken) -> Result<Self, Self::Error> {
        let signature: [u8; 64] = t
            .signature
            .try_into()
            .map_err(|_| "assinatura ProceedToken inválida no wire".to_owned())?;
        Ok(Self {
            intent_digest: t.intent_digest,
            policy_digest: t.policy_digest,
            nonce: t.nonce,
            issued_at_ms: t.issued_at_ms,
            expires_at_ms: t.expires_at_ms,
            signature,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireCanFdIntentFrame {
    kind: u8,
    sequence: u64,
    intent_digest: [u8; 32],
    proceed_token: Option<WireProceedToken>,
}

impl From<&CanFdIntentFrame> for WireCanFdIntentFrame {
    fn from(f: &CanFdIntentFrame) -> Self {
        Self {
            kind: f.kind as u8,
            sequence: f.sequence,
            intent_digest: f.intent_digest,
            proceed_token: f.proceed_token.map(WireProceedToken::from),
        }
    }
}

impl TryFrom<WireCanFdIntentFrame> for CanFdIntentFrame {
    type Error = String;
    fn try_from(f: WireCanFdIntentFrame) -> Result<Self, Self::Error> {
        let kind = match f.kind {
            1 => CanFdCommandKind::Heartbeat,
            2 => CanFdCommandKind::Actuate33Dof,
            3 => CanFdCommandKind::DisableSafetyPlane,
            4 => CanFdCommandKind::ModifyLimits,
            5 => CanFdCommandKind::ConfirmStablePosture,
            other => return Err(format!("CanFdCommandKind desconhecido: {other}")),
        };
        let proceed_token = match f.proceed_token {
            Some(tok) => Some(ProceedToken::try_from(tok)?),
            None => None,
        };
        Ok(Self {
            kind,
            sequence: f.sequence,
            intent_digest: f.intent_digest,
            proceed_token,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireJointCommand {
    joint_index: u8,
    torque_nm: f64,
    velocity_radps: f64,
    position_rad: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireClampedJoint {
    joint_index: u8,
    torque_nm: f64,
    velocity_radps: f64,
    position_rad: f64,
    stage: u8,
    was_clamped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireReceipt {
    cycle_seq: u64,
    mcu_uptime_ms: u64,
    intent_digest: [u8; 32],
    stage: u8,
    estop_tripped: bool,
    contactor_energized: bool,
    clamped_joints_count: u8,
    actuation_permitted: bool,
    mcu_signature: Vec<u8>,
}

impl From<EtherCatMailboxReceipt> for WireReceipt {
    fn from(r: EtherCatMailboxReceipt) -> Self {
        Self {
            cycle_seq: r.cycle_seq,
            mcu_uptime_ms: r.mcu_uptime_ms,
            intent_digest: r.intent_digest,
            stage: r.stage.as_u8(),
            estop_tripped: r.estop_tripped,
            contactor_energized: r.contactor_energized,
            clamped_joints_count: r.clamped_joints_count,
            actuation_permitted: r.actuation_permitted,
            mcu_signature: r.mcu_signature.to_vec(),
        }
    }
}

impl TryFrom<WireReceipt> for EtherCatMailboxReceipt {
    type Error = String;
    fn try_from(r: WireReceipt) -> Result<Self, Self::Error> {
        let stage = stage_from_u8(r.stage)?;
        let mcu_signature: [u8; 64] = r
            .mcu_signature
            .try_into()
            .map_err(|_| "assinatura EtherCatMailboxReceipt inválida no wire".to_owned())?;
        Ok(Self {
            cycle_seq: r.cycle_seq,
            mcu_uptime_ms: r.mcu_uptime_ms,
            intent_digest: r.intent_digest,
            stage,
            estop_tripped: r.estop_tripped,
            contactor_energized: r.contactor_energized,
            clamped_joints_count: r.clamped_joints_count,
            actuation_permitted: r.actuation_permitted,
            mcu_signature,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireCycleOutcome {
    cycle_seq: u64,
    mcu_uptime_ms: u64,
    stage: u8,
    contactor_energized: bool,
    clamped_joints_count: usize,
    actuation_permitted: bool,
    receipt: WireReceipt,
}

impl From<CycleOutcome> for WireCycleOutcome {
    fn from(o: CycleOutcome) -> Self {
        Self {
            cycle_seq: o.cycle_seq,
            mcu_uptime_ms: o.mcu_uptime_ms,
            stage: o.stage.as_u8(),
            contactor_energized: o.contactor_energized,
            clamped_joints_count: o.clamped_joints_count,
            actuation_permitted: o.actuation_permitted,
            receipt: WireReceipt::from(o.receipt),
        }
    }
}

impl TryFrom<WireCycleOutcome> for CycleOutcome {
    type Error = String;
    fn try_from(o: WireCycleOutcome) -> Result<Self, Self::Error> {
        Ok(Self {
            cycle_seq: o.cycle_seq,
            mcu_uptime_ms: o.mcu_uptime_ms,
            stage: stage_from_u8(o.stage)?,
            contactor_energized: o.contactor_energized,
            clamped_joints_count: o.clamped_joints_count,
            actuation_permitted: o.actuation_permitted,
            receipt: EtherCatMailboxReceipt::try_from(o.receipt)?,
        })
    }
}

fn stage_from_u8(raw: u8) -> Result<WatchdogStage, String> {
    match raw {
        0 => Ok(WatchdogStage::Nominal),
        1 => Ok(WatchdogStage::ActiveStop),
        2 => Ok(WatchdogStage::GuidedFalling),
        3 => Ok(WatchdogStage::DeEnergized),
        other => Err(format!("WatchdogStage inválido no wire: {other}")),
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum WireBrakeState {
    Released,
    Engaged,
    Faulted,
}

impl From<BrakeState> for WireBrakeState {
    fn from(v: BrakeState) -> Self {
        match v {
            BrakeState::Released => Self::Released,
            BrakeState::Engaged => Self::Engaged,
            BrakeState::Faulted => Self::Faulted,
        }
    }
}

impl From<WireBrakeState> for BrakeState {
    fn from(v: WireBrakeState) -> Self {
        match v {
            WireBrakeState::Released => Self::Released,
            WireBrakeState::Engaged => Self::Engaged,
            WireBrakeState::Faulted => Self::Faulted,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum WireHardwareEStopState {
    Released,
    Tripped,
}

impl From<HardwareEStopState> for WireHardwareEStopState {
    fn from(v: HardwareEStopState) -> Self {
        match v {
            HardwareEStopState::Released => Self::Released,
            HardwareEStopState::Tripped => Self::Tripped,
        }
    }
}

impl From<WireHardwareEStopState> for HardwareEStopState {
    fn from(v: WireHardwareEStopState) -> Self {
        match v {
            WireHardwareEStopState::Released => Self::Released,
            WireHardwareEStopState::Tripped => Self::Tripped,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum WireActuatorTopology {
    Qdd,
    Sea,
}

impl From<ActuatorTopology> for WireActuatorTopology {
    fn from(v: ActuatorTopology) -> Self {
        match v {
            ActuatorTopology::Qdd => Self::Qdd,
            ActuatorTopology::Sea => Self::Sea,
        }
    }
}

impl From<WireActuatorTopology> for ActuatorTopology {
    fn from(v: WireActuatorTopology) -> Self {
        match v {
            WireActuatorTopology::Qdd => Self::Qdd,
            WireActuatorTopology::Sea => Self::Sea,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum WireTorqueChannelKind {
    MotorCurrent,
    JointTorqueStrainGauge,
    SpringDeflection,
    PositionEncoder,
    JointStrainGauge,
    PositionEncoderOnly,
}

impl From<TorqueChannelKind> for WireTorqueChannelKind {
    fn from(v: TorqueChannelKind) -> Self {
        match v {
            TorqueChannelKind::MotorCurrent => Self::MotorCurrent,
            TorqueChannelKind::JointTorqueStrainGauge => Self::JointTorqueStrainGauge,
            TorqueChannelKind::SpringDeflection => Self::SpringDeflection,
            TorqueChannelKind::PositionEncoder => Self::PositionEncoder,
            TorqueChannelKind::JointStrainGauge => Self::JointStrainGauge,
            TorqueChannelKind::PositionEncoderOnly => Self::PositionEncoderOnly,
        }
    }
}

impl From<WireTorqueChannelKind> for TorqueChannelKind {
    fn from(v: WireTorqueChannelKind) -> Self {
        match v {
            WireTorqueChannelKind::MotorCurrent => Self::MotorCurrent,
            WireTorqueChannelKind::JointTorqueStrainGauge => Self::JointTorqueStrainGauge,
            WireTorqueChannelKind::SpringDeflection => Self::SpringDeflection,
            WireTorqueChannelKind::PositionEncoder => Self::PositionEncoder,
            WireTorqueChannelKind::JointStrainGauge => Self::JointStrainGauge,
            WireTorqueChannelKind::PositionEncoderOnly => Self::PositionEncoderOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct WireTorqueChannelReading {
    kind: WireTorqueChannelKind,
    torque_nm: f64,
    raw_adc_counts: i32,
    valid: bool,
}

impl From<TorqueChannelReading> for WireTorqueChannelReading {
    fn from(r: TorqueChannelReading) -> Self {
        Self {
            kind: WireTorqueChannelKind::from(r.kind),
            torque_nm: r.torque_nm,
            raw_adc_counts: r.raw_adc_counts,
            valid: r.valid,
        }
    }
}

impl From<WireTorqueChannelReading> for TorqueChannelReading {
    fn from(r: WireTorqueChannelReading) -> Self {
        Self {
            kind: TorqueChannelKind::from(r.kind),
            torque_nm: r.torque_nm,
            raw_adc_counts: r.raw_adc_counts,
            valid: r.valid,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct WireDualChannelTorqueSample {
    joint_index: u8,
    topology: WireActuatorTopology,
    primary: WireTorqueChannelReading,
    secondary: WireTorqueChannelReading,
    sampled_at_us: u64,
}

impl From<DualChannelTorqueSample> for WireDualChannelTorqueSample {
    fn from(s: DualChannelTorqueSample) -> Self {
        Self {
            joint_index: s.joint_index,
            topology: WireActuatorTopology::from(s.topology),
            primary: WireTorqueChannelReading::from(s.primary),
            secondary: WireTorqueChannelReading::from(s.secondary),
            sampled_at_us: s.sampled_at_us,
        }
    }
}

impl From<WireDualChannelTorqueSample> for DualChannelTorqueSample {
    fn from(s: WireDualChannelTorqueSample) -> Self {
        Self {
            joint_index: s.joint_index,
            topology: ActuatorTopology::from(s.topology),
            primary: TorqueChannelReading::from(s.primary),
            secondary: TorqueChannelReading::from(s.secondary),
            sampled_at_us: s.sampled_at_us,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct WireDualChannelAdmitReceipt {
    decision: u8,
    receipt_hash: [u8; 32],
    verified_joints: usize,
    max_divergence_nm: f64,
    max_sample_age_us: u64,
    verified_at_us: u64,
}

impl From<DualChannelAdmitReceipt> for WireDualChannelAdmitReceipt {
    fn from(r: DualChannelAdmitReceipt) -> Self {
        Self {
            decision: r.decision as u8,
            receipt_hash: r.receipt_hash,
            verified_joints: r.verified_joints,
            max_divergence_nm: r.max_divergence_nm,
            max_sample_age_us: r.max_sample_age_us,
            verified_at_us: r.verified_at_us,
        }
    }
}

impl TryFrom<WireDualChannelAdmitReceipt> for DualChannelAdmitReceipt {
    type Error = String;
    fn try_from(r: WireDualChannelAdmitReceipt) -> Result<Self, Self::Error> {
        let decision = match r.decision {
            1 => SafetyLayerDecision::Admit,
            other => {
                return Err(format!(
                    "SafetyLayerDecision inválido no wire ADR-001: {other}"
                ))
            }
        };
        if r.verified_joints != MCU_DOF_COUNT {
            return Err(format!(
                "quantidade inválida de juntas verificadas no recibo ADR-001: esperado {MCU_DOF_COUNT}, obtido {}",
                r.verified_joints
            ));
        }
        Ok(Self {
            decision,
            receipt_hash: r.receipt_hash,
            verified_joints: r.verified_joints,
            max_divergence_nm: r.max_divergence_nm,
            max_sample_age_us: r.max_sample_age_us,
            verified_at_us: r.verified_at_us,
        })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum WireSafetyLayerViolation {
    BrakeOrEStopBlocked {
        estop: WireHardwareEStopState,
        brake: WireBrakeState,
    },
    PrimaryChannelInvalid {
        joint_index: u8,
        kind: WireTorqueChannelKind,
    },
    SecondaryChannelInvalid {
        joint_index: u8,
        kind: WireTorqueChannelKind,
    },
    CrossCheckDivergence {
        joint_index: u8,
        divergence_nm_bits: u64,
        tolerance_nm_bits: u64,
    },
    TorqueLimitExceeded {
        joint_index: u8,
        measured_nm_bits: u64,
        max_torque_nm_bits: u64,
    },
    ToctouStaleSample {
        joint_index: u8,
        age_us: u64,
        max_age_us: u64,
    },
}

impl From<SafetyLayerViolation> for WireSafetyLayerViolation {
    fn from(v: SafetyLayerViolation) -> Self {
        match v {
            SafetyLayerViolation::BrakeOrEStopBlocked { estop, brake } => {
                Self::BrakeOrEStopBlocked {
                    estop: WireHardwareEStopState::from(estop),
                    brake: WireBrakeState::from(brake),
                }
            }
            SafetyLayerViolation::PrimaryChannelInvalid { joint_index, kind } => {
                Self::PrimaryChannelInvalid {
                    joint_index,
                    kind: WireTorqueChannelKind::from(kind),
                }
            }
            SafetyLayerViolation::SecondaryChannelInvalid { joint_index, kind } => {
                Self::SecondaryChannelInvalid {
                    joint_index,
                    kind: WireTorqueChannelKind::from(kind),
                }
            }
            SafetyLayerViolation::CrossCheckDivergence {
                joint_index,
                divergence_nm,
                tolerance_nm,
            } => Self::CrossCheckDivergence {
                joint_index,
                divergence_nm_bits: divergence_nm.to_bits(),
                tolerance_nm_bits: tolerance_nm.to_bits(),
            },
            SafetyLayerViolation::TorqueLimitExceeded {
                joint_index,
                measured_nm,
                max_torque_nm,
            } => Self::TorqueLimitExceeded {
                joint_index,
                measured_nm_bits: measured_nm.to_bits(),
                max_torque_nm_bits: max_torque_nm.to_bits(),
            },
            SafetyLayerViolation::ToctouStaleSample {
                joint_index,
                age_us,
                max_age_us,
            } => Self::ToctouStaleSample {
                joint_index,
                age_us,
                max_age_us,
            },
        }
    }
}

impl From<WireSafetyLayerViolation> for SafetyLayerViolation {
    fn from(v: WireSafetyLayerViolation) -> Self {
        match v {
            WireSafetyLayerViolation::BrakeOrEStopBlocked { estop, brake } => {
                Self::BrakeOrEStopBlocked {
                    estop: HardwareEStopState::from(estop),
                    brake: BrakeState::from(brake),
                }
            }
            WireSafetyLayerViolation::PrimaryChannelInvalid { joint_index, kind } => {
                Self::PrimaryChannelInvalid {
                    joint_index,
                    kind: TorqueChannelKind::from(kind),
                }
            }
            WireSafetyLayerViolation::SecondaryChannelInvalid { joint_index, kind } => {
                Self::SecondaryChannelInvalid {
                    joint_index,
                    kind: TorqueChannelKind::from(kind),
                }
            }
            WireSafetyLayerViolation::CrossCheckDivergence {
                joint_index,
                divergence_nm_bits,
                tolerance_nm_bits,
            } => Self::CrossCheckDivergence {
                joint_index,
                divergence_nm: f64::from_bits(divergence_nm_bits),
                tolerance_nm: f64::from_bits(tolerance_nm_bits),
            },
            WireSafetyLayerViolation::TorqueLimitExceeded {
                joint_index,
                measured_nm_bits,
                max_torque_nm_bits,
            } => Self::TorqueLimitExceeded {
                joint_index,
                measured_nm: f64::from_bits(measured_nm_bits),
                max_torque_nm: f64::from_bits(max_torque_nm_bits),
            },
            WireSafetyLayerViolation::ToctouStaleSample {
                joint_index,
                age_us,
                max_age_us,
            } => Self::ToctouStaleSample {
                joint_index,
                age_us,
                max_age_us,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WireMcuError {
    AuthorityViolation,
    HardwareEStopActive,
    WatchdogDeEnergized,
    InvalidProceedToken,
    NonFiniteCommand,
    DualChannelTorqueRejected(WireSafetyLayerViolation),
    BusError(String),
}

impl From<McuCommandError> for WireMcuError {
    fn from(err: McuCommandError) -> Self {
        match err {
            McuCommandError::AuthorityViolation(_) => Self::AuthorityViolation,
            McuCommandError::HardwareEStopActive(_) => Self::HardwareEStopActive,
            McuCommandError::WatchdogDeEnergized(_) => Self::WatchdogDeEnergized,
            McuCommandError::InvalidProceedToken => Self::InvalidProceedToken,
            McuCommandError::NonFiniteCommand => Self::NonFiniteCommand,
            McuCommandError::DualChannelTorqueRejected(v) => {
                Self::DualChannelTorqueRejected(WireSafetyLayerViolation::from(v))
            }
        }
    }
}

impl From<WireMcuError> for McuTransportError {
    fn from(err: WireMcuError) -> Self {
        match err {
            WireMcuError::AuthorityViolation => McuTransportError::McuRejected(
                McuCommandError::AuthorityViolation(REJECTED_AUTHORITY_VIOLATION),
            ),
            WireMcuError::HardwareEStopActive => McuTransportError::McuRejected(
                McuCommandError::HardwareEStopActive(REJECTED_HARDWARE_ESTOP),
            ),
            WireMcuError::WatchdogDeEnergized => McuTransportError::McuRejected(
                McuCommandError::WatchdogDeEnergized(REJECTED_WATCHDOG_DE_ENERGIZED),
            ),
            WireMcuError::InvalidProceedToken => {
                McuTransportError::McuRejected(McuCommandError::InvalidProceedToken)
            }
            WireMcuError::NonFiniteCommand => {
                McuTransportError::McuRejected(McuCommandError::NonFiniteCommand)
            }
            WireMcuError::DualChannelTorqueRejected(v) => McuTransportError::McuRejected(
                McuCommandError::DualChannelTorqueRejected(SafetyLayerViolation::from(v)),
            ),
            WireMcuError::BusError(msg) => McuTransportError::BusError(msg),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum McuRpcRequest {
    HealthCheck,
    JointLimits,
    WatchdogStage,
    AuthorityViolations,
    ClampActivations,
    McuVerifyingKey,
    UptimeMs,
    SendControlFrame {
        frame: WireCanFdIntentFrame,
        now_ns: i64,
    },
    TickWatchdog {
        now_ns: i64,
    },
    EstablishSession {
        frame: WireCanFdIntentFrame,
        now_ns: i64,
    },
    ExecuteActuationCycle {
        frame: WireCanFdIntentFrame,
        requested: Vec<WireJointCommand>,
        brake_state: WireBrakeState,
        torque_samples: Vec<WireDualChannelTorqueSample>,
        sample_now_us: u64,
        now_ns: i64,
    },
    ExecuteFastActuationCycle {
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: [u8; 32],
        requested: Vec<WireJointCommand>,
        brake_state: WireBrakeState,
        torque_samples: Vec<WireDualChannelTorqueSample>,
        sample_now_us: u64,
        now_ns: i64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
enum McuRpcResponse {
    Ok,
    JointLimits(Vec<WireSafetyLimits>),
    WatchdogStage(u8),
    Count(u64),
    VerifyingKey([u8; 32]),
    SessionEstablished {
        session_id: u64,
        receipt: WireReceipt,
    },
    ActuationCycle {
        outcome: WireCycleOutcome,
        clamped: Vec<WireClampedJoint>,
        admit_receipt: WireDualChannelAdmitReceipt,
    },
    Err(WireMcuError),
}

/// Transporte de produção sobre Unix Domain Socket `0o600` com validação `SO_PEERCRED` (`CG-7`).
pub struct UnixSocketMcuTransport {
    socket_path: PathBuf,
    timeout: Duration,
    peer_uid_policy: PeerUidPolicy,
    #[cfg(unix)]
    stream: Mutex<Option<std::os::unix::net::UnixStream>>,
}

impl UnixSocketMcuTransport {
    /// Cria um transporte UDS fail-closed validando `PeerUidPolicy` e permissões `0o600`.
    pub fn new(
        socket_path: impl Into<PathBuf>,
        timeout: Duration,
        peer_uid_policy: PeerUidPolicy,
    ) -> Result<Self, TransportError> {
        let socket_path = socket_path.into();
        if socket_path.as_os_str().is_empty() {
            return Err(TransportError::Io("caminho do socket Unix MCU vazio".into()));
        }
        Ok(Self {
            socket_path,
            timeout: timeout.max(Duration::from_millis(5)),
            peer_uid_policy,
            #[cfg(unix)]
            stream: Mutex::new(None),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn peer_uid_policy(&self) -> &PeerUidPolicy {
        &self.peer_uid_policy
    }

    #[cfg(unix)]
    fn verify_socket_permissions(&self) -> Result<(), McuTransportError> {
        use std::os::unix::fs::PermissionsExt;

        let meta = std::fs::metadata(&self.socket_path).map_err(|e| {
            McuTransportError::Disconnected(format!(
                "socket Unix MCU inacessível em {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(McuTransportError::BusError(format!(
                "permissões inseguras no socket Unix MCU {}: esperado 0o600, obtido 0o{mode:03o}",
                self.socket_path.display()
            )));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn connect_and_authenticate(&self) -> Result<std::os::unix::net::UnixStream, McuTransportError> {
        self.verify_socket_permissions()?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|e| {
                McuTransportError::BusError(format!("falha ao iniciar runtime IPC UDS: {e}"))
            })?;

        let sock_path = self.socket_path.clone();
        let timeout = self.timeout;
        let policy = self.peer_uid_policy.clone();

        let std_stream = rt.block_on(async move {
            let tokio_stream = tokio::time::timeout(
                timeout,
                tokio::net::UnixStream::connect(&sock_path),
            )
            .await
            .map_err(|_| {
                McuTransportError::Timeout(format!(
                    "timeout conectando ao socket Unix MCU {}",
                    sock_path.display()
                ))
            })?
            .map_err(|e| {
                McuTransportError::Disconnected(format!(
                    "falha ao conectar ao socket Unix MCU {}: {e}",
                    sock_path.display()
                ))
            })?;

            let creds = arkhe_safety_transport::read_peer_credentials(&tokio_stream)
                .map_err(|e| McuTransportError::BusError(e.to_string()))?;
            policy
                .classify(creds.uid)
                .map_err(|e| McuTransportError::BusError(e.to_string()))?;

            tokio_stream
                .into_std()
                .map_err(|e| McuTransportError::BusError(format!("falha ao converter stream UDS: {e}")))
        })?;

        std_stream
            .set_nonblocking(false)
            .map_err(|e| McuTransportError::BusError(format!("falha ao configurar modo bloqueante UDS: {e}")))?;
        std_stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| McuTransportError::BusError(format!("falha ao configurar read_timeout UDS: {e}")))?;
        std_stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| McuTransportError::BusError(format!("falha ao configurar write_timeout UDS: {e}")))?;

        Ok(std_stream)
    }

    #[cfg(unix)]
    fn rpc(&self, req: &McuRpcRequest) -> Result<McuRpcResponse, McuTransportError> {
        use std::io::{BufRead, BufReader, Write};

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| McuTransportError::BusError(format!("falha ao serializar RPC MCU: {e}")))?;
        payload.push(b'\n');

        let mut guard = self.stream.lock().map_err(|_| {
            McuTransportError::BusError("lock da conexão UnixSocketMcuTransport envenenado".into())
        })?;

        if guard.is_none() {
            *guard = Some(self.connect_and_authenticate()?);
        }

        let stream = guard.as_mut().expect("conexão UDS inicializada");
        if let Err(err) = stream.write_all(&payload) {
            *guard = None;
            return Err(map_io_err(err, "escrita no socket Unix MCU"));
        }

        let mut line = String::new();
        let read_res = {
            let mut reader = BufReader::new(&*stream);
            reader.read_line(&mut line)
        };
        match read_res {
            Ok(0) => {
                *guard = None;
                Err(McuTransportError::Disconnected(
                    "daemon MCU encerrou conexão UDS inesperadamente".into(),
                ))
            }
            Ok(_) => serde_json::from_str::<McuRpcResponse>(line.trim()).map_err(|e| {
                *guard = None;
                McuTransportError::BusError(format!("resposta RPC MCU inválida: {e}"))
            }),
            Err(err) => {
                *guard = None;
                Err(map_io_err(err, "leitura do socket Unix MCU"))
            }
        }
    }

    #[cfg(not(unix))]
    fn rpc(&self, _req: &McuRpcRequest) -> Result<McuRpcResponse, McuTransportError> {
        Err(McuTransportError::BusError(
            TransportError::UnsupportedPlatform.to_string(),
        ))
    }
}

#[cfg(unix)]
fn map_io_err(err: std::io::Error, ctx: &str) -> McuTransportError {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            McuTransportError::Timeout(format!("timeout em {ctx}: {err}"))
        }
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionRefused
        | ErrorKind::NotConnected
        | ErrorKind::UnexpectedEof => {
            McuTransportError::Disconnected(format!("desconectado em {ctx}: {err}"))
        }
        _ => McuTransportError::BusError(format!("erro de I/O em {ctx}: {err}")),
    }
}

fn wire_joints_from_array(
    requested: &[JointActuationCommand; MCU_DOF_COUNT],
) -> Vec<WireJointCommand> {
    requested
        .iter()
        .map(|j| WireJointCommand {
            joint_index: j.joint_index,
            torque_nm: j.torque_nm,
            velocity_radps: j.velocity_radps,
            position_rad: j.position_rad,
        })
        .collect()
}

fn wire_torque_samples_from_array(
    samples: &[DualChannelTorqueSample; MCU_DOF_COUNT],
) -> Vec<WireDualChannelTorqueSample> {
    samples
        .iter()
        .copied()
        .map(WireDualChannelTorqueSample::from)
        .collect()
}

fn clamped_array_from_wire(
    clamped: Vec<WireClampedJoint>,
) -> Result<[ClampedJointCommand; MCU_DOF_COUNT], McuTransportError> {
    if clamped.len() != MCU_DOF_COUNT {
        return Err(McuTransportError::BusError(format!(
            "quantidade inválida de juntas clampeadas no wire: esperado {MCU_DOF_COUNT}, obtido {}",
            clamped.len()
        )));
    }
    let mut out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
    for (idx, item) in clamped.into_iter().enumerate() {
        let stage = stage_from_u8(item.stage).map_err(McuTransportError::BusError)?;
        out[idx] = ClampedJointCommand {
            joint_index: item.joint_index,
            torque_nm: item.torque_nm,
            velocity_radps: item.velocity_radps,
            position_rad: item.position_rad,
            stage,
            was_clamped: item.was_clamped,
        };
    }
    Ok(out)
}

impl McuTransport for UnixSocketMcuTransport {
    fn health_check(&self) -> Result<(), McuTransportError> {
        match self.rpc(&McuRpcRequest::HealthCheck)? {
            McuRpcResponse::Ok => Ok(()),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para HealthCheck: {other:?}"
            ))),
        }
    }

    fn limits(&self) -> Result<SafetyLimits, McuTransportError> {
        self.joint_limits().map(|limits| limits[0])
    }

    fn joint_limits(&self) -> Result<[SafetyLimits; MCU_DOF_COUNT], McuTransportError> {
        match self.rpc(&McuRpcRequest::JointLimits)? {
            McuRpcResponse::JointLimits(list) => {
                if list.len() != MCU_DOF_COUNT {
                    return Err(McuTransportError::BusError(format!(
                        "quantidade inválida de limites de junta: esperado {MCU_DOF_COUNT}, obtido {}",
                        list.len()
                    )));
                }
                let mut out = [SafetyLimits::default(); MCU_DOF_COUNT];
                for (idx, item) in list.into_iter().enumerate() {
                    out[idx] = SafetyLimits::from(item);
                }
                Ok(out)
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para JointLimits: {other:?}"
            ))),
        }
    }

    fn watchdog_stage(&self) -> Result<WatchdogStage, McuTransportError> {
        match self.rpc(&McuRpcRequest::WatchdogStage)? {
            McuRpcResponse::WatchdogStage(raw) => {
                stage_from_u8(raw).map_err(McuTransportError::BusError)
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para WatchdogStage: {other:?}"
            ))),
        }
    }

    fn authority_violations(&self) -> Result<u64, McuTransportError> {
        match self.rpc(&McuRpcRequest::AuthorityViolations)? {
            McuRpcResponse::Count(v) => Ok(v),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para AuthorityViolations: {other:?}"
            ))),
        }
    }

    fn clamp_activations(&self) -> Result<u64, McuTransportError> {
        match self.rpc(&McuRpcRequest::ClampActivations)? {
            McuRpcResponse::Count(v) => Ok(v),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para ClampActivations: {other:?}"
            ))),
        }
    }

    fn mcu_verifying_key(&self) -> Result<VerifyingKey, McuTransportError> {
        match self.rpc(&McuRpcRequest::McuVerifyingKey)? {
            McuRpcResponse::VerifyingKey(bytes) => VerifyingKey::from_bytes(&bytes)
                .map_err(|e| McuTransportError::BusError(format!("chave pública MCU inválida: {e}"))),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para McuVerifyingKey: {other:?}"
            ))),
        }
    }

    fn uptime_ms(&self) -> Result<u64, McuTransportError> {
        match self.rpc(&McuRpcRequest::UptimeMs)? {
            McuRpcResponse::Count(v) => Ok(v),
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para UptimeMs: {other:?}"
            ))),
        }
    }

    fn send_control_frame(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<WatchdogStage, McuTransportError> {
        match self.rpc(&McuRpcRequest::SendControlFrame {
            frame: WireCanFdIntentFrame::from(frame),
            now_ns,
        })? {
            McuRpcResponse::WatchdogStage(raw) => {
                stage_from_u8(raw).map_err(McuTransportError::BusError)
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para SendControlFrame: {other:?}"
            ))),
        }
    }

    fn tick_watchdog(&self, now_ns: i64) -> Result<WatchdogStage, McuTransportError> {
        match self.rpc(&McuRpcRequest::TickWatchdog { now_ns })? {
            McuRpcResponse::WatchdogStage(raw) => {
                stage_from_u8(raw).map_err(McuTransportError::BusError)
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para TickWatchdog: {other:?}"
            ))),
        }
    }

    fn establish_session(
        &self,
        frame: &CanFdIntentFrame,
        now_ns: i64,
    ) -> Result<Option<(u64, EtherCatMailboxReceipt)>, McuTransportError> {
        match self.rpc(&McuRpcRequest::EstablishSession {
            frame: WireCanFdIntentFrame::from(frame),
            now_ns,
        })? {
            McuRpcResponse::SessionEstablished {
                session_id,
                receipt,
            } => {
                let receipt = EtherCatMailboxReceipt::try_from(receipt)
                    .map_err(McuTransportError::BusError)?;
                Ok(Some((session_id, receipt)))
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para EstablishSession: {other:?}"
            ))),
        }
    }

    fn execute_fast_actuation_cycle(
        &self,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; MCU_DOF_COUNT],
        sample_now_us: u64,
        now_ns: i64,
    ) -> Result<
        Option<(
            CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
            DualChannelAdmitReceipt,
        )>,
        McuTransportError,
    > {
        match self.rpc(&McuRpcRequest::ExecuteFastActuationCycle {
            session_id,
            seq,
            intent_digest,
            request_mac: *request_mac,
            requested: wire_joints_from_array(requested),
            brake_state: WireBrakeState::from(brake_state),
            torque_samples: wire_torque_samples_from_array(torque_samples),
            sample_now_us,
            now_ns,
        })? {
            McuRpcResponse::ActuationCycle {
                outcome,
                clamped,
                admit_receipt,
            } => {
                let outcome =
                    CycleOutcome::try_from(outcome).map_err(McuTransportError::BusError)?;
                let clamped = clamped_array_from_wire(clamped)?;
                let admit_receipt = DualChannelAdmitReceipt::try_from(admit_receipt)
                    .map_err(McuTransportError::BusError)?;
                Ok(Some((outcome, clamped, admit_receipt)))
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para ExecuteFastActuationCycle: {other:?}"
            ))),
        }
    }

    fn execute_actuation_cycle(
        &self,
        frame: &CanFdIntentFrame,
        requested: &[JointActuationCommand; MCU_DOF_COUNT],
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; MCU_DOF_COUNT],
        sample_now_us: u64,
        now_ns: i64,
    ) -> Result<
        (
            CycleOutcome,
            [ClampedJointCommand; MCU_DOF_COUNT],
            DualChannelAdmitReceipt,
        ),
        McuTransportError,
    > {
        match self.rpc(&McuRpcRequest::ExecuteActuationCycle {
            frame: WireCanFdIntentFrame::from(frame),
            requested: wire_joints_from_array(requested),
            brake_state: WireBrakeState::from(brake_state),
            torque_samples: wire_torque_samples_from_array(torque_samples),
            sample_now_us,
            now_ns,
        })? {
            McuRpcResponse::ActuationCycle {
                outcome,
                clamped,
                admit_receipt,
            } => {
                let outcome =
                    CycleOutcome::try_from(outcome).map_err(McuTransportError::BusError)?;
                let clamped = clamped_array_from_wire(clamped)?;
                let admit_receipt = DualChannelAdmitReceipt::try_from(admit_receipt)
                    .map_err(McuTransportError::BusError)?;
                Ok((outcome, clamped, admit_receipt))
            }
            McuRpcResponse::Err(err) => Err(err.into()),
            other => Err(McuTransportError::BusError(format!(
                "resposta inesperada para ExecuteActuationCycle: {other:?}"
            ))),
        }
    }
}

impl McuSafetyPlaneClient<UnixSocketMcuTransport> {
    /// Conecta um cliente de produção sobre socket Unix `0o600` com `SO_PEERCRED` e
    /// carregamento obrigatório de chaves Ed25519 via `arkhe-safety-transport` (fail-closed).
    #[allow(clippy::too_many_arguments)]
    pub fn connect_unix(
        socket_path: impl Into<PathBuf>,
        timeout: Duration,
        peer_uid_policy: PeerUidPolicy,
        governance_key_hex: Option<&str>,
        governance_key_file: Option<&Path>,
        mcu_verifying_key_hex: Option<&str>,
        mcu_verifying_key_file: Option<&Path>,
        policy_digest: [u8; 32],
        token_ttl_ms: u64,
    ) -> Result<Self, TransportError> {
        let governance_signing_key = load_required_signing_key(
            governance_key_hex,
            governance_key_file,
            MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV,
            MCU_GOVERNANCE_SIGNING_KEY_FILE_ENV,
        )?;
        let mcu_verifying_key = load_required_verifying_key(
            mcu_verifying_key_hex,
            mcu_verifying_key_file,
            MCU_VERIFYING_KEY_HEX_ENV,
            MCU_VERIFYING_KEY_FILE_ENV,
        )?;
        let transport = Arc::new(UnixSocketMcuTransport::new(
            socket_path,
            timeout,
            peer_uid_policy,
        )?);
        Ok(Self::with_transport(
            transport,
            governance_signing_key,
            mcu_verifying_key,
            policy_digest,
            token_ttl_ms,
        ))
    }
}

/// Servidor IPC de processo isolado da MCU sobre socket Unix `0o600` com `SO_PEERCRED` (`CG-7`).
#[cfg(unix)]
pub struct UnixSocketMcuServer {
    socket_path: PathBuf,
    peer_uid_policy: PeerUidPolicy,
    mcu: Arc<Mutex<(SafetyMcuController, i64)>>,
}

#[cfg(unix)]
impl UnixSocketMcuServer {
    /// Cria o servidor MCU isolado com limites individuais para todas as 33 juntas (`0..32`).
    pub fn new(
        socket_path: impl Into<PathBuf>,
        peer_uid_policy: PeerUidPolicy,
        joint_limits: [SafetyLimits; MCU_DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
        energize_with_physical_key_reset: bool,
    ) -> Self {
        let mut controller = SafetyMcuController::new_stm32h7(
            joint_limits,
            mcu_signing_key,
            governance_verifying_key,
        );
        if energize_with_physical_key_reset {
            controller.physical_key_reset_estop();
        }
        Self {
            socket_path: socket_path.into(),
            peer_uid_policy,
            mcu: Arc::new(Mutex::new((controller, 0))),
        }
    }

    /// Executa o loop de atendimento sobre socket Unix `0o600` autenticando cada peer via `SO_PEERCRED`.
    pub async fn serve(self) -> Result<(), TransportError> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = arkhe_safety_transport::bind_restricted_unix_listener(&self.socket_path)?;
        loop {
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|e| TransportError::Io(format!("falha ao aceitar conexão UDS MCU: {e}")))?;
            let creds = match arkhe_safety_transport::read_peer_credentials(&stream) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if self.peer_uid_policy.classify(creds.uid).is_err() {
                continue;
            }
            let mcu = Arc::clone(&self.mcu);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let resp = match serde_json::from_str::<McuRpcRequest>(line.trim()) {
                                Ok(req) => handle_rpc(&mcu, req),
                                Err(e) => McuRpcResponse::Err(WireMcuError::BusError(format!(
                                    "requisição RPC inválida: {e}"
                                ))),
                            };
                            let Ok(mut out) = serde_json::to_vec(&resp) else {
                                break;
                            };
                            out.push(b'\n');
                            if write_half.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    }
}

#[cfg(unix)]
fn sync_server_clock(mcu: &mut SafetyMcuController, last_now_ns: &mut i64, now_ns: i64) {
    let delta_ns = now_ns.saturating_sub(*last_now_ns);
    if delta_ns > 0 {
        let delta_ms = (delta_ns as u64) / 1_000_000;
        if delta_ms > 0 {
            mcu.advance_hardware_timer_ms(delta_ms.min(2_005));
            *last_now_ns = now_ns;
            while mcu.drain_next_audit_frame().is_some() {}
        }
    }
}

#[cfg(unix)]
fn handle_rpc(mcu_lock: &Mutex<(SafetyMcuController, i64)>, req: McuRpcRequest) -> McuRpcResponse {
    let Ok(mut guard) = mcu_lock.lock() else {
        return McuRpcResponse::Err(WireMcuError::BusError(
            "lock interno da MCU isolada envenenado".into(),
        ));
    };
    let (mcu, last_now_ns) = &mut *guard;
    match req {
        McuRpcRequest::HealthCheck => McuRpcResponse::Ok,
        McuRpcRequest::JointLimits => McuRpcResponse::JointLimits(
            mcu.joint_limits()
                .iter()
                .copied()
                .map(WireSafetyLimits::from)
                .collect(),
        ),
        McuRpcRequest::WatchdogStage => McuRpcResponse::WatchdogStage(mcu.stage().as_u8()),
        McuRpcRequest::AuthorityViolations => McuRpcResponse::Count(mcu.authority_violations()),
        McuRpcRequest::ClampActivations => McuRpcResponse::Count(mcu.clamp_activations()),
        McuRpcRequest::McuVerifyingKey => {
            McuRpcResponse::VerifyingKey(mcu.mcu_verifying_key().to_bytes())
        }
        McuRpcRequest::UptimeMs => McuRpcResponse::Count(mcu.uptime_ms()),
        McuRpcRequest::SendControlFrame { frame, now_ns } => {
            sync_server_clock(mcu, last_now_ns, now_ns);
            match CanFdIntentFrame::try_from(frame) {
                Ok(parsed) => match mcu.handle_can_fd_frame(&parsed) {
                    Ok(stage) => {
                        while mcu.drain_next_audit_frame().is_some() {}
                        McuRpcResponse::WatchdogStage(stage.as_u8())
                    }
                    Err(err) => {
                        while mcu.drain_next_audit_frame().is_some() {}
                        McuRpcResponse::Err(err.into())
                    }
                },
                Err(e) => McuRpcResponse::Err(WireMcuError::BusError(e)),
            }
        }
        McuRpcRequest::TickWatchdog { now_ns } => {
            sync_server_clock(mcu, last_now_ns, now_ns);
            McuRpcResponse::WatchdogStage(mcu.stage().as_u8())
        }
        McuRpcRequest::EstablishSession { frame, now_ns } => {
            sync_server_clock(mcu, last_now_ns, now_ns);
            match CanFdIntentFrame::try_from(frame) {
                Ok(parsed) => match mcu.establish_authenticated_session(&parsed) {
                    Ok((session_id, receipt)) => McuRpcResponse::SessionEstablished {
                        session_id,
                        receipt: WireReceipt::from(receipt),
                    },
                    Err(err) => McuRpcResponse::Err(err.into()),
                },
                Err(e) => McuRpcResponse::Err(WireMcuError::BusError(e)),
            }
        }
        McuRpcRequest::ExecuteActuationCycle {
            frame,
            requested,
            brake_state,
            torque_samples,
            sample_now_us,
            now_ns,
        } => {
            let parsed = match CanFdIntentFrame::try_from(frame) {
                Ok(p) => p,
                Err(e) => return McuRpcResponse::Err(WireMcuError::BusError(e)),
            };
            let req_arr = match parse_wire_joints(requested) {
                Ok(a) => a,
                Err(e) => return McuRpcResponse::Err(WireMcuError::BusError(e)),
            };
            let samples_arr = match parse_wire_torque_samples(torque_samples) {
                Ok(s) => s,
                Err(e) => return McuRpcResponse::Err(WireMcuError::BusError(e)),
            };
            sync_server_clock(mcu, last_now_ns, now_ns);
            let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
            match mcu.verify_dual_channel_and_execute_33dof_cycle(
                BrakeState::from(brake_state),
                &samples_arr,
                sample_now_us,
                Some(&parsed),
                &req_arr,
                &mut clamped_out,
            ) {
                Ok((outcome, admit_receipt)) => {
                    while mcu.drain_next_audit_frame().is_some() {}
                    McuRpcResponse::ActuationCycle {
                        outcome: WireCycleOutcome::from(outcome),
                        clamped: encode_wire_clamped(&clamped_out),
                        admit_receipt: WireDualChannelAdmitReceipt::from(admit_receipt),
                    }
                }
                Err(err) => {
                    while mcu.drain_next_audit_frame().is_some() {}
                    McuRpcResponse::Err(err.into())
                }
            }
        }
        McuRpcRequest::ExecuteFastActuationCycle {
            session_id,
            seq,
            intent_digest,
            request_mac,
            requested,
            brake_state,
            torque_samples,
            sample_now_us,
            now_ns,
        } => {
            let req_arr = match parse_wire_joints(requested) {
                Ok(a) => a,
                Err(e) => return McuRpcResponse::Err(WireMcuError::BusError(e)),
            };
            let samples_arr = match parse_wire_torque_samples(torque_samples) {
                Ok(s) => s,
                Err(e) => return McuRpcResponse::Err(WireMcuError::BusError(e)),
            };
            sync_server_clock(mcu, last_now_ns, now_ns);
            let mut clamped_out = [ClampedJointCommand::default(); MCU_DOF_COUNT];
            match mcu.verify_dual_channel_and_execute_33dof_fast_cycle(
                BrakeState::from(brake_state),
                &samples_arr,
                sample_now_us,
                session_id,
                seq,
                intent_digest,
                &request_mac,
                &req_arr,
                &mut clamped_out,
            ) {
                Ok((outcome, admit_receipt)) => {
                    while mcu.drain_next_audit_frame().is_some() {}
                    McuRpcResponse::ActuationCycle {
                        outcome: WireCycleOutcome::from(outcome),
                        clamped: encode_wire_clamped(&clamped_out),
                        admit_receipt: WireDualChannelAdmitReceipt::from(admit_receipt),
                    }
                }
                Err(err) => {
                    while mcu.drain_next_audit_frame().is_some() {}
                    McuRpcResponse::Err(err.into())
                }
            }
        }
    }
}

#[cfg(unix)]
fn parse_wire_torque_samples(
    samples: Vec<WireDualChannelTorqueSample>,
) -> Result<[DualChannelTorqueSample; MCU_DOF_COUNT], String> {
    if samples.len() != MCU_DOF_COUNT {
        return Err(format!(
            "quantidade inválida de amostras ADR-001 no wire: esperado {MCU_DOF_COUNT}, obtido {}",
            samples.len()
        ));
    }
    let mut iter = samples.into_iter();
    let arr = std::array::from_fn(|_| {
        DualChannelTorqueSample::from(
            iter.next()
                .expect("tamanho das amostras ADR-001 já validado"),
        )
    });
    Ok(arr)
}

#[cfg(unix)]
fn parse_wire_joints(
    requested: Vec<WireJointCommand>,
) -> Result<[JointActuationCommand; MCU_DOF_COUNT], String> {
    if requested.len() != MCU_DOF_COUNT {
        return Err(format!(
            "quantidade inválida de juntas no wire: esperado {MCU_DOF_COUNT}, obtido {}",
            requested.len()
        ));
    }
    let mut arr = [JointActuationCommand::default(); MCU_DOF_COUNT];
    for (idx, j) in requested.into_iter().enumerate() {
        arr[idx] = JointActuationCommand {
            joint_index: j.joint_index,
            torque_nm: j.torque_nm,
            velocity_radps: j.velocity_radps,
            position_rad: j.position_rad,
        };
    }
    Ok(arr)
}

#[cfg(unix)]
fn encode_wire_clamped(clamped: &[ClampedJointCommand; MCU_DOF_COUNT]) -> Vec<WireClampedJoint> {
    clamped
        .iter()
        .map(|c| WireClampedJoint {
            joint_index: c.joint_index,
            torque_nm: c.torque_nm,
            velocity_radps: c.velocity_radps,
            position_rad: c.position_rad,
            stage: c.stage.as_u8(),
            was_clamped: c.was_clamped,
        })
        .collect()
}
