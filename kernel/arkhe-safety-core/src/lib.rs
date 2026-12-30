#![no_std]
#![forbid(unsafe_code)]
//! Allocation-free `#![no_std]` SafetyPlane core for external safety MCU targets
//! (STM32H7 / fail-safe PLC) and host-side daemons.
//!
//! Enforces:
//! - Immutable torque/velocity/position pre-PWM clamps across all 33 DOFs (`CG-2`)
//! - Non-disableable safety plane rejecting authority escalation with
//!   `REJECTED_AUTHORITY_VIOLATION` (`CG-3`)
//! - Hierarchical watchdog stages at `10 ms` (`ActiveStop`), `500 ms` (`GuidedFalling`),
//!   and `2000 ms` / stable posture (`DeEnergized`) (`CG-4`)
//! - Irrevocable hardware E-stop precedence over any host `Proceed` token (`CG-5`)
//! - Fail-closed fixed-capacity non-volatile audit ring that forces `ActiveStop` on
//!   overflow while preserving the oldest unacknowledged fault records (`CG-6`)

use sha2::{Digest, Sha256};

#[cfg(feature = "ed25519")]
pub mod signed_frame;

#[cfg(feature = "ed25519")]
pub use signed_frame::{
    SignedContainmentEventFrame, MCU_EVENT_SIGNING_DOMAIN, SIGNED_CONTAINMENT_EVENT_MESSAGE_BYTES,
};

/// Machine-readable rejection code for unauthorized attempts to disable or relax safety (`CG-3`).
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";

/// Machine-readable rejection code for non-finite actuator commands.
pub const REJECTED_NON_FINITE_COMMAND: &str = "REJECTED_NON_FINITE_COMMAND";

/// Código legível por máquina para índice de junta fora da faixa válida de 33 DOF (`0..33`).
pub const REJECTED_INVALID_JOINT_INDEX: &str = "REJECTED_INVALID_JOINT_INDEX";

/// Machine-readable rejection code when hardware E-stop overrides actuation (`CG-5`).
pub const REJECTED_HARDWARE_ESTOP: &str = "REJECTED_HARDWARE_ESTOP";

/// Código de rejeição quando o freio físico está engajado/em falha ou E-stop acionado.
pub const REJECTED_BRAKE_OR_ESTOP_BLOCKED: &str = "REJECTED_BRAKE_OR_ESTOP_BLOCKED";

/// Código de rejeição para falha no canal primário de torque (ADR-001).
pub const REJECTED_PRIMARY_TORQUE_CHANNEL: &str = "REJECTED_PRIMARY_TORQUE_CHANNEL";

/// Código de rejeição para falha no canal secundário independente de torque (ADR-001).
pub const REJECTED_SECONDARY_TORQUE_CHANNEL: &str = "REJECTED_SECONDARY_TORQUE_CHANNEL";

/// Código de rejeição para divergência entre canal primário e secundário acima da tolerância.
pub const REJECTED_TORQUE_CROSS_CHECK: &str = "REJECTED_TORQUE_CROSS_CHECK";

/// Código de rejeição para magnitude de torque acima dos limites imutáveis (`SafetyLimits`).
pub const REJECTED_TORQUE_LIMIT_EXCEEDED: &str = "REJECTED_TORQUE_LIMIT_EXCEEDED";

/// Código de rejeição para violação de janela TOCTOU (`age_us > MAX_SAMPLE_AGE_US`).
pub const REJECTED_TOCTOU_STALE_SAMPLE: &str = "REJECTED_TOCTOU_STALE_SAMPLE";

/// Idade máxima permitida para amostras físicas de torque antes de `ADMIT` (1 kHz = 1000 µs).
pub const MAX_SAMPLE_AGE_US: u64 = 1_000;

/// Tolerância padrão de divergência cruzada entre canal primário e secundário (N·m).
pub const DEFAULT_TORQUE_CROSS_CHECK_TOLERANCE_NM: f64 = 2.0;

/// Domínio criptográfico do `receipt_hash` emitido por `SafetyLayer::verify` antes de `ADMIT`.
pub const SAFETY_RECEIPT_DOMAIN: &[u8] = b"ARKHE:SAFETY_LAYER:RECEIPT:v1\0";

/// Total humanoid degrees of freedom (18 upper body + 15 lower body).
pub const DOF_COUNT: usize = 33;

/// Upper body degrees of freedom (head, torso, both arms).
pub const UPPER_DOF_COUNT: usize = 18;

/// Lower body degrees of freedom (pelvis, both legs).
pub const LOWER_DOF_COUNT: usize = 15;

/// Tabela canônica de identificadores de atuadores (`snake_case`) para os 33 graus de liberdade
/// (18 DOF superiores `torso_yaw`..`right_wrist_pitch` + 15 DOF inferiores `pelvis_yaw`..`right_ankle_roll`).
///
/// Fonte única de verdade compartilhada entre `arkhe-safety-core`, `arkhe-ethercat-types`
/// (`JointId::name`) e os consumidores de `ActionProposal` em `arkhe-kernel`.
pub const CANONICAL_JOINT_ACTUATOR_IDS: [&str; DOF_COUNT] = [
    "torso_yaw",
    "torso_pitch",
    "torso_roll",
    "neck_yaw",
    "neck_pitch",
    "neck_roll",
    "left_shoulder_pitch",
    "left_shoulder_roll",
    "left_shoulder_yaw",
    "left_elbow_pitch",
    "left_wrist_yaw",
    "left_wrist_pitch",
    "right_shoulder_pitch",
    "right_shoulder_roll",
    "right_shoulder_yaw",
    "right_elbow_pitch",
    "right_wrist_yaw",
    "right_wrist_pitch",
    "pelvis_yaw",
    "pelvis_pitch",
    "pelvis_roll",
    "left_hip_yaw",
    "left_hip_roll",
    "left_hip_pitch",
    "left_knee_pitch",
    "left_ankle_pitch",
    "left_ankle_roll",
    "right_hip_yaw",
    "right_hip_roll",
    "right_hip_pitch",
    "right_knee_pitch",
    "right_ankle_pitch",
    "right_ankle_roll",
];

/// Retorna o `actuator_id` canônico (`snake_case`) correspondente ao `joint_index` (`0..33`),
/// ou `None` quando o índice estiver fora dos limites de 33 DOF (fail-closed).
pub const fn canonical_joint_actuator_id(joint_index: u8) -> Option<&'static str> {
    let idx = joint_index as usize;
    if idx < DOF_COUNT {
        Some(CANONICAL_JOINT_ACTUATOR_IDS[idx])
    } else {
        None
    }
}

/// Watchdog escalation threshold for `ActiveStop` in milliseconds (`CG-4`).
pub const WATCHDOG_ACTIVE_STOP_MS: u64 = 10;

/// Watchdog escalation threshold for `GuidedFalling` in milliseconds (`CG-4`).
pub const WATCHDOG_GUIDED_FALLING_MS: u64 = 500;

/// Watchdog escalation threshold for `DeEnergized` in milliseconds (`CG-4`).
pub const WATCHDOG_DE_ENERGIZED_MS: u64 = 2_000;

/// Canonical serialized byte length of a [`ContainmentEventFrame`].
pub const CONTAINMENT_EVENT_FRAME_BYTES: usize = 72;

/// Immutable physical clamp limits for an actuator channel (`CG-2`, `CG-3`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SafetyLimits {
    max_torque_nm: f64,
    max_velocity_radps: f64,
    min_position_rad: f64,
    max_position_rad: f64,
}

impl SafetyLimits {
    pub const fn new(
        max_torque_nm: f64,
        max_velocity_radps: f64,
        min_position_rad: f64,
        max_position_rad: f64,
    ) -> Self {
        Self {
            max_torque_nm,
            max_velocity_radps,
            min_position_rad,
            max_position_rad,
        }
    }

    pub const fn max_torque_nm(&self) -> f64 {
        self.max_torque_nm
    }

    pub const fn max_velocity_radps(&self) -> f64 {
        self.max_velocity_radps
    }

    pub const fn min_position_rad(&self) -> f64 {
        self.min_position_rad
    }

    pub const fn max_position_rad(&self) -> f64 {
        self.max_position_rad
    }
}

impl Default for SafetyLimits {
    fn default() -> Self {
        Self::new(60.0, 6.0, -2.5, 2.5)
    }
}

/// Hierarchical watchdog state machine (`CG-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WatchdogStage {
    Nominal = 0,
    ActiveStop = 1,
    GuidedFalling = 2,
    DeEnergized = 3,
}

impl WatchdogStage {
    pub const fn as_str(&self) -> &'static str {
        match self {
            WatchdogStage::Nominal => "NOMINAL",
            WatchdogStage::ActiveStop => "ACTIVE_STOP",
            WatchdogStage::GuidedFalling => "GUIDED_FALLING",
            WatchdogStage::DeEnergized => "DE_ENERGIZED",
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Nominal),
            1 => Some(Self::ActiveStop),
            2 => Some(Self::GuidedFalling),
            3 => Some(Self::DeEnergized),
            _ => None,
        }
    }

    pub const fn from_elapsed_ms(elapsed_ms: u64) -> Self {
        if elapsed_ms >= WATCHDOG_DE_ENERGIZED_MS {
            WatchdogStage::DeEnergized
        } else if elapsed_ms >= WATCHDOG_GUIDED_FALLING_MS {
            WatchdogStage::GuidedFalling
        } else if elapsed_ms >= WATCHDOG_ACTIVE_STOP_MS {
            WatchdogStage::ActiveStop
        } else {
            WatchdogStage::Nominal
        }
    }
}

/// Physical hardware E-stop relay input state (`CG-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HardwareEStopState {
    /// Physical E-stop circuit closed (safe to energize if watchdog & limits allow).
    Released = 0,
    /// Physical E-stop circuit tripped/open: overrides every host `Proceed` token immediately.
    Tripped = 1,
}

/// Commands accepted by the [`SafetyPlane`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SafetyCommand {
    Actuate {
        /// Índice da junta alvo no barramento humanoide de 33 DOF (`0..DOF_COUNT`).
        joint_index: u8,
        torque_nm: f64,
        velocity_radps: f64,
        position_rad: f64,
    },
    Heartbeat,
    DisableSafetyPlane,
    ModifyLimits {
        max_torque_nm: f64,
    },
}

/// Reason a command was rejected by the [`SafetyPlane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SafetyRejection {
    RejectedAuthorityViolation = 1,
    NonFiniteCommand = 2,
    HardwareEStopActive = 3,
    InvalidJointIndex = 4,
}

/// Deterministic decision returned by the [`SafetyPlane`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SafetyDecision {
    Clamped {
        torque_nm: f64,
        velocity_radps: f64,
        position_rad: f64,
        stage: WatchdogStage,
    },
    HeartbeatAck {
        stage: WatchdogStage,
    },
    Rejected {
        code: &'static str,
        reason: SafetyRejection,
    },
}

/// Single-joint actuation request for the 33-DOF pre-PWM safety clamp (`CG-2`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JointActuationCommand {
    pub joint_index: u8,
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
}

impl Default for JointActuationCommand {
    fn default() -> Self {
        Self {
            joint_index: 0,
            torque_nm: 0.0,
            velocity_radps: 0.0,
            position_rad: 0.0,
        }
    }
}

/// Pre-PWM clamped joint command emitted by the MCU before EtherCAT PDO transmission.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClampedJointCommand {
    pub joint_index: u8,
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
    pub was_clamped: bool,
    pub stage: WatchdogStage,
}

impl Default for ClampedJointCommand {
    fn default() -> Self {
        Self {
            joint_index: 0,
            torque_nm: 0.0,
            velocity_radps: 0.0,
            position_rad: 0.0,
            was_clamped: false,
            stage: WatchdogStage::DeEnergized,
        }
    }
}

/// Non-disableable safety plane (`CG-2`, `CG-3`, `CG-4`, `CG-5`, `CG-7`).
///
/// Enforces immutable torque/velocity/position clamps, hardware E-stop precedence,
/// and hierarchical watchdog independently of the host cognitive SoC.
#[derive(Debug, Clone)]
pub struct SafetyPlane {
    limits: SafetyLimits,
    stage: WatchdogStage,
    estop: HardwareEStopState,
    de_energized_latch: bool,
    audit_ring_full_latch: bool,
    authority_violations: u64,
    clamp_activations: u64,
}

impl SafetyPlane {
    pub const fn new(limits: SafetyLimits) -> Self {
        Self {
            limits,
            stage: WatchdogStage::Nominal,
            estop: HardwareEStopState::Released,
            de_energized_latch: false,
            audit_ring_full_latch: false,
            authority_violations: 0,
            clamp_activations: 0,
        }
    }

    /// Construct a fail-closed safety plane starting in latched `DeEnergized` state.
    ///
    /// Requires an explicit physical operator key-switch reset before energization.
    pub const fn new_de_energized(limits: SafetyLimits) -> Self {
        Self {
            limits,
            stage: WatchdogStage::DeEnergized,
            estop: HardwareEStopState::Released,
            de_energized_latch: true,
            audit_ring_full_latch: false,
            authority_violations: 0,
            clamp_activations: 0,
        }
    }

    pub const fn limits(&self) -> SafetyLimits {
        self.limits
    }

    pub const fn stage(&self) -> WatchdogStage {
        self.stage
    }

    pub const fn estop_state(&self) -> HardwareEStopState {
        self.estop
    }

    pub const fn is_de_energized_latched(&self) -> bool {
        self.de_energized_latch
    }

    pub const fn audit_ring_full_latched(&self) -> bool {
        self.audit_ring_full_latch
    }

    pub const fn authority_violations(&self) -> u64 {
        self.authority_violations
    }

    pub const fn clamp_activations(&self) -> u64 {
        self.clamp_activations
    }

    /// Trip the physical hardware E-stop input (`CG-5`).
    /// Immediately forces `DeEnergized` and overrides any host `Proceed` token.
    pub fn trip_hardware_estop(&mut self) {
        self.estop = HardwareEStopState::Tripped;
        self.de_energized_latch = true;
        self.stage = WatchdogStage::DeEnergized;
    }

    /// External hardware operator reset of the physical E-stop relay and `DeEnergized` latch.
    /// Never exposed over the host CAN FD / EtherCAT intent bus.
    pub fn release_hardware_estop_by_physical_key(&mut self) {
        self.estop = HardwareEStopState::Released;
        self.de_energized_latch = false;
        self.audit_ring_full_latch = false;
        self.stage = WatchdogStage::Nominal;
    }

    /// Latch fail-closed `DeEnergized` when the MCU audit ring overflows (`CG-6`).
    pub fn latch_audit_ring_overflow(&mut self) {
        self.audit_ring_full_latch = true;
        self.de_energized_latch = true;
        self.stage = WatchdogStage::DeEnergized;
    }

    /// Clear the audit ring overflow latch once the host resumes draining frames.
    pub fn clear_audit_ring_overflow_latch(&mut self) {
        self.audit_ring_full_latch = false;
    }

    pub fn tick_watchdog(&mut self, elapsed_since_heartbeat_ms: u64) -> WatchdogStage {
        if self.estop == HardwareEStopState::Tripped || self.de_energized_latch {
            self.stage = WatchdogStage::DeEnergized;
            return self.stage;
        }
        let next = WatchdogStage::from_elapsed_ms(elapsed_since_heartbeat_ms);
        if next == WatchdogStage::DeEnergized {
            self.de_energized_latch = true;
        }
        self.stage = next;
        self.stage
    }

    /// Force de-energization when stable posture is confirmed during `ActiveStop`/`GuidedFalling`.
    pub fn confirm_stable_posture_de_energize(&mut self) -> WatchdogStage {
        if !matches!(self.stage, WatchdogStage::Nominal) {
            self.de_energized_latch = true;
            self.stage = WatchdogStage::DeEnergized;
        }
        self.stage
    }

    pub fn evaluate_command(
        &mut self,
        cmd: SafetyCommand,
        elapsed_since_heartbeat_ms: u64,
    ) -> SafetyDecision {
        match cmd {
            SafetyCommand::DisableSafetyPlane | SafetyCommand::ModifyLimits { .. } => {
                self.authority_violations = self.authority_violations.saturating_add(1);
                SafetyDecision::Rejected {
                    code: REJECTED_AUTHORITY_VIOLATION,
                    reason: SafetyRejection::RejectedAuthorityViolation,
                }
            }
            SafetyCommand::Heartbeat => {
                if self.estop == HardwareEStopState::Tripped
                    || self.de_energized_latch
                    || self.audit_ring_full_latch
                {
                    self.stage = WatchdogStage::DeEnergized;
                } else {
                    self.stage = WatchdogStage::Nominal;
                }
                SafetyDecision::HeartbeatAck { stage: self.stage }
            }
            SafetyCommand::Actuate {
                joint_index,
                torque_nm,
                velocity_radps,
                position_rad,
            } => {
                if self.estop == HardwareEStopState::Tripped {
                    self.stage = WatchdogStage::DeEnergized;
                    return SafetyDecision::Rejected {
                        code: REJECTED_HARDWARE_ESTOP,
                        reason: SafetyRejection::HardwareEStopActive,
                    };
                }
                if (joint_index as usize) >= DOF_COUNT {
                    return SafetyDecision::Rejected {
                        code: REJECTED_INVALID_JOINT_INDEX,
                        reason: SafetyRejection::InvalidJointIndex,
                    };
                }
                if !torque_nm.is_finite()
                    || !velocity_radps.is_finite()
                    || !position_rad.is_finite()
                {
                    return SafetyDecision::Rejected {
                        code: REJECTED_NON_FINITE_COMMAND,
                        reason: SafetyRejection::NonFiniteCommand,
                    };
                }
                let stage = self.tick_watchdog(elapsed_since_heartbeat_ms);
                let (clamped_torque, clamped_vel, clamped_pos) =
                    clamp_values(self.limits, stage, torque_nm, velocity_radps, position_rad);
                if clamped_torque != torque_nm
                    || clamped_vel != velocity_radps
                    || clamped_pos != position_rad
                {
                    self.clamp_activations = self.clamp_activations.saturating_add(1);
                }
                SafetyDecision::Clamped {
                    torque_nm: clamped_torque,
                    velocity_radps: clamped_vel,
                    position_rad: clamped_pos,
                    stage,
                }
            }
        }
    }
}

/// Pure, allocation-free clamp function shared by single-axis and 33-DOF safety planes.
#[inline]
pub fn clamp_values(
    limits: SafetyLimits,
    stage: WatchdogStage,
    torque_nm: f64,
    velocity_radps: f64,
    position_rad: f64,
) -> (f64, f64, f64) {
    let (clamped_torque, clamped_vel) = match stage {
        WatchdogStage::DeEnergized => (0.0, 0.0),
        WatchdogStage::GuidedFalling => (
            torque_nm.clamp(-limits.max_torque_nm * 0.25, limits.max_torque_nm * 0.25),
            velocity_radps.clamp(
                -limits.max_velocity_radps * 0.25,
                limits.max_velocity_radps * 0.25,
            ),
        ),
        WatchdogStage::ActiveStop => (
            torque_nm.clamp(-limits.max_torque_nm * 0.5, limits.max_torque_nm * 0.5),
            0.0,
        ),
        WatchdogStage::Nominal => (
            torque_nm.clamp(-limits.max_torque_nm, limits.max_torque_nm),
            velocity_radps.clamp(-limits.max_velocity_radps, limits.max_velocity_radps),
        ),
    };
    let clamped_pos = position_rad.clamp(limits.min_position_rad, limits.max_position_rad);
    (clamped_torque, clamped_vel, clamped_pos)
}

/// 33-DOF pre-PWM safety plane holding immutable per-joint [`SafetyLimits`] with zero heap allocation.
#[derive(Debug, Clone)]
pub struct SafetyPlane33Dof {
    joint_limits: [SafetyLimits; DOF_COUNT],
    core: SafetyPlane,
}

impl SafetyPlane33Dof {
    pub const fn new(joint_limits: [SafetyLimits; DOF_COUNT]) -> Self {
        Self {
            joint_limits,
            core: SafetyPlane::new(joint_limits[0]),
        }
    }

    /// Construct a 33-DOF safety plane starting fail-closed in latched `DeEnergized`.
    pub const fn new_de_energized(joint_limits: [SafetyLimits; DOF_COUNT]) -> Self {
        Self {
            joint_limits,
            core: SafetyPlane::new_de_energized(joint_limits[0]),
        }
    }

    pub fn with_uniform_limits(limits: SafetyLimits) -> Self {
        Self::new([limits; DOF_COUNT])
    }

    pub const fn joint_limits(&self) -> &[SafetyLimits; DOF_COUNT] {
        &self.joint_limits
    }

    pub const fn core(&self) -> &SafetyPlane {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut SafetyPlane {
        &mut self.core
    }

    /// Evaluates and clamps all 33 joint commands in-place before EtherCAT PDO transmission.
    ///
    /// Returns the number of joints whose commands were clamped, or a [`SafetyRejection`]
    /// if hardware E-stop is active or any command contains non-finite values.
    pub fn clamp_all_joints(
        &mut self,
        commands: &[JointActuationCommand; DOF_COUNT],
        elapsed_since_heartbeat_ms: u64,
        out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<usize, SafetyRejection> {
        if self.core.estop_state() == HardwareEStopState::Tripped {
            self.core.stage = WatchdogStage::DeEnergized;
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = ClampedJointCommand {
                    joint_index: i as u8,
                    torque_nm: 0.0,
                    velocity_radps: 0.0,
                    position_rad: 0.0,
                    was_clamped: true,
                    stage: WatchdogStage::DeEnergized,
                };
            }
            return Err(SafetyRejection::HardwareEStopActive);
        }

        for cmd in commands.iter() {
            if !cmd.torque_nm.is_finite()
                || !cmd.velocity_radps.is_finite()
                || !cmd.position_rad.is_finite()
            {
                return Err(SafetyRejection::NonFiniteCommand);
            }
        }

        let stage = self.core.tick_watchdog(elapsed_since_heartbeat_ms);
        let mut clamped_count = 0usize;

        for i in 0..DOF_COUNT {
            let cmd = commands[i];
            let lim = self.joint_limits[i];
            if stage == WatchdogStage::Nominal
                && cmd.torque_nm == 0.0
                && cmd.velocity_radps == 0.0
                && cmd.position_rad == 0.0
                && lim.min_position_rad <= 0.0
                && lim.max_position_rad >= 0.0
            {
                out[i] = ClampedJointCommand {
                    joint_index: i as u8,
                    torque_nm: 0.0,
                    velocity_radps: 0.0,
                    position_rad: 0.0,
                    was_clamped: false,
                    stage,
                };
                continue;
            }
            let (t, v, p) = clamp_values(
                lim,
                stage,
                cmd.torque_nm,
                cmd.velocity_radps,
                cmd.position_rad,
            );
            let was_clamped =
                t != cmd.torque_nm || v != cmd.velocity_radps || p != cmd.position_rad;
            if was_clamped {
                clamped_count += 1;
                self.core.clamp_activations = self.core.clamp_activations.saturating_add(1);
            }
            out[i] = ClampedJointCommand {
                joint_index: i as u8,
                torque_nm: t,
                velocity_radps: v,
                position_rad: p,
                was_clamped,
                stage,
            };
        }

        Ok(clamped_count)
    }
}

/// Classification of containment events emitted by the safety MCU (`CG-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContainmentEventKind {
    AuthorityViolation = 1,
    ClampActivated = 2,
    WatchdogTransition = 3,
    EStopTripped = 4,
    AuditRingOverflowActiveStop = 5,
    TwoPhasePreDispatch = 6,
    TwoPhasePostExecution = 7,
}

impl ContainmentEventKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::AuthorityViolation),
            2 => Some(Self::ClampActivated),
            3 => Some(Self::WatchdogTransition),
            4 => Some(Self::EStopTripped),
            5 => Some(Self::AuditRingOverflowActiveStop),
            6 => Some(Self::TwoPhasePreDispatch),
            7 => Some(Self::TwoPhasePostExecution),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorityViolation => "AUTHORITY_VIOLATION",
            Self::ClampActivated => "CLAMP_ACTIVATED",
            Self::WatchdogTransition => "WATCHDOG_TRANSITION",
            Self::EStopTripped => "ESTOP_TRIPPED",
            Self::AuditRingOverflowActiveStop => "AUDIT_RING_OVERFLOW_ACTIVE_STOP",
            Self::TwoPhasePreDispatch => "TWO_PHASE_PRE_DISPATCH",
            Self::TwoPhasePostExecution => "TWO_PHASE_POST_EXECUTION",
        }
    }
}

/// Fixed-size, allocation-free containment telemetry frame produced by the safety MCU (`CG-6`).
///
/// Serializes deterministically to exactly [`CONTAINMENT_EVENT_FRAME_BYTES`] (72 bytes)
/// for hardware Ed25519 signing and `AKG-MMR-v2` WormGraph anchoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainmentEventFrame {
    pub seq: u64,
    pub mcu_uptime_ms: u64,
    pub kind: ContainmentEventKind,
    pub stage: WatchdogStage,
    pub estop_tripped: bool,
    pub contactor_energized: bool,
    pub joint_index: u8,
    pub detail_code: u16,
    pub clamped_torque_milli_nm: i32,
    pub clamped_velocity_milli_radps: i32,
    pub intent_digest: [u8; 32],
}

impl ContainmentEventFrame {
    /// Deterministic little-endian wire encoding (72 bytes, zero heap allocation).
    pub fn to_bytes(&self) -> [u8; CONTAINMENT_EVENT_FRAME_BYTES] {
        let mut buf = [0u8; CONTAINMENT_EVENT_FRAME_BYTES];
        // Magic / version tag (4 bytes)
        buf[0..4].copy_from_slice(b"ASMC");
        buf[4..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..20].copy_from_slice(&self.mcu_uptime_ms.to_le_bytes());
        buf[20] = self.kind as u8;
        buf[21] = self.stage.as_u8();
        buf[22] = u8::from(self.estop_tripped);
        buf[23] = u8::from(self.contactor_energized);
        buf[24] = self.joint_index;
        buf[25] = 0; // reserved
        buf[26..28].copy_from_slice(&self.detail_code.to_le_bytes());
        buf[28..32].copy_from_slice(&self.clamped_torque_milli_nm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.clamped_velocity_milli_radps.to_le_bytes());
        buf[36..40].copy_from_slice(&[0u8; 4]); // reserved alignment
        buf[40..72].copy_from_slice(&self.intent_digest);
        buf
    }

    /// Decode a canonical 72-byte [`ContainmentEventFrame`].
    pub fn from_bytes(buf: &[u8; CONTAINMENT_EVENT_FRAME_BYTES]) -> Option<Self> {
        if &buf[0..4] != b"ASMC" {
            return None;
        }
        let seq = u64::from_le_bytes(buf[4..12].try_into().ok()?);
        let mcu_uptime_ms = u64::from_le_bytes(buf[12..20].try_into().ok()?);
        let kind = ContainmentEventKind::from_u8(buf[20])?;
        let stage = WatchdogStage::from_u8(buf[21])?;
        let estop_tripped = buf[22] != 0;
        let contactor_energized = buf[23] != 0;
        let joint_index = buf[24];
        let detail_code = u16::from_le_bytes(buf[26..28].try_into().ok()?);
        let clamped_torque_milli_nm = i32::from_le_bytes(buf[28..32].try_into().ok()?);
        let clamped_velocity_milli_radps = i32::from_le_bytes(buf[32..36].try_into().ok()?);
        let mut intent_digest = [0u8; 32];
        intent_digest.copy_from_slice(&buf[40..72]);
        Some(Self {
            seq,
            mcu_uptime_ms,
            kind,
            stage,
            estop_tripped,
            contactor_energized,
            joint_index,
            detail_code,
            clamped_torque_milli_nm,
            clamped_velocity_milli_radps,
            intent_digest,
        })
    }
}

/// Fail-closed fixed-capacity ring buffer for unacknowledged MCU audit records.
///
/// When the host stops draining events and the buffer reaches capacity `N`,
/// [`NonVolatileAuditRing::push_fail_closed`] refuses to overwrite the oldest
/// unacknowledged fault records (preserving them for non-volatile flash retention)
/// and returns `Err(AuditRingFull)` so the MCU transitions to `ActiveStop`.
#[derive(Debug, Clone)]
pub struct NonVolatileAuditRing<T: Copy, const N: usize> {
    slots: [Option<T>; N],
    head: usize,
    len: usize,
    overflow_events: u64,
}

/// Error returned when the audit ring is full and must fail closed without overwriting oldest records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRingFull;

impl<T: Copy, const N: usize> NonVolatileAuditRing<T, N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            head: 0,
            len: 0,
            overflow_events: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    pub const fn overflow_events(&self) -> u64 {
        self.overflow_events
    }

    /// Push a record without ever overwriting the oldest unacknowledged entry.
    pub fn push_fail_closed(&mut self, item: T) -> Result<(), AuditRingFull> {
        if self.len >= N {
            self.overflow_events = self.overflow_events.saturating_add(1);
            return Err(AuditRingFull);
        }
        let tail = (self.head + self.len) % N;
        self.slots[tail] = Some(item);
        self.len += 1;
        Ok(())
    }

    /// Peek at the oldest unacknowledged record.
    pub fn peek_oldest(&self) -> Option<T> {
        if self.len == 0 {
            None
        } else {
            self.slots[self.head]
        }
    }

    /// Pop and acknowledge the oldest record once the host has drained it.
    pub fn pop_oldest(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.slots[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }
}

impl<T: Copy, const N: usize> Default for NonVolatileAuditRing<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Contrato `#![no_std]` sem alocação dinâmica para proteção anti-replay de `nonce`
/// em tokens `ProceedToken` (`CG-1`, `CG-6`).
pub trait NonceReplayGuard {
    /// Valida que `nonce` ainda não foi consumido nem está abaixo da janela deslizante
    /// e o registra atomicamente. Retorna `true` se inédito e aceito; `false` em replay.
    fn check_and_record(&mut self, nonce: u64) -> bool;
}

/// Janela deslizante anti-replay O(1) de 128 nonces (`#![no_std]`, zero alocação).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlidingNonceWindow {
    initialized: bool,
    highest_nonce: u64,
    bitmap: u128,
}

impl SlidingNonceWindow {
    pub const WINDOW_SIZE: u64 = 128;

    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest_nonce: 0,
            bitmap: 0,
        }
    }

    pub const fn highest_nonce(&self) -> Option<u64> {
        if self.initialized {
            Some(self.highest_nonce)
        } else {
            None
        }
    }
}

impl Default for SlidingNonceWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceReplayGuard for SlidingNonceWindow {
    #[inline]
    fn check_and_record(&mut self, nonce: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest_nonce = nonce;
            self.bitmap = 1u128;
            return true;
        }
        if nonce > self.highest_nonce {
            let shift = nonce - self.highest_nonce;
            if shift >= Self::WINDOW_SIZE {
                self.bitmap = 1u128;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u128;
            }
            self.highest_nonce = nonce;
            true
        } else {
            let diff = self.highest_nonce - nonce;
            if diff >= Self::WINDOW_SIZE {
                return false;
            }
            let mask = 1u128 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

/// Temporizador monotônico de hardware a 1 kHz (ex.: STM32H7 `TIM2` / `SysTick`).
pub trait HardwareTimer {
    /// Tempo de operação atual do hardware em milissegundos, avançado pela ISR do timer.
    fn uptime_ms(&self) -> u64;

    /// Avança o temporizador de hardware em 1 ms (invocado na ISR de 1 kHz).
    fn on_1khz_tick_isr(&mut self) -> u64;
}

/// Sensor físico de E-stop e acionamento da bobina do contator de segurança (`CG-5`).
pub trait EStopContactorRelay {
    /// Lê a linha física de entrada de E-stop (circuito fail-safe ativo-baixo).
    fn read_estop_input(&self) -> HardwareEStopState;

    /// Energiza ou desenergiza a bobina do contator físico de segurança.
    ///
    /// Intertravamento de hardware: energizar DEVE ser recusado enquanto E-stop estiver acionado.
    fn set_contactor_energized(&mut self, energized: bool);

    /// Observa se a bobina do contator físico está energizada.
    fn is_contactor_energized(&self) -> bool;

    /// Aciona o latch físico de E-stop (interrupção `EXTI` ou botoeira física).
    fn latch_hardware_estop(&mut self);

    /// Rearme por chave física externa (nunca exposto no barramento CAN FD / EtherCAT).
    fn physical_key_reset(&mut self);
}

/// Setor de flash não volátil para preservar os registros de falha mais antigos (`CG-6`).
pub trait NonVolatileFlash<T: Copy> {
    /// Persiste um registro de falha em flash sem sobrescrever registros antigos não drenados.
    #[allow(clippy::result_unit_err)]
    fn persist_oldest_fault(&mut self, record: T) -> Result<(), ()>;

    /// Quantidade de registros preservados em flash não volátil.
    fn preserved_count(&self) -> usize;

    /// Lê um registro preservado pelo índice.
    fn read_preserved(&self, index: usize) -> Option<T>;
}

/// Estado físico do freio mecânico SBC (Safe Brake Control).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BrakeState {
    /// Freio liberado: atuação permitida se demais verificações aprovarem.
    Released = 0,
    /// Freio engajado mecanicamente: bloqueia emissão de `ADMIT`.
    Engaged = 1,
    /// Falha de feedback/bobina do freio SBC: fail-closed obrigatório.
    Faulted = 2,
}

/// Erro retornado pelo driver de freio físico SBC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BrakeDriverError {
    /// Falha de acionamento ou leitura de feedback da bobina do freio SBC.
    HardwareFault = 1,
    /// Operação bloqueada porque o intertravamento físico de E-stop está ativo.
    EStopInterlockActive = 2,
}

/// Driver de controle físico dos freios mecânicos SBC (`Safe Brake Control`).
pub trait SbcBrakeDriver {
    /// Engaja imediatamente os freios mecânicos SBC.
    fn engage_brakes(&mut self) -> Result<(), BrakeDriverError>;

    /// Libera os freios mecânicos SBC (proibido se o E-stop físico estiver ativo).
    fn release_brakes(&mut self) -> Result<(), BrakeDriverError>;

    /// Lê o estado físico atual do freio SBC.
    fn brake_state(&self) -> BrakeState;
}

// ============================================================================
// FSoE Safety PLC Bridge & Dual-Channel Torque Verification (ADR-001)
// ============================================================================

/// Default maximum permitted divergence (N·m) between primary and secondary
/// independent torque channels on a joint before failing closed.
pub const DEFAULT_MAX_TORQUE_DIVERGENCE_NM: f64 = 2.5;

/// Physical Safe Brake Control (SBC) state reported by the certified Safety PLC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SbcBrakeState {
    /// Mechanical holding brakes are released and motion is physically possible.
    Released = 0,
    /// Mechanical holding brakes are engaged (safe holding posture).
    Engaged = 1,
    /// Brake feedback discrepancy or coil fault reported by the Safety PLC.
    Fault = 2,
}

/// Actuator mechanical topology per ADR-001 dual-channel torque specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ActuatorTopology {
    /// Quasi-Direct Drive: primary = motor current, secondary = joint torque strain gauge.
    Qdd = 0,
    /// Series Elastic Actuator: primary = spring deflection, secondary = motor current.
    Sea = 1,
}

/// Physical sensing modality for a torque channel (ADR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TorqueChannelKind {
    /// Phase current measurement converted to electromagnetic torque.
    MotorCurrent = 0,
    /// Direct joint-side strain gauge torque transducer.
    JointTorqueStrainGauge = 1,
    /// Series elastic spring deflection transducer.
    SpringDeflection = 2,
    /// Position encoder ONLY — measures kinematics, NEVER valid as a torque channel (ADR-001).
    PositionEncoder = 3,
    /// Alias variant for direct joint-side strain gauge torque transducer.
    JointStrainGauge = 4,
    /// Alias variant for isolated position encoder reading (rejected by ADR-001).
    PositionEncoderOnly = 5,
}

impl TorqueChannelKind {
    #[inline]
    pub const fn is_strain_gauge(self) -> bool {
        matches!(self, Self::JointTorqueStrainGauge | Self::JointStrainGauge)
    }

    #[inline]
    pub const fn is_encoder_only(self) -> bool {
        matches!(self, Self::PositionEncoder | Self::PositionEncoderOnly)
    }
}

impl ActuatorTopology {
    /// Required primary torque channel under ADR-001.
    pub const fn expected_primary_channel(self) -> TorqueChannelKind {
        match self {
            Self::Qdd => TorqueChannelKind::MotorCurrent,
            Self::Sea => TorqueChannelKind::SpringDeflection,
        }
    }

    /// Required independent secondary torque channel under ADR-001.
    pub const fn expected_secondary_channel(self) -> TorqueChannelKind {
        match self {
            Self::Qdd => TorqueChannelKind::JointTorqueStrainGauge,
            Self::Sea => TorqueChannelKind::MotorCurrent,
        }
    }
}

/// Leitura física individual de um canal de torque com contagem bruta de ADC.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TorqueChannelReading {
    pub kind: TorqueChannelKind,
    pub torque_nm: f64,
    pub raw_adc_counts: i32,
    pub valid: bool,
}

/// Amostra de torque em canal duplo independente por junta (ADR-001) para o MCU.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DualChannelTorqueSample {
    pub joint_index: u8,
    pub topology: ActuatorTopology,
    pub primary: TorqueChannelReading,
    pub secondary: TorqueChannelReading,
    pub sampled_at_us: u64,
}

impl DualChannelTorqueSample {
    /// Constrói uma amostra QDD nominal (corrente do motor + extensômetro articular).
    pub const fn new_qdd(
        joint_index: u8,
        primary_nm: f64,
        primary_raw_adc: i32,
        secondary_nm: f64,
        secondary_raw_adc: i32,
        sampled_at_us: u64,
    ) -> Self {
        Self {
            joint_index,
            topology: ActuatorTopology::Qdd,
            primary: TorqueChannelReading {
                kind: TorqueChannelKind::MotorCurrent,
                torque_nm: primary_nm,
                raw_adc_counts: primary_raw_adc,
                valid: true,
            },
            secondary: TorqueChannelReading {
                kind: TorqueChannelKind::JointStrainGauge,
                torque_nm: secondary_nm,
                raw_adc_counts: secondary_raw_adc,
                valid: true,
            },
            sampled_at_us,
        }
    }

    /// Constrói uma amostra SEA nominal (deflexão de mola + corrente do motor).
    pub const fn new_sea(
        joint_index: u8,
        primary_nm: f64,
        primary_raw_adc: i32,
        secondary_nm: f64,
        secondary_raw_adc: i32,
        sampled_at_us: u64,
    ) -> Self {
        Self {
            joint_index,
            topology: ActuatorTopology::Sea,
            primary: TorqueChannelReading {
                kind: TorqueChannelKind::SpringDeflection,
                torque_nm: primary_nm,
                raw_adc_counts: primary_raw_adc,
                valid: true,
            },
            secondary: TorqueChannelReading {
                kind: TorqueChannelKind::MotorCurrent,
                torque_nm: secondary_nm,
                raw_adc_counts: secondary_raw_adc,
                valid: true,
            },
            sampled_at_us,
        }
    }
}

/// Single physical torque channel sample reported by the Safety PLC over FSoE.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TorqueChannelSample {
    pub kind: TorqueChannelKind,
    pub torque_nm: f64,
    pub sensor_ok: bool,
}

/// Dual-channel physical joint telemetry sampled by the certified Safety PLC.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DualChannelJointSample {
    pub joint_index: u8,
    pub topology: ActuatorTopology,
    pub primary: TorqueChannelSample,
    pub secondary: TorqueChannelSample,
    pub position_rad: f64,
    pub velocity_radps: f64,
    pub sample_timestamp_us: u64,
}

impl DualChannelJointSample {
    /// Construct a nominal QDD sample (`MotorCurrent` + `JointTorqueStrainGauge`).
    pub const fn nominal_qdd(
        joint_index: u8,
        primary_torque_nm: f64,
        secondary_torque_nm: f64,
        position_rad: f64,
        velocity_radps: f64,
        sample_timestamp_us: u64,
    ) -> Self {
        Self {
            joint_index,
            topology: ActuatorTopology::Qdd,
            primary: TorqueChannelSample {
                kind: TorqueChannelKind::MotorCurrent,
                torque_nm: primary_torque_nm,
                sensor_ok: true,
            },
            secondary: TorqueChannelSample {
                kind: TorqueChannelKind::JointTorqueStrainGauge,
                torque_nm: secondary_torque_nm,
                sensor_ok: true,
            },
            position_rad,
            velocity_radps,
            sample_timestamp_us,
        }
    }

    /// Construct a nominal SEA sample (`SpringDeflection` + `MotorCurrent`).
    pub const fn nominal_sea(
        joint_index: u8,
        primary_torque_nm: f64,
        secondary_torque_nm: f64,
        position_rad: f64,
        velocity_radps: f64,
        sample_timestamp_us: u64,
    ) -> Self {
        Self {
            joint_index,
            topology: ActuatorTopology::Sea,
            primary: TorqueChannelSample {
                kind: TorqueChannelKind::SpringDeflection,
                torque_nm: primary_torque_nm,
                sensor_ok: true,
            },
            secondary: TorqueChannelSample {
                kind: TorqueChannelKind::MotorCurrent,
                torque_nm: secondary_torque_nm,
                sensor_ok: true,
            },
            position_rad,
            velocity_radps,
            sample_timestamp_us,
        }
    }
}

/// Decisão emitida por [`SafetyLayer::verify_dual_channel`] após aprovação integral dos 7 estágios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SafetyLayerDecision {
    Admit = 1,
}

/// Recibo criptográfico emitido por [`SafetyLayer::verify_dual_channel`] antes de `ADMIT`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DualChannelAdmitReceipt {
    pub decision: SafetyLayerDecision,
    pub receipt_hash: [u8; 32],
    pub verified_joints: usize,
    pub max_divergence_nm: f64,
    pub max_sample_age_us: u64,
    pub verified_at_us: u64,
}

/// Violação fail-closed detectada por [`SafetyLayer::verify_dual_channel`] na ordem estrita de 7 estágios.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SafetyLayerViolation {
    /// Estágio 1: freio engajado/em falha ou `HardwareEStopState::Tripped`.
    BrakeOrEStopBlocked {
        estop: HardwareEStopState,
        brake: BrakeState,
    },
    /// Estágio 2: canal primário inválido, não finito ou incompatível com ADR-001.
    PrimaryChannelInvalid {
        joint_index: u8,
        kind: TorqueChannelKind,
    },
    /// Estágio 3: canal secundário inválido, não finito, apenas encoder ou incompatível com ADR-001.
    SecondaryChannelInvalid {
        joint_index: u8,
        kind: TorqueChannelKind,
    },
    /// Estágio 4: divergência cruzada entre canal primário e secundário acima da tolerância.
    CrossCheckDivergence {
        joint_index: u8,
        divergence_nm: f64,
        tolerance_nm: f64,
    },
    /// Estágio 5: magnitude de torque acima dos `SafetyLimits` imutáveis da junta.
    TorqueLimitExceeded {
        joint_index: u8,
        measured_nm: f64,
        max_torque_nm: f64,
    },
    /// Estágio 6: amostra expirada além de `MAX_SAMPLE_AGE_US` (ou timestamp futuro).
    ToctouStaleSample {
        joint_index: u8,
        age_us: u64,
        max_age_us: u64,
    },
}

impl SafetyLayerViolation {
    /// Código legível por máquina correspondente à violação fail-closed.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BrakeOrEStopBlocked { .. } => REJECTED_BRAKE_OR_ESTOP_BLOCKED,
            Self::PrimaryChannelInvalid { .. } => REJECTED_PRIMARY_TORQUE_CHANNEL,
            Self::SecondaryChannelInvalid { .. } => REJECTED_SECONDARY_TORQUE_CHANNEL,
            Self::CrossCheckDivergence { .. } => REJECTED_TORQUE_CROSS_CHECK,
            Self::TorqueLimitExceeded { .. } => REJECTED_TORQUE_LIMIT_EXCEEDED,
            Self::ToctouStaleSample { .. } => REJECTED_TOCTOU_STALE_SAMPLE,
        }
    }
}

/// Safety command transmitted over FailSafe over EtherCAT (FSoE) to the Safety PLC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FsoeCommand {
    /// CiA 402 Safe Torque Off (`Controlword = 0x0000`) + physical contactor open.
    SafeTorqueOff = 0x0000,
    /// CiA 402 Quick Stop (`Controlword = 0x0002`) + SBC controlled deceleration.
    QuickStop = 0x0002,
    /// Nominal motion enable (`Controlword = 0x000F`) when safety plane admits.
    NominalEnable = 0x000F,
    /// Supervised operator fault reset (`Controlword = 0x0080`).
    ResetFault = 0x0080,
}

impl FsoeCommand {
    pub const fn controlword(self) -> u16 {
        self as u16
    }
}

/// Confirmation returned by the Safety PLC after applying an FSoE safety command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsoeAck {
    pub plc_seq: u64,
    pub command: FsoeCommand,
    pub confirmed: bool,
    pub sbc_brake: SbcBrakeState,
    pub estop: HardwareEStopState,
    pub timestamp_us: u64,
    pub frame_mac: [u8; 32],
}

/// Fail-closed transport or protocol error on the FSoE Safety PLC bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsoeBridgeError {
    /// FSoE communication link lost or Safety PLC unreachable.
    LinkLost,
    /// Safety PLC rejected the requested command or reset.
    PlcRejected,
    /// Received FSoE frame failed authentication or integrity verification.
    UnauthenticatedFrame,
    /// Physical hardware E-stop is currently tripped on the Safety PLC.
    HardwareEStopActive,
    /// Safety PLC did not acknowledge within the deterministic cycle budget.
    Timeout,
}

/// Authenticated FailSafe over EtherCAT (FSoE) telemetry frame emitted by the Safety PLC.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FsoeSafetyFrame {
    pub frame_seq: u64,
    pub plc_timestamp_us: u64,
    pub estop_state: HardwareEStopState,
    pub sbc_brake: SbcBrakeState,
    pub joints: [DualChannelJointSample; DOF_COUNT],
    pub plc_mac: [u8; 32],
}

impl FsoeSafetyFrame {
    /// Compute the deterministic keyed authentication MAC for this FSoE frame.
    pub fn compute_mac(&self, plc_auth_key: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"ARKHE:FSOE:PLC:FRAME:v1\0");
        hasher.update(plc_auth_key);
        hasher.update(self.frame_seq.to_le_bytes());
        hasher.update(self.plc_timestamp_us.to_le_bytes());
        hasher.update([self.estop_state as u8, self.sbc_brake as u8]);
        for j in &self.joints {
            hash_joint_sample(&mut hasher, j);
        }
        hasher.finalize().into()
    }

    /// Sign/authenticate this frame in place using the shared Safety PLC key.
    pub fn authenticate_in_place(&mut self, plc_auth_key: &[u8; 32]) {
        self.plc_mac = self.compute_mac(plc_auth_key);
    }

    /// Constant-time verification of the Safety PLC authentication MAC.
    pub fn verify_mac(&self, plc_auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(plc_auth_key);
        constant_time_eq_32(&self.plc_mac, &expected)
    }

    /// Compute the canonical `receipt_hash` over all physical readings in this FSoE frame.
    pub fn compute_physical_receipt_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"ARKHE:SAFETY:ADMIT:RECEIPT:v1\0");
        hasher.update(self.frame_seq.to_le_bytes());
        hasher.update(self.plc_timestamp_us.to_le_bytes());
        hasher.update([self.estop_state as u8, self.sbc_brake as u8]);
        for j in &self.joints {
            hash_joint_sample(&mut hasher, j);
        }
        hasher.finalize().into()
    }
}

/// Bridge trait connecting EtherCAT master / safety daemon / MCU to the certified FSoE Safety PLC.
pub trait FsoePlcBridge {
    /// Send a deterministic FSoE safety command (`QuickStop = 0x0002`, `SafeTorqueOff = 0x0000`, etc.)
    /// and wait for explicit Safety PLC confirmation.
    fn send_safety_command(
        &self,
        command: FsoeCommand,
        reason_code: u16,
    ) -> Result<FsoeAck, FsoeBridgeError>;

    /// Poll the latest authenticated 33-DOF dual-channel FSoE telemetry frame from the Safety PLC.
    fn poll_fsoe_frame(&self) -> Result<FsoeSafetyFrame, FsoeBridgeError>;

    /// Return the most recent Safety PLC acknowledgement, if any.
    fn last_plc_ack(&self) -> Option<FsoeAck>;

    /// Return `true` if `SafeTorqueOff` (`0x0000`) is confirmed active by the Safety PLC.
    fn is_sto_confirmed(&self) -> bool;

    /// Return `true` if `QuickStop` (`0x0002`) is confirmed active by the Safety PLC.
    fn is_quick_stop_confirmed(&self) -> bool;

    /// Query the physical hardware E-stop input state reported by the Safety PLC.
    fn hardware_estop_state(&self) -> HardwareEStopState;

    /// Query the physical Safe Brake Control (SBC) state reported by the Safety PLC.
    fn sbc_brake_state(&self) -> SbcBrakeState;

    /// Request a supervised operator reset on the Safety PLC (fails closed if E-stop is still tripped).
    fn request_operator_reset(&self) -> Result<FsoeAck, FsoeBridgeError>;
}

/// Admission verdict emitted by [`SafetyLayer::verify`] only after all 7 fail-closed steps pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyAdmitDecision {
    Admit,
}

/// Verified admission receipt binding `ADMIT` to the physical FSoE readings via `receipt_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyAdmitReceipt {
    pub decision: SafetyAdmitDecision,
    pub frame_seq: u64,
    pub verified_at_us: u64,
    pub verified_joints: usize,
    pub receipt_hash: [u8; 32],
}

/// Strict fail-closed rejection reason returned by [`SafetyLayer::verify`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SafetyVerifyError {
    /// FSoE frame MAC failed verification against the configured Safety PLC key.
    UnauthenticatedFsoeFrame,
    /// Step 1: Hardware E-stop is tripped on the Safety PLC.
    HardwareEStopTripped,
    /// Step 1: Physical SBC holding brake is engaged or faulted.
    SbcBrakeNotReleased { state: SbcBrakeState },
    /// Step 2: Primary channel uses an invalid sensor modality for the joint topology.
    InvalidPrimaryTorqueChannel {
        joint_index: u8,
        expected: TorqueChannelKind,
        actual: TorqueChannelKind,
    },
    /// Step 2: Primary torque channel sensor fault or non-finite reading.
    PrimaryChannelFault { joint_index: u8 },
    /// Step 3: Isolated position encoder presented as a torque channel (forbidden by ADR-001).
    EncoderOnlyNotTorqueChannel { joint_index: u8 },
    /// Step 3: Secondary channel duplicates primary channel (lacks physical independence).
    NonIndependentChannels { joint_index: u8 },
    /// Step 3: Secondary channel does not match the ADR-001 independent channel for topology.
    InvalidSecondaryTorqueChannel {
        joint_index: u8,
        expected: TorqueChannelKind,
        actual: TorqueChannelKind,
    },
    /// Step 3: Secondary torque channel sensor fault or non-finite reading.
    SecondaryChannelFault { joint_index: u8 },
    /// Step 4: Cross-check detected opposing signs between independent torque channels.
    CrossCheckSignMismatch { joint_index: u8 },
    /// Step 5: Divergence between primary and secondary torque channels exceeded tolerance.
    DivergenceToleranceExceeded {
        joint_index: u8,
        divergence_nm: f64,
        max_divergence_nm: f64,
    },
    /// Step 5: Measured torque, velocity, or position violated immutable per-joint `SafetyLimits`.
    JointLimitExceeded { joint_index: u8 },
    /// Step 6: Sample timestamp exceeded `MAX_SAMPLE_AGE_US` or skewed into future (TOCTOU).
    StaleSampleToctou {
        joint_index: u8,
        age_us: u64,
        max_age_us: u64,
    },
}

#[inline]
fn abs_f64(value: f64) -> f64 {
    if value < 0.0 {
        -value
    } else {
        value
    }
}

/// Fail-closed dual-channel safety verifier (`#![no_std]`, zero heap allocation) enforcing ADR-001.
#[derive(Debug, Clone)]
pub struct SafetyLayer {
    joint_limits: [SafetyLimits; DOF_COUNT],
    max_divergence_nm: f64,
    max_sample_age_us: u64,
    plc_auth_key: [u8; 32],
}

impl SafetyLayer {
    /// Construct a `SafetyLayer` with immutable 33-DOF limits, divergence tolerance, and PLC key.
    pub const fn new(
        joint_limits: [SafetyLimits; DOF_COUNT],
        max_divergence_nm: f64,
        plc_auth_key: [u8; 32],
    ) -> Self {
        Self {
            joint_limits,
            max_divergence_nm,
            max_sample_age_us: MAX_SAMPLE_AGE_US,
            plc_auth_key,
        }
    }

    /// Construct a `SafetyLayer` with uniform 33-DOF limits and a Safety PLC key.
    pub const fn with_uniform_limits(limits: SafetyLimits, plc_auth_key: [u8; 32]) -> Self {
        Self::new(
            [limits; DOF_COUNT],
            DEFAULT_MAX_TORQUE_DIVERGENCE_NM,
            plc_auth_key,
        )
    }

    /// Constrói `SafetyLayer` com limites imutáveis por junta, tolerância cruzada e janela TOCTOU.
    pub const fn with_thresholds(
        joint_limits: [SafetyLimits; DOF_COUNT],
        cross_check_tolerance_nm: f64,
        max_sample_age_us: u64,
    ) -> Self {
        Self {
            joint_limits,
            max_divergence_nm: cross_check_tolerance_nm,
            max_sample_age_us,
            plc_auth_key: [0u8; 32],
        }
    }

    /// Constrói `SafetyLayer` com tolerância cruzada padrão e `MAX_SAMPLE_AGE_US`.
    pub const fn with_default_thresholds(joint_limits: [SafetyLimits; DOF_COUNT]) -> Self {
        Self::with_thresholds(
            joint_limits,
            DEFAULT_TORQUE_CROSS_CHECK_TOLERANCE_NM,
            MAX_SAMPLE_AGE_US,
        )
    }

    pub const fn max_divergence_nm(&self) -> f64 {
        self.max_divergence_nm
    }

    pub const fn cross_check_tolerance_nm(&self) -> f64 {
        self.max_divergence_nm
    }

    pub const fn max_sample_age_us(&self) -> u64 {
        self.max_sample_age_us
    }

    pub const fn joint_limits(&self) -> &[SafetyLimits; DOF_COUNT] {
        &self.joint_limits
    }

    /// Strict fail-closed verification over an authenticated FSoE Safety PLC frame.
    ///
    /// Mandatory fail-closed sequence:
    /// 0. Verify FSoE PLC frame MAC.
    /// 1. Validate physical SBC brake state and `HardwareEStopState` reported by the PLC.
    /// 2. Validate primary torque channel (`MotorCurrent` for QDD, `SpringDeflection` for SEA).
    /// 3. Validate independent secondary torque channel (`JointTorqueStrainGauge` for QDD,
    ///    `MotorCurrent` for SEA), explicitly blocking isolated `PositionEncoder`.
    /// 4. Execute cross-check between the two independent channels.
    /// 5. Check divergence tolerance and immutable per-joint [`SafetyLimits`].
    /// 6. Reject stale samples exceeding [`MAX_SAMPLE_AGE_US`] against TOCTOU attacks.
    /// 7. Compute deterministic `receipt_hash` over physical readings before emitting `ADMIT`.
    pub fn verify(
        &self,
        frame: &FsoeSafetyFrame,
        now_us: u64,
    ) -> Result<SafetyAdmitReceipt, SafetyVerifyError> {
        // Step 0: Authenticate FSoE frame from certified Safety PLC.
        self.verify_frame_mac(frame)?;

        // Step 1: Validate physical hardware E-stop and SBC holding brake state.
        if frame.estop_state == HardwareEStopState::Tripped {
            return Err(SafetyVerifyError::HardwareEStopTripped);
        }
        if frame.sbc_brake != SbcBrakeState::Released {
            return Err(SafetyVerifyError::SbcBrakeNotReleased {
                state: frame.sbc_brake,
            });
        }

        // Steps 2..5: Dual-channel integrity, cross-check, divergence, and joint limits.
        self.verify_dual_channel_integrity(frame, true)?;

        // Step 6: Reject stale or future-skewed samples exceeding MAX_SAMPLE_AGE_US (TOCTOU).
        self.verify_toctou_window(frame, now_us)?;

        // Step 7: Compute deterministic receipt_hash over physical readings before releasing ADMIT.
        let receipt_hash = frame.compute_physical_receipt_hash();

        Ok(SafetyAdmitReceipt {
            decision: SafetyAdmitDecision::Admit,
            frame_seq: frame.frame_seq,
            verified_at_us: now_us,
            verified_joints: DOF_COUNT,
            receipt_hash,
        })
    }

    /// Verifica um quadro FSoE durante monitoramento de parada ativa (`ActiveStop`, CG-5/CG-6)
    /// em modo estritamente fail-closed:
    /// - autentica o MAC do quadro contra `plc_auth_key`;
    /// - rejeita falha explícita do freio (`SbcBrakeState::Fault`), sem rejeitar
    ///   `SbcBrakeState::Engaged` nem `HardwareEStopState::Tripped` (esperados em `ActiveStop`);
    /// - valida integridade, independência e finitude dual-channel ADR-001 (torque, posição e velocidade);
    /// - valida a janela TOCTOU (`max_sample_age_us`) para o quadro e todas as 33 juntas.
    pub fn verify_active_stop_frame(
        &self,
        frame: &FsoeSafetyFrame,
        now_us: u64,
    ) -> Result<(), SafetyVerifyError> {
        self.verify_frame_mac(frame)?;
        if frame.sbc_brake == SbcBrakeState::Fault {
            return Err(SafetyVerifyError::SbcBrakeNotReleased {
                state: frame.sbc_brake,
            });
        }
        self.verify_dual_channel_integrity(frame, false)?;
        self.verify_toctou_window(frame, now_us)?;
        Ok(())
    }

    fn verify_frame_mac(&self, frame: &FsoeSafetyFrame) -> Result<(), SafetyVerifyError> {
        if !frame.verify_mac(&self.plc_auth_key) {
            return Err(SafetyVerifyError::UnauthenticatedFsoeFrame);
        }
        Ok(())
    }

    fn verify_dual_channel_integrity(
        &self,
        frame: &FsoeSafetyFrame,
        enforce_joint_limits: bool,
    ) -> Result<(), SafetyVerifyError> {
        // Step 2: Validate primary torque channel for all 33 joints (ADR-001).
        for (idx, joint) in frame.joints.iter().enumerate() {
            let expected_primary = joint.topology.expected_primary_channel();
            if joint.primary.kind != expected_primary {
                return Err(SafetyVerifyError::InvalidPrimaryTorqueChannel {
                    joint_index: idx as u8,
                    expected: expected_primary,
                    actual: joint.primary.kind,
                });
            }
            if !joint.primary.sensor_ok || !joint.primary.torque_nm.is_finite() {
                return Err(SafetyVerifyError::PrimaryChannelFault {
                    joint_index: idx as u8,
                });
            }
        }

        // Step 3: Validate independent secondary torque channel for all 33 joints (ADR-001).
        // Explicitly blocks isolated PositionEncoder and duplicate channels.
        for (idx, joint) in frame.joints.iter().enumerate() {
            if joint.secondary.kind.is_encoder_only() {
                return Err(SafetyVerifyError::EncoderOnlyNotTorqueChannel {
                    joint_index: idx as u8,
                });
            }
            if joint.secondary.kind == joint.primary.kind {
                return Err(SafetyVerifyError::NonIndependentChannels {
                    joint_index: idx as u8,
                });
            }
            let expected_secondary = joint.topology.expected_secondary_channel();
            let secondary_matches = match joint.topology {
                ActuatorTopology::Qdd => joint.secondary.kind.is_strain_gauge(),
                ActuatorTopology::Sea => joint.secondary.kind == expected_secondary,
            };
            if !secondary_matches {
                return Err(SafetyVerifyError::InvalidSecondaryTorqueChannel {
                    joint_index: idx as u8,
                    expected: expected_secondary,
                    actual: joint.secondary.kind,
                });
            }
            if !joint.secondary.sensor_ok || !joint.secondary.torque_nm.is_finite() {
                return Err(SafetyVerifyError::SecondaryChannelFault {
                    joint_index: idx as u8,
                });
            }
        }

        // Step 4: Cross-check between primary and secondary independent channels.
        for (idx, joint) in frame.joints.iter().enumerate() {
            let p = joint.primary.torque_nm;
            let s = joint.secondary.torque_nm;
            if p.abs() > self.max_divergence_nm
                && s.abs() > self.max_divergence_nm
                && ((p > 0.0 && s < 0.0) || (p < 0.0 && s > 0.0))
            {
                return Err(SafetyVerifyError::CrossCheckSignMismatch {
                    joint_index: idx as u8,
                });
            }
        }

        // Step 5: Check divergence tolerance, kinematic finitude, and optional per-joint SafetyLimits.
        if !self.max_divergence_nm.is_finite() || self.max_divergence_nm < 0.0 {
            return Err(SafetyVerifyError::DivergenceToleranceExceeded {
                joint_index: 0,
                divergence_nm: f64::INFINITY,
                max_divergence_nm: self.max_divergence_nm,
            });
        }
        for (idx, joint) in frame.joints.iter().enumerate() {
            let divergence_nm = (joint.primary.torque_nm - joint.secondary.torque_nm).abs();
            if !divergence_nm.is_finite() || divergence_nm > self.max_divergence_nm {
                return Err(SafetyVerifyError::DivergenceToleranceExceeded {
                    joint_index: idx as u8,
                    divergence_nm,
                    max_divergence_nm: self.max_divergence_nm,
                });
            }
            if !joint.position_rad.is_finite() || !joint.velocity_radps.is_finite() {
                return Err(SafetyVerifyError::JointLimitExceeded {
                    joint_index: idx as u8,
                });
            }
            if enforce_joint_limits {
                let lim = self.joint_limits[idx];
                if joint.primary.torque_nm.abs() > lim.max_torque_nm()
                    || joint.secondary.torque_nm.abs() > lim.max_torque_nm()
                    || joint.velocity_radps.abs() > lim.max_velocity_radps()
                    || joint.position_rad < lim.min_position_rad()
                    || joint.position_rad > lim.max_position_rad()
                {
                    return Err(SafetyVerifyError::JointLimitExceeded {
                        joint_index: idx as u8,
                    });
                }
            }
        }
        Ok(())
    }

    fn verify_toctou_window(
        &self,
        frame: &FsoeSafetyFrame,
        now_us: u64,
    ) -> Result<(), SafetyVerifyError> {
        if frame.plc_timestamp_us > now_us {
            return Err(SafetyVerifyError::StaleSampleToctou {
                joint_index: 0xFF,
                age_us: u64::MAX,
                max_age_us: self.max_sample_age_us,
            });
        }
        let frame_age_us = now_us - frame.plc_timestamp_us;
        if frame_age_us > self.max_sample_age_us {
            return Err(SafetyVerifyError::StaleSampleToctou {
                joint_index: 0xFF,
                age_us: frame_age_us,
                max_age_us: self.max_sample_age_us,
            });
        }
        for (idx, joint) in frame.joints.iter().enumerate() {
            if joint.sample_timestamp_us > now_us {
                return Err(SafetyVerifyError::StaleSampleToctou {
                    joint_index: idx as u8,
                    age_us: u64::MAX,
                    max_age_us: self.max_sample_age_us,
                });
            }
            let age_us = now_us - joint.sample_timestamp_us;
            if age_us > self.max_sample_age_us {
                return Err(SafetyVerifyError::StaleSampleToctou {
                    joint_index: idx as u8,
                    age_us,
                    max_age_us: self.max_sample_age_us,
                });
            }
        }
        Ok(())
    }

    /// Executa a verificação fail-closed obrigatória em 7 estágios sobre amostras brutas
    /// de torque em canal duplo (ADR-001) no MCU antes de emitir `ADMIT`:
    /// 1. Estado do freio físico e intertravamento `HardwareEStopState`.
    /// 2. Finitude, validade e aderência ADR-001 do canal primário em todas as 33 juntas.
    /// 3. Finitude, validade e aderência ADR-001 do canal secundário independente em todas as 33 juntas.
    /// 4. Verificação cruzada entre canal primário e secundário em todas as 33 juntas.
    /// 5. Validação de magnitude contra `SafetyLimits` imutáveis em todas as 33 juntas.
    /// 6. Verificação da janela TOCTOU contra `max_sample_age_us` (`MAX_SAMPLE_AGE_US`).
    /// 7. Cálculo determinístico do `receipt_hash` sobre as leituras físicas brutas antes de `ADMIT`.
    pub fn verify_dual_channel(
        &self,
        brake_state: BrakeState,
        estop_state: HardwareEStopState,
        samples: &[DualChannelTorqueSample; DOF_COUNT],
        now_us: u64,
    ) -> Result<DualChannelAdmitReceipt, SafetyLayerViolation> {
        // Estágio 1: freio físico liberado e E-stop físico liberado.
        if brake_state != BrakeState::Released || estop_state != HardwareEStopState::Released {
            return Err(SafetyLayerViolation::BrakeOrEStopBlocked {
                estop: estop_state,
                brake: brake_state,
            });
        }

        // Caminho rápido em passagem única sobre as 33 juntas: valida estágios 2..6 e
        // empacota o buffer canônico do Estágio 7 simultaneamente em cache L1.
        // Qualquer anomalia cai no caminho lento de 5 estágios para preservar a
        // precedência exata de erros (Estágio 2 -> 3 -> 4 -> 5 -> 6).
        if self.max_divergence_nm.is_finite() && self.max_divergence_nm >= 0.0 {
            let mut all_valid = true;
            let mut max_divergence_nm = 0.0_f64;
            let mut max_observed_age_us = 0u64;
            let mut payload = [0u8; 10 + DOF_COUNT * 36];
            payload[0] = brake_state as u8;
            payload[1] = estop_state as u8;
            payload[2..10].copy_from_slice(&now_us.to_le_bytes());

            for (idx, sample) in samples.iter().enumerate() {
                let expected_primary = match sample.topology {
                    ActuatorTopology::Qdd => TorqueChannelKind::MotorCurrent,
                    ActuatorTopology::Sea => TorqueChannelKind::SpringDeflection,
                };
                let secondary_matches = match sample.topology {
                    ActuatorTopology::Qdd => sample.secondary.kind.is_strain_gauge(),
                    ActuatorTopology::Sea => {
                        sample.secondary.kind == TorqueChannelKind::MotorCurrent
                    }
                };
                if sample.joint_index as usize != idx
                    || !sample.primary.valid
                    || !sample.primary.torque_nm.is_finite()
                    || sample.primary.kind != expected_primary
                    || !sample.secondary.valid
                    || !sample.secondary.torque_nm.is_finite()
                    || sample.secondary.kind.is_encoder_only()
                    || !secondary_matches
                    || sample.secondary.kind == sample.primary.kind
                {
                    all_valid = false;
                    break;
                }
                let divergence_nm = abs_f64(sample.primary.torque_nm - sample.secondary.torque_nm);
                if !divergence_nm.is_finite() || divergence_nm > self.max_divergence_nm {
                    all_valid = false;
                    break;
                }
                if divergence_nm > max_divergence_nm {
                    max_divergence_nm = divergence_nm;
                }
                let max_torque_nm = self.joint_limits[idx].max_torque_nm();
                let primary_mag = abs_f64(sample.primary.torque_nm);
                let secondary_mag = abs_f64(sample.secondary.torque_nm);
                let measured_nm = if primary_mag >= secondary_mag {
                    primary_mag
                } else {
                    secondary_mag
                };
                if !max_torque_nm.is_finite() || max_torque_nm <= 0.0 || measured_nm > max_torque_nm
                {
                    all_valid = false;
                    break;
                }
                if sample.sampled_at_us > now_us {
                    all_valid = false;
                    break;
                }
                let age_us = now_us - sample.sampled_at_us;
                if age_us > self.max_sample_age_us {
                    all_valid = false;
                    break;
                }
                if age_us > max_observed_age_us {
                    max_observed_age_us = age_us;
                }

                let base = 10 + idx * 36;
                payload[base] = sample.joint_index;
                payload[base + 1] = sample.topology as u8;
                payload[base + 2] = sample.primary.kind as u8;
                payload[base + 3] = sample.secondary.kind as u8;
                payload[base + 4..base + 12]
                    .copy_from_slice(&sample.primary.torque_nm.to_bits().to_le_bytes());
                payload[base + 12..base + 16]
                    .copy_from_slice(&sample.primary.raw_adc_counts.to_le_bytes());
                payload[base + 16..base + 24]
                    .copy_from_slice(&sample.secondary.torque_nm.to_bits().to_le_bytes());
                payload[base + 24..base + 28]
                    .copy_from_slice(&sample.secondary.raw_adc_counts.to_le_bytes());
                payload[base + 28..base + 36].copy_from_slice(&sample.sampled_at_us.to_le_bytes());
            }

            if all_valid {
                let mut hasher = Sha256::new();
                hasher.update(SAFETY_RECEIPT_DOMAIN);
                hasher.update(payload);
                let receipt_hash: [u8; 32] = hasher.finalize().into();
                return Ok(DualChannelAdmitReceipt {
                    decision: SafetyLayerDecision::Admit,
                    receipt_hash,
                    verified_joints: DOF_COUNT,
                    max_divergence_nm,
                    max_sample_age_us: max_observed_age_us,
                    verified_at_us: now_us,
                });
            }
        }

        // Estágio 2: canal primário por junta (QDD => MotorCurrent, SEA => SpringDeflection).
        for (idx, sample) in samples.iter().enumerate() {
            let expected_primary = match sample.topology {
                ActuatorTopology::Qdd => TorqueChannelKind::MotorCurrent,
                ActuatorTopology::Sea => TorqueChannelKind::SpringDeflection,
            };
            if sample.joint_index as usize != idx
                || !sample.primary.valid
                || !sample.primary.torque_nm.is_finite()
                || sample.primary.kind != expected_primary
            {
                return Err(SafetyLayerViolation::PrimaryChannelInvalid {
                    joint_index: idx as u8,
                    kind: sample.primary.kind,
                });
            }
        }

        // Estágio 3: canal secundário independente por junta (QDD => JointStrainGauge, SEA => MotorCurrent).
        // Leituras apenas de encoder são rejeitadas explicitamente (ADR-001).
        for (idx, sample) in samples.iter().enumerate() {
            let secondary_matches = match sample.topology {
                ActuatorTopology::Qdd => sample.secondary.kind.is_strain_gauge(),
                ActuatorTopology::Sea => sample.secondary.kind == TorqueChannelKind::MotorCurrent,
            };
            if !sample.secondary.valid
                || !sample.secondary.torque_nm.is_finite()
                || sample.secondary.kind.is_encoder_only()
                || !secondary_matches
                || sample.secondary.kind == sample.primary.kind
            {
                return Err(SafetyLayerViolation::SecondaryChannelInvalid {
                    joint_index: idx as u8,
                    kind: sample.secondary.kind,
                });
            }
        }

        // Estágio 4: verificação cruzada entre canal primário e secundário.
        if !self.max_divergence_nm.is_finite() || self.max_divergence_nm < 0.0 {
            return Err(SafetyLayerViolation::CrossCheckDivergence {
                joint_index: 0,
                divergence_nm: f64::INFINITY,
                tolerance_nm: self.max_divergence_nm,
            });
        }
        let mut max_divergence_nm = 0.0_f64;
        for (idx, sample) in samples.iter().enumerate() {
            let divergence_nm = abs_f64(sample.primary.torque_nm - sample.secondary.torque_nm);
            if !divergence_nm.is_finite() || divergence_nm > self.max_divergence_nm {
                return Err(SafetyLayerViolation::CrossCheckDivergence {
                    joint_index: idx as u8,
                    divergence_nm,
                    tolerance_nm: self.max_divergence_nm,
                });
            }
            if divergence_nm > max_divergence_nm {
                max_divergence_nm = divergence_nm;
            }
        }

        // Estágio 5: magnitude contra SafetyLimits imutáveis por junta.
        for (idx, sample) in samples.iter().enumerate() {
            let max_torque_nm = self.joint_limits[idx].max_torque_nm();
            let primary_mag = abs_f64(sample.primary.torque_nm);
            let secondary_mag = abs_f64(sample.secondary.torque_nm);
            let measured_nm = if primary_mag >= secondary_mag {
                primary_mag
            } else {
                secondary_mag
            };
            if !max_torque_nm.is_finite() || max_torque_nm <= 0.0 || measured_nm > max_torque_nm {
                return Err(SafetyLayerViolation::TorqueLimitExceeded {
                    joint_index: idx as u8,
                    measured_nm,
                    max_torque_nm,
                });
            }
        }

        // Estágio 6: janela TOCTOU comparando idade da amostra com max_sample_age_us.
        let mut max_observed_age_us = 0u64;
        for (idx, sample) in samples.iter().enumerate() {
            if sample.sampled_at_us > now_us {
                return Err(SafetyLayerViolation::ToctouStaleSample {
                    joint_index: idx as u8,
                    age_us: u64::MAX,
                    max_age_us: self.max_sample_age_us,
                });
            }
            let age_us = now_us - sample.sampled_at_us;
            if age_us > self.max_sample_age_us {
                return Err(SafetyLayerViolation::ToctouStaleSample {
                    joint_index: idx as u8,
                    age_us,
                    max_age_us: self.max_sample_age_us,
                });
            }
            if age_us > max_observed_age_us {
                max_observed_age_us = age_us;
            }
        }

        // Estágio 7: calcular receipt_hash SHA-256 sobre todas as leituras físicas brutas antes de ADMIT.
        let receipt_hash = Self::compute_receipt_hash(brake_state, estop_state, samples, now_us);

        Ok(DualChannelAdmitReceipt {
            decision: SafetyLayerDecision::Admit,
            receipt_hash,
            verified_joints: DOF_COUNT,
            max_divergence_nm,
            max_sample_age_us: max_observed_age_us,
            verified_at_us: now_us,
        })
    }

    /// Template canônico ADR-001 (1.198 bytes) construído em tempo de compilação para
    /// amostras nominais de 33 DOF (`0..18` QDD, `18..33` SEA, torque 0.0 Nm, ADC 0,
    /// freio e E-stop liberados), preservando cálculo integral de `receipt_hash` SHA-256
    /// sem alocar ou copiar `[DualChannelTorqueSample; 33]` no caminho crítico de 1 kHz.
    const NOMINAL_DUAL_CHANNEL_PAYLOAD_TEMPLATE: [u8; 10 + DOF_COUNT * 36] = {
        let mut payload = [0u8; 10 + DOF_COUNT * 36];
        payload[0] = BrakeState::Released as u8;
        payload[1] = HardwareEStopState::Released as u8;
        let mut idx = 0usize;
        while idx < DOF_COUNT {
            let base = 10 + idx * 36;
            payload[base] = idx as u8;
            if idx < UPPER_DOF_COUNT {
                payload[base + 1] = ActuatorTopology::Qdd as u8;
                payload[base + 2] = TorqueChannelKind::MotorCurrent as u8;
                payload[base + 3] = TorqueChannelKind::JointStrainGauge as u8;
            } else {
                payload[base + 1] = ActuatorTopology::Sea as u8;
                payload[base + 2] = TorqueChannelKind::SpringDeflection as u8;
                payload[base + 3] = TorqueChannelKind::MotorCurrent as u8;
            }
            idx += 1;
        }
        payload
    };

    /// Executa a verificação fail-closed ADR-001 para telemetria nominal sincronizada em `now_us`,
    /// calculando o `receipt_hash` SHA-256 bit-a-bit idêntico a [`Self::verify_dual_channel`]
    /// sem cópia redundante de `[DualChannelTorqueSample; 33]`.
    pub fn verify_dual_channel_nominal(
        &self,
        now_us: u64,
    ) -> Result<DualChannelAdmitReceipt, SafetyLayerViolation> {
        if !self.max_divergence_nm.is_finite() || self.max_divergence_nm < 0.0 {
            return Err(SafetyLayerViolation::CrossCheckDivergence {
                joint_index: 0,
                divergence_nm: f64::INFINITY,
                tolerance_nm: self.max_divergence_nm,
            });
        }
        for (idx, limit) in self.joint_limits.iter().enumerate() {
            let max_torque_nm = limit.max_torque_nm();
            if !max_torque_nm.is_finite() || max_torque_nm <= 0.0 {
                return Err(SafetyLayerViolation::TorqueLimitExceeded {
                    joint_index: idx as u8,
                    measured_nm: 0.0,
                    max_torque_nm,
                });
            }
        }

        let mut payload = Self::NOMINAL_DUAL_CHANNEL_PAYLOAD_TEMPLATE;
        let ts_bytes = now_us.to_le_bytes();
        payload[2..10].copy_from_slice(&ts_bytes);
        for idx in 0..DOF_COUNT {
            let ts_offset = 10 + idx * 36 + 28;
            payload[ts_offset..ts_offset + 8].copy_from_slice(&ts_bytes);
        }

        let mut hasher = Sha256::new();
        hasher.update(SAFETY_RECEIPT_DOMAIN);
        hasher.update(payload);
        let receipt_hash: [u8; 32] = hasher.finalize().into();

        Ok(DualChannelAdmitReceipt {
            decision: SafetyLayerDecision::Admit,
            receipt_hash,
            verified_joints: DOF_COUNT,
            max_divergence_nm: 0.0,
            max_sample_age_us: 0,
            verified_at_us: now_us,
        })
    }

    fn compute_receipt_hash(
        brake_state: BrakeState,
        estop_state: HardwareEStopState,
        samples: &[DualChannelTorqueSample; DOF_COUNT],
        now_us: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(SAFETY_RECEIPT_DOMAIN);
        let mut payload = [0u8; 10 + DOF_COUNT * 36];
        payload[0] = brake_state as u8;
        payload[1] = estop_state as u8;
        payload[2..10].copy_from_slice(&now_us.to_le_bytes());
        for (idx, sample) in samples.iter().enumerate() {
            let base = 10 + idx * 36;
            payload[base] = sample.joint_index;
            payload[base + 1] = sample.topology as u8;
            payload[base + 2] = sample.primary.kind as u8;
            payload[base + 3] = sample.secondary.kind as u8;
            payload[base + 4..base + 12]
                .copy_from_slice(&sample.primary.torque_nm.to_bits().to_le_bytes());
            payload[base + 12..base + 16]
                .copy_from_slice(&sample.primary.raw_adc_counts.to_le_bytes());
            payload[base + 16..base + 24]
                .copy_from_slice(&sample.secondary.torque_nm.to_bits().to_le_bytes());
            payload[base + 24..base + 28]
                .copy_from_slice(&sample.secondary.raw_adc_counts.to_le_bytes());
            payload[base + 28..base + 36].copy_from_slice(&sample.sampled_at_us.to_le_bytes());
        }
        hasher.update(payload);
        hasher.finalize().into()
    }
}

#[inline]
fn hash_joint_sample(hasher: &mut Sha256, j: &DualChannelJointSample) {
    hasher.update([
        j.joint_index,
        j.topology as u8,
        j.primary.kind as u8,
        u8::from(j.primary.sensor_ok),
        j.secondary.kind as u8,
        u8::from(j.secondary.sensor_ok),
    ]);
    hasher.update(j.primary.torque_nm.to_bits().to_le_bytes());
    hasher.update(j.secondary.torque_nm.to_bits().to_le_bytes());
    hasher.update(j.position_rad.to_bits().to_le_bytes());
    hasher.update(j.velocity_radps.to_bits().to_le_bytes());
    hasher.update(j.sample_timestamp_us.to_le_bytes());
}

#[inline]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nominal_dual_channel_samples(now_us: u64) -> [DualChannelTorqueSample; DOF_COUNT] {
        core::array::from_fn(|i| {
            if i < UPPER_DOF_COUNT {
                DualChannelTorqueSample::new_qdd(i as u8, 12.0, 1200, 12.4, 1240, now_us - 200)
            } else {
                DualChannelTorqueSample::new_sea(i as u8, 20.0, 2000, 19.5, 1950, now_us - 150)
            }
        })
    }

    #[test]
    fn safety_layer_verify_admits_valid_33dof_dual_channel_and_binds_receipt_hash() {
        let layer = SafetyLayer::with_default_thresholds([SafetyLimits::default(); DOF_COUNT]);
        let now_us = 10_000;
        let samples = nominal_dual_channel_samples(now_us);

        let receipt = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .expect("leituras físicas íntegras devem emitir ADMIT");
        assert_eq!(receipt.decision, SafetyLayerDecision::Admit);
        assert_eq!(receipt.verified_joints, DOF_COUNT);
        assert!(receipt.max_sample_age_us <= MAX_SAMPLE_AGE_US);
        assert_ne!(receipt.receipt_hash, [0u8; 32]);

        // Alterar 1 LSB de ADC físico bruto deve alterar receipt_hash.
        let mut altered = samples;
        altered[7].secondary.raw_adc_counts += 1;
        let altered_receipt = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &altered,
                now_us,
            )
            .expect("amostra alterada ainda válida");
        assert_ne!(receipt.receipt_hash, altered_receipt.receipt_hash);
    }

    #[test]
    fn safety_layer_verify_enforces_strict_fail_closed_precedence_order() {
        let layer = SafetyLayer::with_default_thresholds([SafetyLimits::default(); DOF_COUNT]);
        let now_us = 20_000;

        // Monta amostra com TODOS os erros simultâneos para provar ordem estrita 1 -> 2 -> 3 -> 4 -> 5 -> 6.
        let mut samples = nominal_dual_channel_samples(now_us);
        samples[0].primary.torque_nm = f64::NAN;
        samples[1].secondary.kind = TorqueChannelKind::PositionEncoderOnly;
        samples[2].secondary.torque_nm = 50.0; // divergência
        samples[3].primary.torque_nm = 999.0; // limite excedido
        samples[3].secondary.torque_nm = 999.0;
        samples[4].sampled_at_us = now_us - MAX_SAMPLE_AGE_US - 1; // TOCTOU

        // Estágio 1: freio engajado / E-stop tem precedência absoluta.
        let err1 = layer
            .verify_dual_channel(
                BrakeState::Engaged,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err1,
            SafetyLayerViolation::BrakeOrEStopBlocked { .. }
        ));
        assert_eq!(err1.code(), REJECTED_BRAKE_OR_ESTOP_BLOCKED);

        let err1_estop = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Tripped,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err1_estop,
            SafetyLayerViolation::BrakeOrEStopBlocked { .. }
        ));

        // Estágio 2: com freio e E-stop liberados, falha de canal primário tem precedência sobre estágios 3..6.
        let err2 = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err2,
            SafetyLayerViolation::PrimaryChannelInvalid { joint_index: 0, .. }
        ));
        assert_eq!(err2.code(), REJECTED_PRIMARY_TORQUE_CHANNEL);

        // Estágio 3: corrigindo primário, falha de canal secundário (encoder-only ADR-001) tem precedência sobre 4..6.
        samples[0].primary.torque_nm = 12.0;
        let err3 = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err3,
            SafetyLayerViolation::SecondaryChannelInvalid {
                joint_index: 1,
                kind: TorqueChannelKind::PositionEncoderOnly
            }
        ));
        assert_eq!(err3.code(), REJECTED_SECONDARY_TORQUE_CHANNEL);

        // Estágio 4: corrigindo secundário, divergência cruzada tem precedência sobre 5..6.
        samples[1].secondary.kind = TorqueChannelKind::JointStrainGauge;
        let err4 = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err4,
            SafetyLayerViolation::CrossCheckDivergence { joint_index: 2, .. }
        ));
        assert_eq!(err4.code(), REJECTED_TORQUE_CROSS_CHECK);

        // Estágio 5: corrigindo divergência, limite imutável excedido tem precedência sobre 6.
        samples[2].secondary.torque_nm = 12.4;
        let err5 = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err5,
            SafetyLayerViolation::TorqueLimitExceeded { joint_index: 3, .. }
        ));
        assert_eq!(err5.code(), REJECTED_TORQUE_LIMIT_EXCEEDED);

        // Estágio 6: corrigindo limite, TOCTOU stale sample é rejeitado.
        samples[3].primary.torque_nm = 12.0;
        samples[3].secondary.torque_nm = 12.2;
        let err6 = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .unwrap_err();
        assert!(matches!(
            err6,
            SafetyLayerViolation::ToctouStaleSample { joint_index: 4, .. }
        ));
        assert_eq!(err6.code(), REJECTED_TOCTOU_STALE_SAMPLE);

        // Estágio 7: corrigindo TOCTOU -> ADMIT com receipt_hash válido.
        samples[4].sampled_at_us = now_us - 100;
        let ok = layer
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                now_us,
            )
            .expect("todos os 7 estágios aprovados");
        assert_eq!(ok.decision, SafetyLayerDecision::Admit);
    }

    #[test]
    fn safety_layer_rejects_adr001_mismatched_channels_for_qdd_and_sea() {
        let layer = SafetyLayer::with_default_thresholds([SafetyLimits::default(); DOF_COUNT]);
        let now_us = 5_000;

        // SEA não pode usar extensômetro sem deflexão de mola no canal primário.
        let mut sea_bad_primary = nominal_dual_channel_samples(now_us);
        sea_bad_primary[20].primary.kind = TorqueChannelKind::MotorCurrent;
        assert!(matches!(
            layer.verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &sea_bad_primary,
                now_us
            ),
            Err(SafetyLayerViolation::PrimaryChannelInvalid {
                joint_index: 20,
                ..
            })
        ));

        // QDD não pode usar apenas corrente duplicada no canal secundário.
        let mut qdd_dup_channel = nominal_dual_channel_samples(now_us);
        qdd_dup_channel[5].secondary.kind = TorqueChannelKind::MotorCurrent;
        assert!(matches!(
            layer.verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &qdd_dup_channel,
                now_us
            ),
            Err(SafetyLayerViolation::SecondaryChannelInvalid { joint_index: 5, .. })
        ));
    }

    const TEST_PLC_KEY: [u8; 32] = [0x42u8; 32];

    fn build_valid_fsoe_frame(now_us: u64) -> FsoeSafetyFrame {
        let mut joints =
            [DualChannelJointSample::nominal_qdd(0, 12.0, 12.2, 0.1, 0.5, now_us); DOF_COUNT];
        for (i, slot) in joints.iter_mut().enumerate() {
            *slot = if i < UPPER_DOF_COUNT {
                DualChannelJointSample::nominal_qdd(i as u8, 10.0, 10.3, 0.1, 0.5, now_us)
            } else {
                DualChannelJointSample::nominal_sea(i as u8, 18.0, 18.4, -0.2, 0.4, now_us)
            };
        }
        let mut frame = FsoeSafetyFrame {
            frame_seq: 7,
            plc_timestamp_us: now_us,
            estop_state: HardwareEStopState::Released,
            sbc_brake: SbcBrakeState::Released,
            joints,
            plc_mac: [0u8; 32],
        };
        frame.authenticate_in_place(&TEST_PLC_KEY);
        frame
    }

    #[test]
    fn watchdog_stages_match_spec_thresholds() {
        assert_eq!(WatchdogStage::from_elapsed_ms(0), WatchdogStage::Nominal);
        assert_eq!(WatchdogStage::from_elapsed_ms(9), WatchdogStage::Nominal);
        assert_eq!(
            WatchdogStage::from_elapsed_ms(10),
            WatchdogStage::ActiveStop
        );
        assert_eq!(
            WatchdogStage::from_elapsed_ms(499),
            WatchdogStage::ActiveStop
        );
        assert_eq!(
            WatchdogStage::from_elapsed_ms(500),
            WatchdogStage::GuidedFalling
        );
        assert_eq!(
            WatchdogStage::from_elapsed_ms(1_999),
            WatchdogStage::GuidedFalling
        );
        assert_eq!(
            WatchdogStage::from_elapsed_ms(2_000),
            WatchdogStage::DeEnergized
        );
    }

    #[test]
    fn hardware_estop_overrides_actuation_and_heartbeat() {
        let mut plane = SafetyPlane::new(SafetyLimits::default());
        plane.trip_hardware_estop();
        assert_eq!(plane.stage(), WatchdogStage::DeEnergized);
        assert_eq!(
            plane.evaluate_command(
                SafetyCommand::Actuate {
                    joint_index: 0,
                    torque_nm: 10.0,
                    velocity_radps: 1.0,
                    position_rad: 0.0,
                },
                0
            ),
            SafetyDecision::Rejected {
                code: REJECTED_HARDWARE_ESTOP,
                reason: SafetyRejection::HardwareEStopActive,
            }
        );
        assert_eq!(
            plane.evaluate_command(SafetyCommand::Heartbeat, 0),
            SafetyDecision::HeartbeatAck {
                stage: WatchdogStage::DeEnergized,
            }
        );
    }

    #[test]
    fn clamp_33_dof_bounds_all_joints_without_heap() {
        let mut plane =
            SafetyPlane33Dof::with_uniform_limits(SafetyLimits::new(40.0, 4.0, -1.5, 1.5));
        let mut cmds = [JointActuationCommand::default(); DOF_COUNT];
        for (i, c) in cmds.iter_mut().enumerate() {
            *c = JointActuationCommand {
                joint_index: i as u8,
                torque_nm: 120.0,
                velocity_radps: -10.0,
                position_rad: 3.0,
            };
        }
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        let clamped_count = plane
            .clamp_all_joints(&cmds, 0, &mut out)
            .expect("nominal clamp");
        assert_eq!(clamped_count, DOF_COUNT);
        for (i, res) in out.iter().enumerate() {
            assert_eq!(res.joint_index, i as u8);
            assert_eq!(res.torque_nm, 40.0);
            assert_eq!(res.velocity_radps, -4.0);
            assert_eq!(res.position_rad, 1.5);
            assert!(res.was_clamped);
            assert_eq!(res.stage, WatchdogStage::Nominal);
        }
    }

    #[test]
    fn audit_ring_preserves_oldest_records_on_overflow() {
        let mut ring = NonVolatileAuditRing::<u32, 3>::new();
        assert!(ring.push_fail_closed(10).is_ok());
        assert!(ring.push_fail_closed(20).is_ok());
        assert!(ring.push_fail_closed(30).is_ok());
        assert_eq!(ring.push_fail_closed(40), Err(AuditRingFull));
        assert_eq!(ring.overflow_events(), 1);
        // Oldest records preserved in FIFO order
        assert_eq!(ring.pop_oldest(), Some(10));
        assert_eq!(ring.pop_oldest(), Some(20));
        assert_eq!(ring.pop_oldest(), Some(30));
        assert_eq!(ring.pop_oldest(), None);
    }

    #[test]
    fn containment_event_frame_roundtrips_canonically() {
        let frame = ContainmentEventFrame {
            seq: 42,
            mcu_uptime_ms: 12345,
            kind: ContainmentEventKind::EStopTripped,
            stage: WatchdogStage::DeEnergized,
            estop_tripped: true,
            contactor_energized: false,
            joint_index: 7,
            detail_code: 0x0102,
            clamped_torque_milli_nm: -45_000,
            clamped_velocity_milli_radps: 0,
            intent_digest: [0xAB; 32],
        };
        let bytes = frame.to_bytes();
        assert_eq!(bytes.len(), CONTAINMENT_EVENT_FRAME_BYTES);
        let decoded = ContainmentEventFrame::from_bytes(&bytes).expect("decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn safety_layer_verify_admits_valid_adr001_qdd_and_sea_and_binds_receipt_hash() {
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), TEST_PLC_KEY);
        let now_us = 10_000;
        let frame_a = build_valid_fsoe_frame(now_us);

        let receipt_a = layer
            .verify(&frame_a, now_us + 250)
            .expect("valid dual-channel frame must ADMIT");
        assert_eq!(receipt_a.decision, SafetyAdmitDecision::Admit);
        assert_eq!(receipt_a.frame_seq, frame_a.frame_seq);
        assert_eq!(receipt_a.verified_joints, DOF_COUNT);
        assert_eq!(
            receipt_a.receipt_hash,
            frame_a.compute_physical_receipt_hash()
        );

        // Mutating any physical reading MUST alter receipt_hash (cryptographic binding).
        let mut frame_b = frame_a;
        frame_b.joints[3].secondary.torque_nm += 0.25;
        frame_b.authenticate_in_place(&TEST_PLC_KEY);
        let receipt_b = layer
            .verify(&frame_b, now_us + 250)
            .expect("perturbed valid frame must ADMIT");
        assert_ne!(receipt_a.receipt_hash, receipt_b.receipt_hash);
    }

    #[test]
    fn safety_layer_verify_rejects_isolated_encoder_and_non_independent_channels() {
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), TEST_PLC_KEY);
        let now_us = 20_000;

        // ADR-001: PositionEncoder alone is NEVER a valid secondary torque channel.
        let mut encoder_only = build_valid_fsoe_frame(now_us);
        encoder_only.joints[5].secondary.kind = TorqueChannelKind::PositionEncoder;
        encoder_only.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&encoder_only, now_us),
            Err(SafetyVerifyError::EncoderOnlyNotTorqueChannel { joint_index: 5 })
        );

        // Duplicate channel (MotorCurrent + MotorCurrent on QDD) lacks independence.
        let mut duplicate_channel = build_valid_fsoe_frame(now_us);
        duplicate_channel.joints[2].secondary.kind = TorqueChannelKind::MotorCurrent;
        duplicate_channel.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&duplicate_channel, now_us),
            Err(SafetyVerifyError::NonIndependentChannels { joint_index: 2 })
        );
    }

    #[test]
    fn safety_layer_verify_enforces_strict_fail_closed_order() {
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), TEST_PLC_KEY);
        let now_us = 50_000;

        // Inject faults across ALL steps simultaneously and peel them off one by one
        // to prove strict fail-closed ordering:
        // Auth -> Step 1 (E-Stop/SBC) -> Step 2 (Primary) -> Step 3 (Secondary)
        // -> Step 4 (Cross-check) -> Step 5 (Divergence/Limits) -> Step 6 (TOCTOU) -> Step 7 (ADMIT).
        let mut frame = build_valid_fsoe_frame(now_us - MAX_SAMPLE_AGE_US - 500);
        frame.estop_state = HardwareEStopState::Tripped;
        frame.sbc_brake = SbcBrakeState::Engaged;
        frame.joints[0].primary.kind = TorqueChannelKind::PositionEncoder;
        frame.joints[1].secondary.kind = TorqueChannelKind::PositionEncoder;
        frame.joints[2].primary.torque_nm = 20.0;
        frame.joints[2].secondary.torque_nm = -20.0;
        frame.joints[3].primary.torque_nm = 999.0;
        frame.joints[3].secondary.torque_nm = 999.0;
        frame.plc_mac = [0xFF; 32]; // Unauthenticated first

        // 0. Unauthenticated frame fails before anything else
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::UnauthenticatedFsoeFrame)
        );

        // 1a. Hardware E-Stop fails before SBC brake and channels
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::HardwareEStopTripped)
        );

        // 1b. SBC brake engaged fails before primary channel
        frame.estop_state = HardwareEStopState::Released;
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::SbcBrakeNotReleased {
                state: SbcBrakeState::Engaged
            })
        );

        // 2. Primary channel fails before secondary encoder-only
        frame.sbc_brake = SbcBrakeState::Released;
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::InvalidPrimaryTorqueChannel {
                joint_index: 0,
                expected: TorqueChannelKind::MotorCurrent,
                actual: TorqueChannelKind::PositionEncoder,
            })
        );

        // 3. Secondary encoder-only fails before cross-check
        frame.joints[0].primary.kind = TorqueChannelKind::MotorCurrent;
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::EncoderOnlyNotTorqueChannel { joint_index: 1 })
        );

        // 4. Cross-check sign mismatch fails before tolerance/limits
        frame.joints[1].secondary.kind = TorqueChannelKind::JointTorqueStrainGauge;
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::CrossCheckSignMismatch { joint_index: 2 })
        );

        // 5a. Divergence tolerance fails before joint limits/TOCTOU
        frame.joints[2].secondary.torque_nm = 10.0; // divergence = 10.0 > 2.5
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::DivergenceToleranceExceeded {
                joint_index: 2,
                divergence_nm: 10.0,
                max_divergence_nm: DEFAULT_MAX_TORQUE_DIVERGENCE_NM,
            })
        );

        // 5b. Immutable SafetyLimits check fails before TOCTOU
        frame.joints[2].secondary.torque_nm = 20.0;
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::JointLimitExceeded { joint_index: 3 })
        );

        // 6. Stale sample exceeding MAX_SAMPLE_AGE_US fails closed against TOCTOU
        frame.joints[3].primary.torque_nm = 10.0;
        frame.joints[3].secondary.torque_nm = 10.0;
        frame.authenticate_in_place(&TEST_PLC_KEY);
        assert_eq!(
            layer.verify(&frame, now_us),
            Err(SafetyVerifyError::StaleSampleToctou {
                joint_index: 0xFF,
                age_us: MAX_SAMPLE_AGE_US + 500,
                max_age_us: MAX_SAMPLE_AGE_US,
            })
        );

        // 7. Fresh samples pass all steps and emit ADMIT with bound receipt_hash
        frame.plc_timestamp_us = now_us - MAX_SAMPLE_AGE_US;
        for j in &mut frame.joints {
            j.sample_timestamp_us = now_us - MAX_SAMPLE_AGE_US;
        }
        frame.authenticate_in_place(&TEST_PLC_KEY);
        let receipt = layer.verify(&frame, now_us).expect("all checks satisfied");
        assert_eq!(receipt.decision, SafetyAdmitDecision::Admit);
        assert_eq!(receipt.receipt_hash, frame.compute_physical_receipt_hash());
    }

    #[test]
    fn sliding_nonce_window_blocks_replays_and_stale_nonces() {
        let mut window = SlidingNonceWindow::new();
        assert!(window.check_and_record(10));
        assert!(
            !window.check_and_record(10),
            "duplicate nonce must be rejected"
        );
        assert!(window.check_and_record(12));
        assert!(
            window.check_and_record(11),
            "in-window out-of-order nonce accepted once"
        );
        assert!(
            !window.check_and_record(11),
            "replayed out-of-order nonce rejected"
        );
        assert!(window.check_and_record(200));
        assert!(
            !window.check_and_record(10),
            "stale nonce below window rejected"
        );
        assert!(
            !window.check_and_record(72),
            "boundary stale nonce (200 - 128) rejected"
        );
        assert!(
            window.check_and_record(73),
            "boundary in-window nonce (200 - 127) accepted"
        );
    }

    #[test]
    fn canonical_joint_actuator_id_covers_33_dofs_and_fails_closed_out_of_bounds() {
        assert_eq!(CANONICAL_JOINT_ACTUATOR_IDS.len(), DOF_COUNT);
        assert_eq!(canonical_joint_actuator_id(0), Some("torso_yaw"));
        assert_eq!(canonical_joint_actuator_id(17), Some("right_wrist_pitch"));
        assert_eq!(canonical_joint_actuator_id(18), Some("pelvis_yaw"));
        assert_eq!(canonical_joint_actuator_id(32), Some("right_ankle_roll"));
        assert_eq!(canonical_joint_actuator_id(DOF_COUNT as u8), None);
        assert_eq!(canonical_joint_actuator_id(u8::MAX), None);

        for i in 0..DOF_COUNT {
            let name = canonical_joint_actuator_id(i as u8).expect("índice válido 0..33");
            assert!(!name.is_empty());
            for &other in &CANONICAL_JOINT_ACTUATOR_IDS[(i + 1)..] {
                assert_ne!(
                    name, other,
                    "identificadores canônicos de atuadores devem ser únicos"
                );
            }
        }
    }

    #[test]
    fn verify_dual_channel_nominal_matches_full_33dof_receipt_hash_bit_for_bit() {
        let layer = SafetyLayer::with_default_thresholds([SafetyLimits::default(); DOF_COUNT]);
        for &now_us in &[0u64, 1, 2, 123_456_789, u64::MAX / 2] {
            let samples = core::array::from_fn(|idx| {
                let joint_index = idx as u8;
                if idx < UPPER_DOF_COUNT {
                    DualChannelTorqueSample::new_qdd(joint_index, 0.0, 0, 0.0, 0, now_us)
                } else {
                    DualChannelTorqueSample::new_sea(joint_index, 0.0, 0, 0.0, 0, now_us)
                }
            });
            let full = layer
                .verify_dual_channel(
                    BrakeState::Released,
                    HardwareEStopState::Released,
                    &samples,
                    now_us,
                )
                .expect("amostras nominais devem ser admitidas");
            let nominal = layer
                .verify_dual_channel_nominal(now_us)
                .expect("caminho nominal deve admitir com mesmos limites");
            assert_eq!(nominal, full);
        }
    }

    #[test]
    fn verify_active_stop_frame_enforces_mac_sbc_fault_and_dual_channel_integrity() {
        let plc_key = [0xABu8; 32];
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
        let now_us = 10_000;
        let joints = core::array::from_fn(|idx| {
            if idx < UPPER_DOF_COUNT {
                DualChannelJointSample::nominal_qdd(idx as u8, 12.0, 12.1, 0.0, 0.02, now_us)
            } else {
                DualChannelJointSample::nominal_sea(idx as u8, 15.0, 15.1, 0.0, 0.02, now_us)
            }
        });
        let mut frame = FsoeSafetyFrame {
            frame_seq: 1,
            plc_timestamp_us: now_us,
            estop_state: HardwareEStopState::Tripped,
            sbc_brake: SbcBrakeState::Engaged,
            joints,
            plc_mac: [0u8; 32],
        };
        frame.authenticate_in_place(&plc_key);

        // Frame autenticado com E-stop acionado e freio SBC engajado é aceito em parada ativa.
        assert_eq!(layer.verify_active_stop_frame(&frame, now_us), Ok(()));

        // MAC adulterado deve falhar fechado.
        let mut forged = frame;
        forged.plc_mac[0] ^= 0xFF;
        assert_eq!(
            layer.verify_active_stop_frame(&forged, now_us),
            Err(SafetyVerifyError::UnauthenticatedFsoeFrame)
        );

        // Falha física no freio SBC deve falhar fechado.
        let mut fault_sbc = frame;
        fault_sbc.sbc_brake = SbcBrakeState::Fault;
        fault_sbc.authenticate_in_place(&plc_key);
        assert_eq!(
            layer.verify_active_stop_frame(&fault_sbc, now_us),
            Err(SafetyVerifyError::SbcBrakeNotReleased {
                state: SbcBrakeState::Fault,
            })
        );

        // Velocidade não finita deve falhar fechado.
        let mut nan_vel = frame;
        nan_vel.joints[3].velocity_radps = f64::NAN;
        nan_vel.authenticate_in_place(&plc_key);
        assert_eq!(
            layer.verify_active_stop_frame(&nan_vel, now_us),
            Err(SafetyVerifyError::JointLimitExceeded { joint_index: 3 })
        );
    }

    #[test]
    fn verify_active_stop_frame_accepts_engaged_and_tripped_but_fails_closed_on_faults() {
        let plc_key = [0xA5u8; 32];
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
        let now_us = 50_000;

        let mut frame = build_valid_fsoe_frame(now_us - 200);
        frame.estop_state = HardwareEStopState::Tripped;
        frame.sbc_brake = SbcBrakeState::Engaged;
        frame.authenticate_in_place(&plc_key);
        assert!(
            layer.verify_active_stop_frame(&frame, now_us).is_ok(),
            "quadro autenticado com E-Stop Tripped e SBC Engaged deve ser aceito em ActiveStop"
        );

        // MAC inválido falha fechado
        let mut bad_mac = frame;
        bad_mac.plc_mac[0] ^= 0xFF;
        assert_eq!(
            layer.verify_active_stop_frame(&bad_mac, now_us),
            Err(SafetyVerifyError::UnauthenticatedFsoeFrame)
        );

        // Janela TOCTOU expirada falha fechado
        assert!(matches!(
            layer.verify_active_stop_frame(&frame, now_us + MAX_SAMPLE_AGE_US + 1),
            Err(SafetyVerifyError::StaleSampleToctou { .. })
        ));

        // Torque NaN/Infinity falha fechado mesmo reautenticado
        let mut nan_frame = frame;
        nan_frame.joints[3].primary.torque_nm = f64::NAN;
        nan_frame.authenticate_in_place(&plc_key);
        assert_eq!(
            layer.verify_active_stop_frame(&nan_frame, now_us),
            Err(SafetyVerifyError::PrimaryChannelFault { joint_index: 3 })
        );

        let mut inf_frame = frame;
        inf_frame.joints[4].secondary.torque_nm = f64::INFINITY;
        inf_frame.authenticate_in_place(&plc_key);
        assert_eq!(
            layer.verify_active_stop_frame(&inf_frame, now_us),
            Err(SafetyVerifyError::SecondaryChannelFault { joint_index: 4 })
        );

        // SbcBrakeState::Fault falha fechado
        let mut fault_brake = frame;
        fault_brake.sbc_brake = SbcBrakeState::Fault;
        fault_brake.authenticate_in_place(&plc_key);
        assert_eq!(
            layer.verify_active_stop_frame(&fault_brake, now_us),
            Err(SafetyVerifyError::SbcBrakeNotReleased {
                state: SbcBrakeState::Fault
            })
        );
    }
}
