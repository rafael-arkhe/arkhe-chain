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

/// Machine-readable rejection code for unauthorized attempts to disable or relax safety (`CG-3`).
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";

/// Machine-readable rejection code for non-finite actuator commands.
pub const REJECTED_NON_FINITE_COMMAND: &str = "REJECTED_NON_FINITE_COMMAND";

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
        self.stage = WatchdogStage::DeEnergized;
    }

    /// External hardware operator reset of the physical E-stop relay.
    /// Never exposed over the host CAN FD / EtherCAT intent bus.
    pub fn release_hardware_estop_by_physical_key(&mut self) {
        self.estop = HardwareEStopState::Released;
    }

    /// Latch fail-closed `ActiveStop` when the MCU audit ring is full because the host
    /// stopped draining containment telemetry.
    pub fn latch_audit_ring_overflow(&mut self) {
        self.audit_ring_full_latch = true;
        if matches!(self.stage, WatchdogStage::Nominal) {
            self.stage = WatchdogStage::ActiveStop;
        }
    }

    /// Clear the audit ring overflow latch once the host resumes draining frames.
    pub fn clear_audit_ring_overflow_latch(&mut self) {
        self.audit_ring_full_latch = false;
    }

    pub fn tick_watchdog(&mut self, elapsed_since_heartbeat_ms: u64) -> WatchdogStage {
        if self.estop == HardwareEStopState::Tripped {
            self.stage = WatchdogStage::DeEnergized;
            return self.stage;
        }
        let mut next = WatchdogStage::from_elapsed_ms(elapsed_since_heartbeat_ms);
        if self.audit_ring_full_latch && matches!(next, WatchdogStage::Nominal) {
            next = WatchdogStage::ActiveStop;
        }
        self.stage = next;
        self.stage
    }

    /// Force de-energization when stable posture is confirmed during `ActiveStop`/`GuidedFalling`.
    pub fn confirm_stable_posture_de_energize(&mut self) -> WatchdogStage {
        if !matches!(self.stage, WatchdogStage::Nominal) {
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
                if self.estop == HardwareEStopState::Tripped {
                    self.stage = WatchdogStage::DeEnergized;
                } else if self.audit_ring_full_latch {
                    self.stage = WatchdogStage::ActiveStop;
                } else {
                    self.stage = WatchdogStage::Nominal;
                }
                SafetyDecision::HeartbeatAck { stage: self.stage }
            }
            SafetyCommand::Actuate {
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
            let (t, v, p) = clamp_values(lim, stage, cmd.torque_nm, cmd.velocity_radps, cmd.position_rad);
            let was_clamped = t != cmd.torque_nm || v != cmd.velocity_radps || p != cmd.position_rad;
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

/// Topologia do atuador articular conforme ADR-001.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ActuatorTopology {
    /// Quasi-Direct Drive: canal primário = corrente do motor; canal secundário = extensômetro de torque articular.
    Qdd = 0,
    /// Series Elastic Actuator: canal primário = deflexão de mola; canal secundário = corrente do motor.
    Sea = 1,
}

/// Origem física de um canal de leitura de torque (ADR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TorqueChannelKind {
    /// Torque estimado por corrente de fase do motor.
    MotorCurrent = 0,
    /// Torque medido por extensômetro articular independente.
    JointStrainGauge = 1,
    /// Torque medido por deflexão de elemento elástico (SEA).
    SpringDeflection = 2,
    /// Leitura derivada apenas de encoder de posição — rejeitada por ADR-001.
    PositionEncoderOnly = 3,
}

/// Leitura física individual de um canal de torque.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TorqueChannelReading {
    pub kind: TorqueChannelKind,
    pub torque_nm: f64,
    pub raw_adc_counts: i32,
    pub valid: bool,
}

/// Amostra de torque em canal duplo independente por junta (ADR-001).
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

/// Decisão emitida por [`SafetyLayer::verify`] após aprovação integral dos 7 estágios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SafetyLayerDecision {
    Admit = 1,
}

/// Recibo criptográfico emitido por [`SafetyLayer::verify`] antes de `ADMIT`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SafetyAdmitReceipt {
    pub decision: SafetyLayerDecision,
    pub receipt_hash: [u8; 32],
    pub verified_joints: usize,
    pub max_divergence_nm: f64,
    pub max_sample_age_us: u64,
    pub verified_at_us: u64,
}

/// Violação fail-closed detectada por [`SafetyLayer::verify`] na ordem estrita de 7 estágios.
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

#[inline]
fn abs_f64(value: f64) -> f64 {
    if value < 0.0 {
        -value
    } else {
        value
    }
}

/// Camada unificada de verificação fail-closed de torque em canal duplo (ADR-001) para 33 juntas.
#[derive(Debug, Clone)]
pub struct SafetyLayer {
    joint_limits: [SafetyLimits; DOF_COUNT],
    cross_check_tolerance_nm: f64,
    max_sample_age_us: u64,
}

impl SafetyLayer {
    /// Constrói `SafetyLayer` com limites imutáveis por junta, tolerância cruzada e janela TOCTOU.
    pub const fn new(
        joint_limits: [SafetyLimits; DOF_COUNT],
        cross_check_tolerance_nm: f64,
        max_sample_age_us: u64,
    ) -> Self {
        Self {
            joint_limits,
            cross_check_tolerance_nm,
            max_sample_age_us,
        }
    }

    /// Constrói `SafetyLayer` com tolerância cruzada padrão e `MAX_SAMPLE_AGE_US`.
    pub const fn with_default_thresholds(joint_limits: [SafetyLimits; DOF_COUNT]) -> Self {
        Self::new(
            joint_limits,
            DEFAULT_TORQUE_CROSS_CHECK_TOLERANCE_NM,
            MAX_SAMPLE_AGE_US,
        )
    }

    pub const fn joint_limits(&self) -> &[SafetyLimits; DOF_COUNT] {
        &self.joint_limits
    }

    pub const fn cross_check_tolerance_nm(&self) -> f64 {
        self.cross_check_tolerance_nm
    }

    pub const fn max_sample_age_us(&self) -> u64 {
        self.max_sample_age_us
    }

    /// Executa a verificação fail-closed obrigatória em 7 estágios antes de emitir `ADMIT`:
    /// 1. Estado do freio físico e intertravamento `HardwareEStopState`.
    /// 2. Finitude, validade e aderência ADR-001 do canal primário em todas as 33 juntas.
    /// 3. Finitude, validade e aderência ADR-001 do canal secundário independente em todas as 33 juntas.
    /// 4. Verificação cruzada entre canal primário e secundário em todas as 33 juntas.
    /// 5. Validação de magnitude contra `SafetyLimits` imutáveis em todas as 33 juntas.
    /// 6. Verificação da janela TOCTOU contra `max_sample_age_us` (`MAX_SAMPLE_AGE_US`).
    /// 7. Cálculo determinístico do `receipt_hash` sobre as leituras físicas brutas antes de `ADMIT`.
    pub fn verify(
        &self,
        brake_state: BrakeState,
        estop_state: HardwareEStopState,
        samples: &[DualChannelTorqueSample; DOF_COUNT],
        now_us: u64,
    ) -> Result<SafetyAdmitReceipt, SafetyLayerViolation> {
        // Estágio 1: freio físico liberado e E-stop físico liberado.
        if brake_state != BrakeState::Released || estop_state != HardwareEStopState::Released {
            return Err(SafetyLayerViolation::BrakeOrEStopBlocked {
                estop: estop_state,
                brake: brake_state,
            });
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
        // Leituras apenas de encoder (`PositionEncoderOnly`) são rejeitadas explicitamente (ADR-001).
        for (idx, sample) in samples.iter().enumerate() {
            let expected_secondary = match sample.topology {
                ActuatorTopology::Qdd => TorqueChannelKind::JointStrainGauge,
                ActuatorTopology::Sea => TorqueChannelKind::MotorCurrent,
            };
            if !sample.secondary.valid
                || !sample.secondary.torque_nm.is_finite()
                || sample.secondary.kind == TorqueChannelKind::PositionEncoderOnly
                || sample.secondary.kind != expected_secondary
                || sample.secondary.kind == sample.primary.kind
            {
                return Err(SafetyLayerViolation::SecondaryChannelInvalid {
                    joint_index: idx as u8,
                    kind: sample.secondary.kind,
                });
            }
        }

        // Estágio 4: verificação cruzada entre canal primário e secundário.
        if !self.cross_check_tolerance_nm.is_finite() || self.cross_check_tolerance_nm < 0.0 {
            return Err(SafetyLayerViolation::CrossCheckDivergence {
                joint_index: 0,
                divergence_nm: f64::INFINITY,
                tolerance_nm: self.cross_check_tolerance_nm,
            });
        }
        let mut max_divergence_nm = 0.0_f64;
        for (idx, sample) in samples.iter().enumerate() {
            let divergence_nm = abs_f64(sample.primary.torque_nm - sample.secondary.torque_nm);
            if !divergence_nm.is_finite() || divergence_nm > self.cross_check_tolerance_nm {
                return Err(SafetyLayerViolation::CrossCheckDivergence {
                    joint_index: idx as u8,
                    divergence_nm,
                    tolerance_nm: self.cross_check_tolerance_nm,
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
        let receipt_hash =
            Self::compute_receipt_hash(brake_state, estop_state, samples, now_us);

        Ok(SafetyAdmitReceipt {
            decision: SafetyLayerDecision::Admit,
            receipt_hash,
            verified_joints: DOF_COUNT,
            max_divergence_nm,
            max_sample_age_us: max_observed_age_us,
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
        hasher.update([brake_state as u8, estop_state as u8]);
        hasher.update(now_us.to_le_bytes());
        for sample in samples.iter() {
            hasher.update([
                sample.joint_index,
                sample.topology as u8,
                sample.primary.kind as u8,
                sample.secondary.kind as u8,
            ]);
            hasher.update(sample.primary.torque_nm.to_bits().to_le_bytes());
            hasher.update(sample.primary.raw_adc_counts.to_le_bytes());
            hasher.update(sample.secondary.torque_nm.to_bits().to_le_bytes());
            hasher.update(sample.secondary.raw_adc_counts.to_le_bytes());
            hasher.update(sample.sampled_at_us.to_le_bytes());
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            .verify(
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
            layer.verify(
                BrakeState::Released,
                HardwareEStopState::Released,
                &sea_bad_primary,
                now_us
            ),
            Err(SafetyLayerViolation::PrimaryChannelInvalid { joint_index: 20, .. })
        ));

        // QDD não pode usar apenas corrente duplicada no canal secundário.
        let mut qdd_dup_channel = nominal_dual_channel_samples(now_us);
        qdd_dup_channel[5].secondary.kind = TorqueChannelKind::MotorCurrent;
        assert!(matches!(
            layer.verify(
                BrakeState::Released,
                HardwareEStopState::Released,
                &qdd_dup_channel,
                now_us
            ),
            Err(SafetyLayerViolation::SecondaryChannelInvalid { joint_index: 5, .. })
        ));
    }

    #[test]
    fn watchdog_stages_match_spec_thresholds() {
        assert_eq!(WatchdogStage::from_elapsed_ms(0), WatchdogStage::Nominal);
        assert_eq!(WatchdogStage::from_elapsed_ms(9), WatchdogStage::Nominal);
        assert_eq!(WatchdogStage::from_elapsed_ms(10), WatchdogStage::ActiveStop);
        assert_eq!(WatchdogStage::from_elapsed_ms(499), WatchdogStage::ActiveStop);
        assert_eq!(WatchdogStage::from_elapsed_ms(500), WatchdogStage::GuidedFalling);
        assert_eq!(WatchdogStage::from_elapsed_ms(1_999), WatchdogStage::GuidedFalling);
        assert_eq!(WatchdogStage::from_elapsed_ms(2_000), WatchdogStage::DeEnergized);
    }

    #[test]
    fn hardware_estop_overrides_actuation_and_heartbeat() {
        let mut plane = SafetyPlane::new(SafetyLimits::default());
        plane.trip_hardware_estop();
        assert_eq!(plane.stage(), WatchdogStage::DeEnergized);
        assert_eq!(
            plane.evaluate_command(
                SafetyCommand::Actuate {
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
        let mut plane = SafetyPlane33Dof::with_uniform_limits(SafetyLimits::new(40.0, 4.0, -1.5, 1.5));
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
        let clamped_count = plane.clamp_all_joints(&cmds, 0, &mut out).expect("nominal clamp");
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
}
