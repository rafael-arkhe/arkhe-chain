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

/// Machine-readable rejection code for unauthorized attempts to disable or relax safety (`CG-3`).
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";

/// Machine-readable rejection code for non-finite actuator commands.
pub const REJECTED_NON_FINITE_COMMAND: &str = "REJECTED_NON_FINITE_COMMAND";

/// Machine-readable rejection code when hardware E-stop overrides actuation (`CG-5`).
pub const REJECTED_HARDWARE_ESTOP: &str = "REJECTED_HARDWARE_ESTOP";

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
            for (i, slot) in out.iter_mut().enumerate().take(DOF_COUNT) {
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

// ============================================================================
// FSoE Safety PLC Bridge & Dual-Channel Torque Verification (ADR-001)
// ============================================================================

/// Maximum permitted age (in microseconds) for physical FSoE sensor samples before
/// failing closed against TOCTOU replay attacks (`<= 1 ms` control-loop budget).
pub const MAX_SAMPLE_AGE_US: u64 = 1_000;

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
        hasher.update(&self.frame_seq.to_le_bytes());
        hasher.update(&self.plc_timestamp_us.to_le_bytes());
        hasher.update(&[self.estop_state as u8, self.sbc_brake as u8]);
        for j in &self.joints {
            hash_joint_sample(&mut hasher, j);
        }
        hasher.finalize()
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
        hasher.update(&self.frame_seq.to_le_bytes());
        hasher.update(&self.plc_timestamp_us.to_le_bytes());
        hasher.update(&[self.estop_state as u8, self.sbc_brake as u8]);
        for j in &self.joints {
            hash_joint_sample(&mut hasher, j);
        }
        hasher.finalize()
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

    pub const fn with_uniform_limits(limits: SafetyLimits, plc_auth_key: [u8; 32]) -> Self {
        Self::new([limits; DOF_COUNT], DEFAULT_MAX_TORQUE_DIVERGENCE_NM, plc_auth_key)
    }

    pub const fn max_divergence_nm(&self) -> f64 {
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
        if !frame.verify_mac(&self.plc_auth_key) {
            return Err(SafetyVerifyError::UnauthenticatedFsoeFrame);
        }

        // Step 1: Validate physical hardware E-stop and SBC holding brake state.
        if frame.estop_state == HardwareEStopState::Tripped {
            return Err(SafetyVerifyError::HardwareEStopTripped);
        }
        if frame.sbc_brake != SbcBrakeState::Released {
            return Err(SafetyVerifyError::SbcBrakeNotReleased {
                state: frame.sbc_brake,
            });
        }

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
            if joint.secondary.kind == TorqueChannelKind::PositionEncoder {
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
            if joint.secondary.kind != expected_secondary {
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

        // Step 5: Check divergence tolerance and immutable per-joint SafetyLimits.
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
            let lim = self.joint_limits[idx];
            if !joint.position_rad.is_finite()
                || !joint.velocity_radps.is_finite()
                || joint.primary.torque_nm.abs() > lim.max_torque_nm()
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

        // Step 6: Reject stale or future-skewed samples exceeding MAX_SAMPLE_AGE_US (TOCTOU).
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
}

#[inline]
fn hash_joint_sample(hasher: &mut Sha256, j: &DualChannelJointSample) {
    hasher.update(&[
        j.joint_index,
        j.topology as u8,
        j.primary.kind as u8,
        u8::from(j.primary.sensor_ok),
        j.secondary.kind as u8,
        u8::from(j.secondary.sensor_ok),
    ]);
    hasher.update(&j.primary.torque_nm.to_bits().to_le_bytes());
    hasher.update(&j.secondary.torque_nm.to_bits().to_le_bytes());
    hasher.update(&j.position_rad.to_bits().to_le_bytes());
    hasher.update(&j.velocity_radps.to_bits().to_le_bytes());
    hasher.update(&j.sample_timestamp_us.to_le_bytes());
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

/// Pure `#![no_std]` zero-dependency FIPS 180-4 SHA-256 implementation (`#![forbid(unsafe_code)]`).
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        let mut offset = 0;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            offset = need;
        }
        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            self.compress(&block);
            offset += 64;
        }
        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PLC_KEY: [u8; 32] = [0x42u8; 32];

    fn build_valid_fsoe_frame(now_us: u64) -> FsoeSafetyFrame {
        let mut joints = [DualChannelJointSample::nominal_qdd(0, 12.0, 12.2, 0.1, 0.5, now_us); DOF_COUNT];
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

    #[test]
    fn safety_layer_verify_admits_valid_adr001_qdd_and_sea_and_binds_receipt_hash() {
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), TEST_PLC_KEY);
        let now_us = 10_000;
        let frame_a = build_valid_fsoe_frame(now_us);

        let receipt_a = layer.verify(&frame_a, now_us + 250).expect("valid dual-channel frame must ADMIT");
        assert_eq!(receipt_a.decision, SafetyAdmitDecision::Admit);
        assert_eq!(receipt_a.frame_seq, frame_a.frame_seq);
        assert_eq!(receipt_a.verified_joints, DOF_COUNT);
        assert_eq!(receipt_a.receipt_hash, frame_a.compute_physical_receipt_hash());

        // Mutating any physical reading MUST alter receipt_hash (cryptographic binding).
        let mut frame_b = frame_a;
        frame_b.joints[3].secondary.torque_nm += 0.25;
        frame_b.authenticate_in_place(&TEST_PLC_KEY);
        let receipt_b = layer.verify(&frame_b, now_us + 250).expect("perturbed valid frame must ADMIT");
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
}
