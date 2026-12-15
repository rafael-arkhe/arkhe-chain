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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn sliding_nonce_window_blocks_replays_and_stale_nonces() {
        let mut window = SlidingNonceWindow::new();
        assert!(window.check_and_record(10));
        assert!(!window.check_and_record(10), "duplicate nonce must be rejected");
        assert!(window.check_and_record(12));
        assert!(window.check_and_record(11), "in-window out-of-order nonce accepted once");
        assert!(!window.check_and_record(11), "replayed out-of-order nonce rejected");
        assert!(window.check_and_record(200));
        assert!(!window.check_and_record(10), "stale nonce below window rejected");
        assert!(!window.check_and_record(72), "boundary stale nonce (200 - 128) rejected");
        assert!(window.check_and_record(73), "boundary in-window nonce (200 - 127) accepted");
    }
}
