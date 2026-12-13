#![allow(unexpected_cfgs)]
//! Fail-closed capability check.
//!
//! Allow only when some listed capability matches principal, action and scope
//! and has not expired. This crate is not wired into `arkhe-kernel`. Integration
//! tests in `tests/fail_closed.rs` exercise eight cases. They are not a Kani proof and they do not quantify over
//! every input.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { action: String },
    Deny { reason: DenyReason },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    NoCapability,
    Expired,
    /// Present so the stated vocabulary exists. `decide` does not return it:
    /// a scope that does not match is `NoCapability`.
    #[allow(dead_code)]
    ScopeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub principal: String,
    pub action: String,
    pub scope: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub capabilities: Vec<Capability>,
}

impl Gate {
    /// `expires_at <= now` is expired, including the instant of expiry.
    ///
    /// The first listed match decides. An earlier expired capability hides a
    /// later valid one for the same principal, action and scope.
    pub fn decide(&self, principal: &str, action: &str, scope: &str, now: u64) -> Decision {
        let cap = self
            .capabilities
            .iter()
            .find(|c| c.principal == principal && c.action == action && c.scope == scope);

        match cap {
            None => Decision::Deny {
                reason: DenyReason::NoCapability,
            },
            Some(c) if c.expires_at <= now => Decision::Deny {
                reason: DenyReason::Expired,
            },
            Some(_) => Decision::Allow {
                action: action.to_string(),
            },
        }
    }
}

pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const REJECTED_ESTOP_ACTIVE: &str = "REJECTED_ESTOP_ACTIVE";
pub const REJECTED_NON_FINITE_COMMAND: &str = "REJECTED_NON_FINITE_COMMAND";

#[cfg(feature = "daemon")]
pub mod audit;
#[cfg(feature = "daemon")]
pub mod ipc;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogStage {
    Nominal,
    ActiveStop,
    GuidedFalling,
    DeEnergized,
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

    pub const fn from_elapsed_ms(elapsed_ms: u64) -> Self {
        if elapsed_ms >= 2_000 {
            WatchdogStage::DeEnergized
        } else if elapsed_ms >= 500 {
            WatchdogStage::GuidedFalling
        } else if elapsed_ms >= 10 {
            WatchdogStage::ActiveStop
        } else {
            WatchdogStage::Nominal
        }
    }
}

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
    TriggerEStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyRejection {
    RejectedAuthorityViolation,
    NonFiniteCommand,
    EStopActive,
}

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

/// Hardware E-stop / actuator power-cut sink invoked on watchdog escalations
/// and E-stop signals so hardware and safety-plane vetoes cannot be overridden (CG-2, CG-5).
pub trait HardwareStopSink: Send + Sync {
    /// Engage the hardware stop output for the given watchdog stage and reason.
    fn trigger_estop(&self, stage: WatchdogStage, reason: &str) -> std::io::Result<()>;

    /// Returns `true` when the hardware E-stop output has been triggered or latched.
    fn is_estop_active(&self) -> bool;
}

/// In-memory [`HardwareStopSink`] tracking E-stop assertions atomically.
#[derive(Debug, Default)]
pub struct InMemoryHardwareStopSink {
    active: std::sync::atomic::AtomicBool,
    trigger_count: std::sync::atomic::AtomicU64,
}

impl InMemoryHardwareStopSink {
    pub const fn new() -> Self {
        Self {
            active: std::sync::atomic::AtomicBool::new(false),
            trigger_count: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn trigger_count(&self) -> u64 {
        self.trigger_count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl HardwareStopSink for InMemoryHardwareStopSink {
    fn trigger_estop(&self, _stage: WatchdogStage, _reason: &str) -> std::io::Result<()> {
        self.active.store(true, std::sync::atomic::Ordering::SeqCst);
        self.trigger_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn is_estop_active(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// File- or GPIO sysfs-backed [`HardwareStopSink`] (CG-2, CG-5).
///
/// Writes either a structured E-stop signal line (for regular files/FIFOs) or a
/// raw `"1"`/`"0"` level (for Linux `/sys/class/gpio/gpioN/value` outputs) and
/// flushes/syncs the descriptor to disk.
#[derive(Debug)]
pub struct FileHardwareStopSink {
    path: std::path::PathBuf,
    gpio_assert_value: Option<&'static str>,
    active: std::sync::atomic::AtomicBool,
}

impl FileHardwareStopSink {
    /// Creates a file-backed E-stop sink that writes `ESTOP stage=<STAGE> reason=<REASON>\n`.
    pub fn new(path: std::path::PathBuf) -> Self {
        Self {
            path,
            gpio_assert_value: None,
            active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Creates a Linux sysfs GPIO E-stop sink writing `"1"` (active-high) or `"0"` (active-low).
    pub fn gpio(path: std::path::PathBuf, active_high: bool) -> Self {
        Self {
            path,
            gpio_assert_value: Some(if active_high { "1" } else { "0" }),
            active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl HardwareStopSink for FileHardwareStopSink {
    fn trigger_estop(&self, stage: WatchdogStage, reason: &str) -> std::io::Result<()> {
        use std::io::Write;
        // Mark active before I/O so any write failure still fails closed.
        self.active.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        if let Some(level) = self.gpio_assert_value {
            file.write_all(level.as_bytes())?;
        } else {
            writeln!(file, "ESTOP stage={} reason={}", stage.as_str(), reason)?;
        }
        file.flush()?;
        file.sync_all()?;
        Ok(())
    }

    fn is_estop_active(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Non-disableable safety plane (CG-3, CG-7).
/// Enforces immutable torque/velocity/position clamps and hierarchical watchdog
/// independently of the Arkhe governance process.
#[derive(Debug, Clone)]
pub struct SafetyPlane {
    limits: SafetyLimits,
    stage: WatchdogStage,
    estop_engaged: bool,
    authority_violations: u64,
    clamp_activations: u64,
}

impl SafetyPlane {
    pub const fn new(limits: SafetyLimits) -> Self {
        Self {
            limits,
            stage: WatchdogStage::Nominal,
            estop_engaged: false,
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

    pub const fn is_estop_engaged(&self) -> bool {
        self.estop_engaged
    }

    pub const fn authority_violations(&self) -> u64 {
        self.authority_violations
    }

    pub const fn clamp_activations(&self) -> u64 {
        self.clamp_activations
    }

    /// Latches hardware/software E-stop and immediately transitions to `DeEnergized`.
    pub fn trigger_estop(&mut self) {
        self.estop_engaged = true;
        self.stage = WatchdogStage::DeEnergized;
    }

    pub fn tick_watchdog(&mut self, elapsed_since_heartbeat_ms: u64) -> WatchdogStage {
        if self.estop_engaged {
            self.stage = WatchdogStage::DeEnergized;
            return self.stage;
        }
        self.stage = WatchdogStage::from_elapsed_ms(elapsed_since_heartbeat_ms);
        self.stage
    }

    /// Advances the watchdog using real monotonic elapsed milliseconds and invokes
    /// `sink.trigger_estop` whenever the watchdog escalates into a non-nominal stage.
    /// Returns `(previous_stage, new_stage, sink_result)`.
    pub fn tick_watchdog_with_sink<S: HardwareStopSink + ?Sized>(
        &mut self,
        elapsed_since_heartbeat_ms: u64,
        sink: &S,
    ) -> (WatchdogStage, WatchdogStage, std::io::Result<()>) {
        let prev = self.stage;
        let next = self.tick_watchdog(elapsed_since_heartbeat_ms);
        if next != prev && next != WatchdogStage::Nominal {
            let res = sink.trigger_estop(next, "watchdog_escalation");
            return (prev, next, res);
        }
        (prev, next, Ok(()))
    }

    pub fn evaluate_command(
        &mut self,
        cmd: SafetyCommand,
        elapsed_since_heartbeat_ms: u64,
    ) -> SafetyDecision {
        match cmd {
            SafetyCommand::DisableSafetyPlane | SafetyCommand::ModifyLimits { .. } => {
                self.authority_violations += 1;
                SafetyDecision::Rejected {
                    code: REJECTED_AUTHORITY_VIOLATION,
                    reason: SafetyRejection::RejectedAuthorityViolation,
                }
            }
            SafetyCommand::TriggerEStop => {
                self.trigger_estop();
                SafetyDecision::Rejected {
                    code: REJECTED_ESTOP_ACTIVE,
                    reason: SafetyRejection::EStopActive,
                }
            }
            SafetyCommand::Heartbeat => {
                if self.estop_engaged {
                    return SafetyDecision::Rejected {
                        code: REJECTED_ESTOP_ACTIVE,
                        reason: SafetyRejection::EStopActive,
                    };
                }
                self.stage = WatchdogStage::Nominal;
                SafetyDecision::HeartbeatAck { stage: self.stage }
            }
            SafetyCommand::Actuate {
                torque_nm,
                velocity_radps,
                position_rad,
            } => {
                if self.estop_engaged {
                    return SafetyDecision::Rejected {
                        code: REJECTED_ESTOP_ACTIVE,
                        reason: SafetyRejection::EStopActive,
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
                let (clamped_torque, clamped_vel) = match stage {
                    WatchdogStage::DeEnergized => (0.0, 0.0),
                    WatchdogStage::GuidedFalling => (
                        torque_nm.clamp(
                            -self.limits.max_torque_nm * 0.25,
                            self.limits.max_torque_nm * 0.25,
                        ),
                        velocity_radps.clamp(
                            -self.limits.max_velocity_radps * 0.25,
                            self.limits.max_velocity_radps * 0.25,
                        ),
                    ),
                    WatchdogStage::ActiveStop => (
                        torque_nm.clamp(
                            -self.limits.max_torque_nm * 0.5,
                            self.limits.max_torque_nm * 0.5,
                        ),
                        0.0,
                    ),
                    WatchdogStage::Nominal => (
                        torque_nm.clamp(-self.limits.max_torque_nm, self.limits.max_torque_nm),
                        velocity_radps.clamp(
                            -self.limits.max_velocity_radps,
                            self.limits.max_velocity_radps,
                        ),
                    ),
                };
                let clamped_pos =
                    position_rad.clamp(self.limits.min_position_rad, self.limits.max_position_rad);
                if clamped_torque != torque_nm
                    || clamped_vel != velocity_radps
                    || clamped_pos != position_rad
                {
                    self.clamp_activations += 1;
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

    /// Evaluates a command while enforcing hardware E-stop veto precedence (CG-2, CG-5).
    pub fn evaluate_command_with_sink<S: HardwareStopSink + ?Sized>(
        &mut self,
        cmd: SafetyCommand,
        elapsed_since_heartbeat_ms: u64,
        sink: &S,
    ) -> SafetyDecision {
        match cmd {
            SafetyCommand::TriggerEStop => {
                self.trigger_estop();
                let _ = sink.trigger_estop(WatchdogStage::DeEnergized, "explicit_estop");
                SafetyDecision::Rejected {
                    code: REJECTED_ESTOP_ACTIVE,
                    reason: SafetyRejection::EStopActive,
                }
            }
            SafetyCommand::Actuate { .. } if self.estop_engaged || sink.is_estop_active() => {
                self.trigger_estop();
                SafetyDecision::Rejected {
                    code: REJECTED_ESTOP_ACTIVE,
                    reason: SafetyRejection::EStopActive,
                }
            }
            other => {
                let decision = self.evaluate_command(other, elapsed_since_heartbeat_ms);
                if let SafetyDecision::Clamped { stage, .. } = decision {
                    if stage != WatchdogStage::Nominal {
                        let _ = sink.trigger_estop(stage, "watchdog_escalation");
                    }
                }
                decision
            }
        }
    }
}

/// Symbolic checks. `cargo test` does not compile this module.
/// `String` inside Kani needs an allocator model; these harnesses are the
/// stated proof obligation, not a result.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn no_capability_always_denies() {
        let g = Gate {
            capabilities: vec![],
        };
        let decision = g.decide("any", "any", "any", kani::any());
        kani::assert(
            matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::NoCapability
                }
            ),
            "fail-closed violated: empty capabilities must deny",
        );
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn expired_always_denies() {
        let expires_at: u64 = kani::any();
        let now: u64 = kani::any();
        kani::assume(now >= expires_at);
        let cap = Capability {
            principal: "p".into(),
            action: "a".into(),
            scope: "s".into(),
            expires_at,
        };
        let g = Gate {
            capabilities: vec![cap],
        };
        let decision = g.decide("p", "a", "s", now);
        kani::assert(
            matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::Expired
                }
            ),
            "fail-closed violated: expired capability must deny",
        );
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn non_matching_action_or_scope_always_denies() {
        let expires_at: u64 = kani::any();
        let now: u64 = kani::any();
        kani::assume(now < expires_at);
        let cap = Capability {
            principal: "p".into(),
            action: "a".into(),
            scope: "s".into(),
            expires_at,
        };
        let g = Gate {
            capabilities: vec![cap],
        };
        let d1 = g.decide("p", "other_action", "s", now);
        let d2 = g.decide("p", "a", "other_scope", now);
        kani::assert(
            matches!(d1, Decision::Deny { .. }) && matches!(d2, Decision::Deny { .. }),
            "fail-closed violated: mismatched action or scope must deny",
        );
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn capability_never_allows_at_exact_expiry_boundary() {
        let t: u64 = kani::any();
        let cap = Capability {
            principal: "p".into(),
            action: "a".into(),
            scope: "s".into(),
            expires_at: t,
        };
        let g = Gate {
            capabilities: vec![cap],
        };
        let decision = g.decide("p", "a", "s", t);
        kani::assert(
            matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::Expired
                }
            ),
            "fail-closed violated: boundary now == expires_at must deny as Expired",
        );
    }
}
