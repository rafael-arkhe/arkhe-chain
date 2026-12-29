#![allow(unexpected_cfgs)]
#![deny(unused_must_use)]
//! Fail-closed capability check.
//!
//! Allow only when some listed capability matches principal, action and scope
//! and has not expired. This crate is not wired into `arkhe-kernel`. Integration
//! tests in `tests/fail_closed.rs` exercise eight cases. They are not a Kani proof and they do not quantify over
//! every input.

#[must_use = "decisões fail-closed de arkhe-gate não devem ser descartadas silenciosamente"]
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
    ///
    /// # Exemplo (`compile_fail`)
    ///
    /// Ignorar o retorno [`Decision`] de [`Gate::decide`] é erro de compilação sob `#![deny(unused_must_use)]`:
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use arkhe_gate::{Capability, Gate};
    ///
    /// let gate = Gate {
    ///     capabilities: vec![Capability {
    ///         principal: "alice".into(),
    ///         action: "transfer".into(),
    ///         scope: "ledger".into(),
    ///         expires_at: 100,
    ///     }],
    /// };
    /// gate.decide("alice", "transfer", "ledger", 50);
    /// ```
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

pub const REJECTED_ESTOP_ACTIVE: &str = "REJECTED_ESTOP_ACTIVE";

pub use arkhe_safety_core::{
    clamp_values, AuditRingFull, ClampedJointCommand, ContainmentEventFrame, ContainmentEventKind,
    HardwareEStopState, JointActuationCommand, NonVolatileAuditRing, SafetyCommand, SafetyDecision,
    SafetyLimits, SafetyPlane, SafetyPlane33Dof, SafetyRejection, WatchdogStage,
    CONTAINMENT_EVENT_FRAME_BYTES, DOF_COUNT, LOWER_DOF_COUNT, REJECTED_AUTHORITY_VIOLATION,
    REJECTED_HARDWARE_ESTOP, REJECTED_NON_FINITE_COMMAND, UPPER_DOF_COUNT, WATCHDOG_ACTIVE_STOP_MS,
    WATCHDOG_DE_ENERGIZED_MS, WATCHDOG_GUIDED_FALLING_MS,
};

pub use arkhe_safety_protocol::{
    checked_elapsed_ms, checked_elapsed_ns, MonotonicTimestampNs, ProtocolError,
    SafetyWatchdogLevel,
};

/// Hardware E-stop / actuator power-cut sink invoked on watchdog escalations
/// and E-stop signals so hardware and safety-plane vetoes cannot be overridden (CG-2, CG-5).
pub trait HardwareStopSink: Send + Sync {
    /// Engage the hardware stop output for the given watchdog stage and reason.
    fn trigger_estop(&self, stage: WatchdogStage, reason: &str) -> std::io::Result<()>;

    /// Returns `true` when the hardware E-stop output has been triggered or latched.
    #[must_use]
    fn is_estop_active(&self) -> bool;

    /// Limpa o latch de parada de hardware durante um reset supervisionado pelo operador.
    ///
    /// A implementação padrão falha fechada (`Err`), impedindo que sinks sem suporte
    /// explícito a reset supervisionado desarmem o estado de parada silenciosamente.
    fn clear_estop(&self) -> Result<(), String> {
        Err("hardware_stop_sink_clear_unsupported".to_string())
    }
}

/// In-memory [`HardwareStopSink`] tracking E-stop assertions atomically.
///
/// Restricted to test builds (`#[cfg(any(test, feature = "test-utils"))]`) so
/// production binaries cannot silently fall back to an in-RAM E-stop sink.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default)]
pub struct InMemoryHardwareStopSink {
    active: std::sync::atomic::AtomicBool,
    trigger_count: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, feature = "test-utils"))]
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

#[cfg(any(test, feature = "test-utils"))]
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

    fn clear_estop(&self) -> Result<(), String> {
        self.active
            .store(false, std::sync::atomic::Ordering::SeqCst);
        Ok(())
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

    fn clear_estop(&self) -> Result<(), String> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|err| format!("file_hardware_stop_sink_clear_open_failed:{err}"))?;
        if let Some(assert_level) = self.gpio_assert_value {
            let clear_level = if assert_level == "1" { "0" } else { "1" };
            file.write_all(clear_level.as_bytes())
                .map_err(|err| format!("file_hardware_stop_sink_clear_write_failed:{err}"))?;
        } else {
            writeln!(file, "CLEAR")
                .map_err(|err| format!("file_hardware_stop_sink_clear_write_failed:{err}"))?;
        }
        file.flush()
            .map_err(|err| format!("file_hardware_stop_sink_clear_flush_failed:{err}"))?;
        file.sync_all()
            .map_err(|err| format!("file_hardware_stop_sink_clear_sync_failed:{err}"))?;
        self.active
            .store(false, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// Host-side extension methods coupling [`SafetyPlane`] to a [`HardwareStopSink`] (CG-2, CG-5).
///
/// # Exemplo (`compile_fail`)
///
/// Passar `std::time::SystemTime` como timestamp de janela do watchdog falha em tempo de compilação:
///
/// ```compile_fail
/// use arkhe_gate::{
///     FileHardwareStopSink, MonotonicTimestampNs, SafetyLimits, SafetyPlane, SafetyPlaneSinkExt,
/// };
/// use std::path::PathBuf;
/// use std::time::SystemTime;
///
/// let mut plane = SafetyPlane::new(SafetyLimits::default());
/// let sink = FileHardwareStopSink::new(PathBuf::from("/tmp/estop.signal"));
/// let last_heartbeat = MonotonicTimestampNs::from_millis(100);
/// let _ = plane.tick_watchdog_with_sink(last_heartbeat, SystemTime::now(), &sink);
/// ```
pub trait SafetyPlaneSinkExt {
    #[must_use]
    fn is_estop_engaged(&self) -> bool;
    fn trigger_estop(&mut self);
    fn tick_watchdog_with_sink<S: HardwareStopSink + ?Sized>(
        &mut self,
        last_heartbeat: MonotonicTimestampNs,
        now: MonotonicTimestampNs,
        sink: &S,
    ) -> (WatchdogStage, WatchdogStage, std::io::Result<()>);
    #[must_use]
    fn evaluate_command_with_sink<S: HardwareStopSink + ?Sized>(
        &mut self,
        cmd: SafetyCommand,
        last_heartbeat: MonotonicTimestampNs,
        now: MonotonicTimestampNs,
        sink: &S,
    ) -> SafetyDecision;
}

impl SafetyPlaneSinkExt for SafetyPlane {
    fn is_estop_engaged(&self) -> bool {
        self.estop_state() == HardwareEStopState::Tripped
    }

    fn trigger_estop(&mut self) {
        self.trip_hardware_estop();
    }

    fn tick_watchdog_with_sink<S: HardwareStopSink + ?Sized>(
        &mut self,
        last_heartbeat: MonotonicTimestampNs,
        now: MonotonicTimestampNs,
        sink: &S,
    ) -> (WatchdogStage, WatchdogStage, std::io::Result<()>) {
        let prev = self.stage();
        match checked_elapsed_ms(last_heartbeat, now) {
            Ok(elapsed_since_heartbeat_ms) => {
                let next = self.tick_watchdog(elapsed_since_heartbeat_ms);
                if next != prev && next != WatchdogStage::Nominal {
                    let res = sink.trigger_estop(next, "watchdog_escalation");
                    return (prev, next, res);
                }
                (prev, next, Ok(()))
            }
            Err(_) => {
                self.trip_hardware_estop();
                let next = self.tick_watchdog(WATCHDOG_DE_ENERGIZED_MS);
                let res = sink.trigger_estop(next, "monotonic_clock_fault");
                (prev, next, res)
            }
        }
    }

    fn evaluate_command_with_sink<S: HardwareStopSink + ?Sized>(
        &mut self,
        cmd: SafetyCommand,
        last_heartbeat: MonotonicTimestampNs,
        now: MonotonicTimestampNs,
        sink: &S,
    ) -> SafetyDecision {
        let Ok(elapsed_since_heartbeat_ms) = checked_elapsed_ms(last_heartbeat, now) else {
            self.trip_hardware_estop();
            let next = self.tick_watchdog(WATCHDOG_DE_ENERGIZED_MS);
            let _ = sink.trigger_estop(next, "monotonic_clock_fault");
            return SafetyDecision::Rejected {
                code: REJECTED_HARDWARE_ESTOP,
                reason: SafetyRejection::HardwareEStopActive,
            };
        };

        match cmd {
            SafetyCommand::Actuate { .. } if self.is_estop_engaged() || sink.is_estop_active() => {
                self.trip_hardware_estop();
                SafetyDecision::Rejected {
                    code: REJECTED_HARDWARE_ESTOP,
                    reason: SafetyRejection::HardwareEStopActive,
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
