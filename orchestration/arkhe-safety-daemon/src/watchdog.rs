//! Hierarchical monotonic-clock watchdog (CG-4).
//!
//! Operates strictly on a monotonic clock (`CLOCK_MONOTONIC` / `std::time::Instant`)
//! with zero SQLite I/O in the control path:
//! - `10 ms`  (`TICK_SUPERVISION_NS`): tick supervision warning
//! - `500 ms` (`ACTIVE_STOP_ESCALATION_NS`): escalation to `EStopState::ActiveStop`
//! - `2 s`    (`CERTIFIED_DEENERGIZE_NS`): certified escalation to `EStopState::DeEnergized`

use arkhe_kernel::kill_switch_model::EStopEvent;
use serde::{Deserialize, Serialize};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

/// 10 ms tick supervision threshold (nanoseconds).
pub const TICK_SUPERVISION_NS: u64 = 10_000_000;
/// 500 ms active-stop escalation threshold (nanoseconds).
pub const ACTIVE_STOP_ESCALATION_NS: u64 = 500_000_000;
/// 2 s certified de-energization threshold (nanoseconds).
pub const CERTIFIED_DEENERGIZE_NS: u64 = 2_000_000_000;

/// Abstraction over a strictly monotonic nanosecond clock.
pub trait MonotonicClock: Send + Sync {
    fn now_ns(&self) -> u64;
}

/// Production monotonic clock backed by `std::time::Instant` (`CLOCK_MONOTONIC` on Linux).
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_ns(&self) -> u64 {
        self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
}

/// Deterministic mock monotonic clock for unit and fault-injection tests.
pub struct MockMonotonicClock {
    now_ns: AtomicU64,
}

impl MockMonotonicClock {
    pub fn new(initial_ns: u64) -> Self {
        Self {
            now_ns: AtomicU64::new(initial_ns),
        }
    }

    pub fn advance_ns(&self, delta_ns: u64) -> u64 {
        self.now_ns.fetch_add(delta_ns, Ordering::SeqCst) + delta_ns
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.advance_ns(delta_ms.saturating_mul(1_000_000))
    }

    pub fn set_ns(&self, value_ns: u64) {
        self.now_ns.store(value_ns, Ordering::SeqCst);
    }
}

impl MonotonicClock for MockMonotonicClock {
    fn now_ns(&self) -> u64 {
        self.now_ns.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WatchdogLevel {
    Healthy,
    TickWarning,
    ActiveStopEscalated,
    CertifiedDeEnergized,
    ClockFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogThresholds {
    pub tick_warning_ns: u64,
    pub active_stop_ns: u64,
    pub de_energize_ns: u64,
}

impl Default for WatchdogThresholds {
    fn default() -> Self {
        Self {
            tick_warning_ns: TICK_SUPERVISION_NS,
            active_stop_ns: ACTIVE_STOP_ESCALATION_NS,
            de_energize_ns: CERTIFIED_DEENERGIZE_NS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogEvaluation {
    pub elapsed_ns: u64,
    pub level: WatchdogLevel,
    pub recommended_event: Option<EStopEvent>,
}

#[derive(Debug, Clone)]
pub struct HierarchicalWatchdog {
    thresholds: WatchdogThresholds,
    last_heartbeat_ns: u64,
    last_observed_ns: u64,
    last_seq: u64,
    tick_warnings: u64,
}

impl HierarchicalWatchdog {
    pub fn new(initial_now_ns: u64, thresholds: WatchdogThresholds) -> Self {
        Self {
            thresholds,
            last_heartbeat_ns: initial_now_ns,
            last_observed_ns: initial_now_ns,
            last_seq: 0,
            tick_warnings: 0,
        }
    }

    pub fn thresholds(&self) -> WatchdogThresholds {
        self.thresholds
    }

    pub fn tick_warnings(&self) -> u64 {
        self.tick_warnings
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Record a new heartbeat from the supervised Arkhe process.
    /// Fails closed if the monotonic clock regresses.
    pub fn record_heartbeat(&mut self, now_ns: u64, seq: u64) -> Result<(), &'static str> {
        if now_ns < self.last_observed_ns {
            return Err("monotonic_clock_regression");
        }
        self.last_observed_ns = now_ns;
        self.last_heartbeat_ns = now_ns;
        self.last_seq = seq;
        Ok(())
    }

    /// Evaluate elapsed time since the last heartbeat against the 10 ms / 500 ms / 2 s hierarchy.
    pub fn evaluate(&mut self, now_ns: u64) -> WatchdogEvaluation {
        if now_ns < self.last_observed_ns || now_ns < self.last_heartbeat_ns {
            return WatchdogEvaluation {
                elapsed_ns: 0,
                level: WatchdogLevel::ClockFault,
                recommended_event: Some(EStopEvent::TelemetryCorrupted),
            };
        }
        self.last_observed_ns = now_ns;
        let elapsed_ns = now_ns - self.last_heartbeat_ns;

        if elapsed_ns >= self.thresholds.de_energize_ns {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::CertifiedDeEnergized,
                recommended_event: Some(EStopEvent::WatchdogTimeout2s),
            }
        } else if elapsed_ns >= self.thresholds.active_stop_ns {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::ActiveStopEscalated,
                recommended_event: Some(EStopEvent::HeartbeatTimeout500ms),
            }
        } else if elapsed_ns >= self.thresholds.tick_warning_ns {
            self.tick_warnings = self.tick_warnings.saturating_add(1);
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::TickWarning,
                recommended_event: Some(EStopEvent::HeartbeatTickWarning),
            }
        } else {
            WatchdogEvaluation {
                elapsed_ns,
                level: WatchdogLevel::Healthy,
                recommended_event: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hierarchical_thresholds_trigger_at_10ms_500ms_and_2s() {
        let clock = MockMonotonicClock::new(1_000_000_000);
        let mut wd = HierarchicalWatchdog::new(clock.now_ns(), WatchdogThresholds::default());

        // 5 ms: healthy
        clock.advance_ms(5);
        let e0 = wd.evaluate(clock.now_ns());
        assert_eq!(e0.level, WatchdogLevel::Healthy);
        assert_eq!(e0.recommended_event, None);

        // 10 ms: tick supervision alert
        clock.advance_ms(5);
        let e1 = wd.evaluate(clock.now_ns());
        assert_eq!(e1.level, WatchdogLevel::TickWarning);
        assert_eq!(e1.recommended_event, Some(EStopEvent::HeartbeatTickWarning));
        assert_eq!(wd.tick_warnings(), 1);

        // 500 ms: active stop escalation
        clock.advance_ms(490);
        let e2 = wd.evaluate(clock.now_ns());
        assert_eq!(e2.level, WatchdogLevel::ActiveStopEscalated);
        assert_eq!(
            e2.recommended_event,
            Some(EStopEvent::HeartbeatTimeout500ms)
        );

        // 2000 ms (2 s): certified de-energization
        clock.advance_ms(1_500);
        let e3 = wd.evaluate(clock.now_ns());
        assert_eq!(e3.level, WatchdogLevel::CertifiedDeEnergized);
        assert_eq!(e3.recommended_event, Some(EStopEvent::WatchdogTimeout2s));
    }

    #[test]
    fn clock_regression_fails_closed() {
        let mut wd = HierarchicalWatchdog::new(10_000, WatchdogThresholds::default());
        let eval = wd.evaluate(5_000);
        assert_eq!(eval.level, WatchdogLevel::ClockFault);
        assert_eq!(eval.recommended_event, Some(EStopEvent::TelemetryCorrupted));
    }
}
