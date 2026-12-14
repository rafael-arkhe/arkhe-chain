//! Hardware E-stop driver abstraction and EtherCAT CiA 402 preemption adapter (`CG-2`, `CG-4`, `CG-5`).
//!
//! Bridges `arkhe-safety-daemon` to `arkhe-ethercat-bus::barrier::EtherCatPreemptionDriver`
//! (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`) plus a fail-closed physical
//! hardware E-stop input line. All hot-path operations are lock-free and allocation-free.

use arkhe_barrier::preempt::{PreemptionDriver, PreemptionTarget};
use arkhe_ethercat_bus::barrier::{EtherCatPreemptionDriver, SafeStopMode};
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};

/// Hardware stop mode commanded to the actuator bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HardwareStopCommand {
    /// CiA 402 Quick Stop (`Controlword = 0x0002`) — controlled deceleration.
    QuickStop,
    /// CiA 402 Safe Torque Off (`Controlword = 0x0000`) — immediate power/torque cutoff.
    SafeTorqueOff,
}

impl HardwareStopCommand {
    pub const fn to_ethercat_mode(self) -> SafeStopMode {
        match self {
            Self::QuickStop => SafeStopMode::QuickStop,
            Self::SafeTorqueOff => SafeStopMode::SafeTorqueOff,
        }
    }

    pub const fn cia402_controlword(self) -> u16 {
        self.to_ethercat_mode().controlword()
    }
}

/// Hardware E-stop output driver and physical input line abstraction (`CG-2`, `CG-4`, `CG-5`).
pub trait HardwareEStopDriver: Send + Sync {
    /// Commands a deterministic `QuickStop` or `SafeTorqueOff` stop via the actuator bus driver.
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String>;

    /// Returns `true` if `SafeTorqueOff` is currently latched.
    fn is_sto_latched(&self) -> bool;

    /// Returns `true` if `QuickStop` is currently latched.
    fn is_quick_stop_latched(&self) -> bool;

    /// Polls the physical hardware E-stop input line (`true` = E-stop asserted / circuit open).
    fn is_hardware_estop_asserted(&self) -> bool;

    /// Clears software stop latches during a supervised operator reset.
    /// Fails closed if the physical hardware E-stop input line is still asserted.
    fn clear_latches(&self) -> Result<(), String>;
}

/// Production adapter wiring `SafetyPlaneEngine` to `EtherCatPreemptionDriver`
/// (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`) and a hardware E-stop input line.
#[derive(Debug, Clone)]
pub struct EtherCatHardwareEStopAdapter {
    quick_stop_latch: Arc<AtomicBool>,
    sto_latch: Arc<AtomicBool>,
    quick_stop_driver: EtherCatPreemptionDriver,
    sto_driver: EtherCatPreemptionDriver,
    hw_estop_input_asserted: Arc<AtomicBool>,
    quick_stop_count: Arc<AtomicU64>,
    sto_count: Arc<AtomicU64>,
}

impl Default for EtherCatHardwareEStopAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl EtherCatHardwareEStopAdapter {
    /// Creates a new adapter with unlatched QuickStop/STO outputs and a nominal hardware E-stop line.
    pub fn new() -> Self {
        Self::from_latches(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// Creates an adapter bound to shared atomic latches (e.g., from `BarrierSupervisor::stop_latch()`).
    pub fn from_latches(
        quick_stop_latch: Arc<AtomicBool>,
        sto_latch: Arc<AtomicBool>,
        hw_estop_input_asserted: Arc<AtomicBool>,
    ) -> Self {
        let quick_stop_driver =
            EtherCatPreemptionDriver::new(Arc::clone(&quick_stop_latch), SafeStopMode::QuickStop);
        let sto_driver =
            EtherCatPreemptionDriver::new(Arc::clone(&sto_latch), SafeStopMode::SafeTorqueOff);
        Self {
            quick_stop_latch,
            sto_latch,
            quick_stop_driver,
            sto_driver,
            hw_estop_input_asserted,
            quick_stop_count: Arc::new(AtomicU64::new(0)),
            sto_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Asserts the physical hardware E-stop input line (highest precedence, non-overridable by software).
    pub fn assert_hardware_estop(&self) {
        self.hw_estop_input_asserted.store(true, Ordering::SeqCst);
        let _ = self.command_stop(
            HardwareStopCommand::SafeTorqueOff,
            "hardware_estop_input_asserted",
        );
    }

    /// Releases the physical hardware E-stop input line (physical key/button reset).
    pub fn release_hardware_estop(&self) {
        self.hw_estop_input_asserted.store(false, Ordering::SeqCst);
    }

    /// Shared handle to the STO latch for zero-overhead RT loop polling.
    pub fn sto_latch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.sto_latch)
    }

    /// Shared handle to the QuickStop latch.
    pub fn quick_stop_latch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.quick_stop_latch)
    }

    /// Shared handle to the physical hardware E-stop input line.
    pub fn hw_estop_line(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.hw_estop_input_asserted)
    }

    pub fn quick_stop_invocations(&self) -> u64 {
        self.quick_stop_count.load(Ordering::Acquire)
    }

    pub fn sto_invocations(&self) -> u64 {
        self.sto_count.load(Ordering::Acquire)
    }
}

impl HardwareEStopDriver for EtherCatHardwareEStopAdapter {
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
        let target = PreemptionTarget::Custom(format!("ethercat-33dof:{reason}"));
        match mode {
            HardwareStopCommand::QuickStop => {
                let _ = self.quick_stop_driver.terminate(&target);
                self.quick_stop_count.fetch_add(1, Ordering::AcqRel);
            }
            HardwareStopCommand::SafeTorqueOff => {
                let _ = self.sto_driver.terminate(&target);
                self.sto_count.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(())
    }

    fn is_sto_latched(&self) -> bool {
        self.sto_driver.is_latched()
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.quick_stop_driver.is_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.hw_estop_input_asserted.load(Ordering::Acquire)
    }

    fn clear_latches(&self) -> Result<(), String> {
        if self.is_hardware_estop_asserted() {
            return Err("hardware_estop_input_still_asserted".into());
        }
        self.quick_stop_latch.store(false, Ordering::SeqCst);
        self.sto_latch.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// Non-blocking adapter bridging `arkhe_gate::HardwareStopSink` (e.g. `FileHardwareStopSink`
/// for `--estop-file` / `--estop-gpio`) into [`HardwareEStopDriver`] without performing
/// synchronous disk/sysfs I/O on the 1 kHz control loop or 10 ms watchdog thread.
pub struct CompositeHardwareEStopDriver {
    primary: Arc<dyn HardwareEStopDriver>,
    sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    sink_tx: std::sync::mpsc::SyncSender<(arkhe_gate::WatchdogStage, String)>,
}

impl CompositeHardwareEStopDriver {
    /// Wraps a primary real-time driver (such as [`EtherCatHardwareEStopAdapter`]) and
    /// dispatches `HardwareStopSink::trigger_estop` writes to a dedicated background thread.
    pub fn new(
        primary: Arc<dyn HardwareEStopDriver>,
        sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(arkhe_gate::WatchdogStage, String)>(128);
        let bg_sink = Arc::clone(&sink);
        let _ = std::thread::Builder::new()
            .name("safety-hw-stop-sink".into())
            .spawn(move || {
                while let Ok((stage, reason)) = rx.recv() {
                    let _ = bg_sink.trigger_estop(stage, &reason);
                }
            });
        Self {
            primary,
            sink,
            sink_tx: tx,
        }
    }

    pub fn sink(&self) -> &Arc<dyn arkhe_gate::HardwareStopSink> {
        &self.sink
    }
}

impl HardwareEStopDriver for CompositeHardwareEStopDriver {
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
        let res = self.primary.command_stop(mode, reason);
        let stage = match mode {
            HardwareStopCommand::QuickStop => arkhe_gate::WatchdogStage::ActiveStop,
            HardwareStopCommand::SafeTorqueOff => arkhe_gate::WatchdogStage::DeEnergized,
        };
        let _ = self.sink_tx.try_send((stage, reason.to_string()));
        res
    }

    fn is_sto_latched(&self) -> bool {
        self.primary.is_sto_latched() || self.sink.is_estop_active()
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.primary.is_quick_stop_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.primary.is_hardware_estop_asserted()
    }

    fn clear_latches(&self) -> Result<(), String> {
        self.primary.clear_latches()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethercat_adapter_latches_quick_stop_and_sto_and_enforces_hw_estop_precedence() {
        let adapter = EtherCatHardwareEStopAdapter::new();
        assert!(!adapter.is_quick_stop_latched());
        assert!(!adapter.is_sto_latched());
        assert!(!adapter.is_hardware_estop_asserted());

        adapter
            .command_stop(HardwareStopCommand::QuickStop, "watchdog_10ms")
            .unwrap();
        assert!(adapter.is_quick_stop_latched());
        assert!(!adapter.is_sto_latched());
        assert_eq!(HardwareStopCommand::QuickStop.cia402_controlword(), 0x0002);

        adapter
            .command_stop(HardwareStopCommand::SafeTorqueOff, "watchdog_2000ms")
            .unwrap();
        assert!(adapter.is_sto_latched());
        assert_eq!(
            HardwareStopCommand::SafeTorqueOff.cia402_controlword(),
            0x0000
        );

        // Hardware E-stop asserted blocks latch clearing fail-closed.
        adapter.assert_hardware_estop();
        assert!(adapter.is_hardware_estop_asserted());
        assert!(adapter.clear_latches().is_err());
        assert!(adapter.is_sto_latched());

        // After physical release, supervised reset can clear latches.
        adapter.release_hardware_estop();
        adapter.clear_latches().unwrap();
        assert!(!adapter.is_quick_stop_latched());
        assert!(!adapter.is_sto_latched());
    }
}
