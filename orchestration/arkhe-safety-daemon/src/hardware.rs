//! Hardware E-stop driver abstraction and EtherCAT CiA 402 preemption adapter (`CG-2`, `CG-4`, `CG-5`).
//!
//! Bridges `arkhe-safety-daemon` to `arkhe-ethercat-bus::barrier::EtherCatPreemptionDriver`
//! (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`) plus a fail-closed physical
//! hardware E-stop input line. All hot-path operations are lock-free and allocation-free.

use arkhe_barrier::preempt::{PreemptionDriver, PreemptionTarget, TerminationResult};
use arkhe_ethercat_bus::barrier::{
    EtherCatPreemptionDriver, EtherCatPreemptionTransport, FailClosedDisconnectedTransport,
    SafeStopMode,
};
#[cfg(any(test, feature = "sim-test-only"))]
use arkhe_ethercat_bus::barrier::RedundantRingPreemptionTransport;
#[cfg(any(test, feature = "sim-test-only"))]
use arkhe_ethercat_bus::ring::InMemoryRedundantRing;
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

/// Adaptador de produção que conecta `SafetyPlaneEngine` ao [`EtherCatPreemptionDriver`]
/// sobre transporte físico EtherCAT CiA 402 (`Controlword = 0x0002` para `QuickStop` e
/// `Controlword = 0x0000` para `SafeTorqueOff`) em anéis redundantes.
#[derive(Clone)]
pub struct EtherCatHardwareEStopAdapter {
    transport: Arc<dyn EtherCatPreemptionTransport>,
    quick_stop_latch: Arc<AtomicBool>,
    sto_latch: Arc<AtomicBool>,
    quick_stop_driver: EtherCatPreemptionDriver,
    sto_driver: EtherCatPreemptionDriver,
    hw_estop_input_asserted: Arc<AtomicBool>,
    quick_stop_count: Arc<AtomicU64>,
    sto_count: Arc<AtomicU64>,
}

impl std::fmt::Debug for EtherCatHardwareEStopAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtherCatHardwareEStopAdapter")
            .field("quick_stop_latched", &self.is_quick_stop_latched())
            .field("sto_latched", &self.is_sto_latched())
            .field("hw_estop_asserted", &self.is_hardware_estop_asserted())
            .field("quick_stop_count", &self.quick_stop_invocations())
            .field("sto_count", &self.sto_invocations())
            .finish()
    }
}

impl Default for EtherCatHardwareEStopAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl EtherCatHardwareEStopAdapter {
    /// Cria o adaptador conectado a um transporte físico EtherCAT CiA 402 em anel redundante.
    pub fn with_transport(transport: Arc<dyn EtherCatPreemptionTransport>) -> Self {
        let quick_stop_latch = Arc::new(AtomicBool::new(false));
        let sto_latch = Arc::new(AtomicBool::new(false));
        let quick_stop_driver = EtherCatPreemptionDriver::with_transport(
            Arc::clone(&transport),
            Arc::clone(&quick_stop_latch),
            SafeStopMode::QuickStop,
        );
        let sto_driver = EtherCatPreemptionDriver::with_transport(
            Arc::clone(&transport),
            Arc::clone(&sto_latch),
            SafeStopMode::SafeTorqueOff,
        );
        Self {
            transport,
            quick_stop_latch,
            sto_latch,
            quick_stop_driver,
            sto_driver,
            hw_estop_input_asserted: Arc::new(AtomicBool::new(false)),
            quick_stop_count: Arc::new(AtomicU64::new(0)),
            sto_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Cria um adaptador fail-closed sem transporte físico anexado; operadores devem
    /// injetar um transporte real via [`Self::with_transport`].
    pub fn new() -> Self {
        let transport: Arc<dyn EtherCatPreemptionTransport> =
            Arc::new(FailClosedDisconnectedTransport::new());
        Self::with_transport(transport)
    }

    /// Cria um adaptador com anel redundante simulado em memória (restrito a `test` / `sim-test-only`).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn new_simulated_ring() -> Self {
        let transport: Arc<dyn EtherCatPreemptionTransport> = Arc::new(
            RedundantRingPreemptionTransport::new(InMemoryRedundantRing::new()),
        );
        Self::with_transport(transport)
    }

    /// Cria um adaptador vinculado a latches compartilhados em memória (restrito a `test` / `sim-test-only`).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn from_latches(
        quick_stop_latch: Arc<AtomicBool>,
        sto_latch: Arc<AtomicBool>,
        hw_estop_input_asserted: Arc<AtomicBool>,
    ) -> Self {
        let transport: Arc<dyn EtherCatPreemptionTransport> = Arc::new(
            RedundantRingPreemptionTransport::new(InMemoryRedundantRing::new()),
        );
        let quick_stop_driver = EtherCatPreemptionDriver::with_transport(
            Arc::clone(&transport),
            Arc::clone(&quick_stop_latch),
            SafeStopMode::QuickStop,
        );
        let sto_driver = EtherCatPreemptionDriver::with_transport(
            Arc::clone(&transport),
            Arc::clone(&sto_latch),
            SafeStopMode::SafeTorqueOff,
        );
        Self {
            transport,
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

    /// Quantidade total de quadros CiA 402 `QuickStop` (0x0002) enviados ao barramento.
    pub fn transmitted_quick_stop_frames(&self) -> u64 {
        self.quick_stop_driver.transmitted_stop_frames()
    }

    /// Quantidade total de quadros CiA 402 `SafeTorqueOff` (0x0000) enviados ao barramento.
    pub fn transmitted_sto_frames(&self) -> u64 {
        self.sto_driver.transmitted_stop_frames()
    }
}

impl HardwareEStopDriver for EtherCatHardwareEStopAdapter {
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
        let target = PreemptionTarget::Custom(format!("ethercat-33dof:{reason}"));
        let result = match mode {
            HardwareStopCommand::QuickStop => {
                let res = self.quick_stop_driver.terminate(&target);
                self.quick_stop_count.fetch_add(1, Ordering::AcqRel);
                res
            }
            HardwareStopCommand::SafeTorqueOff => {
                let res = self.sto_driver.terminate(&target);
                self.sto_count.fetch_add(1, Ordering::AcqRel);
                res
            }
        };
        match result {
            TerminationResult::Terminated => Ok(()),
            TerminationResult::Failed(reason) => Err(reason),
            other => Err(format!("preempção EtherCAT incerta: {other:?}")),
        }
    }

    fn is_sto_latched(&self) -> bool {
        self.sto_driver.is_latched()
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.quick_stop_driver.is_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.hw_estop_input_asserted.load(Ordering::Acquire)
            || self.transport.is_hardware_estop_asserted()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethercat_adapter_latches_quick_stop_and_sto_and_enforces_hw_estop_precedence() {
        let adapter = EtherCatHardwareEStopAdapter::new_simulated_ring();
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

    #[test]
    fn seam_hardware_driver_records_quick_stop_and_sto_dispatches() {
        let adapter = EtherCatHardwareEStopAdapter::new_simulated_ring();
        adapter
            .command_stop(HardwareStopCommand::QuickStop, "seam_active_stop")
            .expect("QuickStop dispatch");
        assert_eq!(adapter.quick_stop_invocations(), 1);
        assert!(adapter.is_quick_stop_latched());

        adapter
            .command_stop(HardwareStopCommand::SafeTorqueOff, "seam_sto")
            .expect("STO dispatch");
        assert_eq!(adapter.sto_invocations(), 1);
        assert!(adapter.is_sto_latched());
    }

    #[test]
    fn default_production_adapter_fails_closed_without_physical_transport() {
        let adapter = EtherCatHardwareEStopAdapter::new();
        let err = adapter
            .command_stop(HardwareStopCommand::SafeTorqueOff, "disconnected_bus")
            .expect_err("production adapter without physical transport must fail closed");
        assert!(err.contains("Controlword=0x0000"));
        assert!(adapter.is_sto_latched());
    }
}
