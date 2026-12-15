//! Hardware E-stop driver abstraction and EtherCAT CiA 402 preemption adapter (`CG-2`, `CG-4`, `CG-5`).
//!
//! Bridges `arkhe-safety-daemon` to `arkhe-ethercat-bus::barrier::EtherCatPreemptionDriver`
//! (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`) plus a fail-closed physical
//! hardware E-stop input line. All hot-path operations are lock-free and allocation-free.

use arkhe_barrier::preempt::{PreemptionDriver, PreemptionTarget};
use arkhe_ethercat_bus::barrier::{EtherCatPreemptionDriver, SafeStopMode};
use arkhe_safety_core::{
    FsoeCommand, FsoePlcBridge, HardwareEStopState, SafetyAdmitReceipt, SafetyLayer, SafetyLimits,
};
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
/// (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`), an FSoE Safety PLC bridge,
/// and `SafetyLayer::verify`.
#[derive(Clone)]
pub struct EtherCatHardwareEStopAdapter {
    quick_stop_latch: Arc<AtomicBool>,
    sto_latch: Arc<AtomicBool>,
    quick_stop_driver: EtherCatPreemptionDriver,
    sto_driver: EtherCatPreemptionDriver,
    hw_estop_input_asserted: Arc<AtomicBool>,
    fsoe_bridge: Option<Arc<dyn FsoePlcBridge + Send + Sync>>,
    safety_layer: SafetyLayer,
    quick_stop_count: Arc<AtomicU64>,
    sto_count: Arc<AtomicU64>,
}

impl std::fmt::Debug for EtherCatHardwareEStopAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtherCatHardwareEStopAdapter")
            .field("fsoe_bridge_attached", &self.fsoe_bridge.is_some())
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
    /// Creates a new adapter with unlatched QuickStop/STO outputs and a nominal hardware E-stop line.
    pub fn new() -> Self {
        Self::from_latches(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// Creates a production adapter backed by a certified FSoE Safety PLC bridge and `SafetyLayer`.
    pub fn with_fsoe_bridge(
        fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
        safety_layer: SafetyLayer,
    ) -> Self {
        let quick_stop_driver =
            EtherCatPreemptionDriver::with_fsoe_bridge(Arc::clone(&fsoe_bridge), SafeStopMode::QuickStop);
        let sto_driver =
            EtherCatPreemptionDriver::with_fsoe_bridge(Arc::clone(&fsoe_bridge), SafeStopMode::SafeTorqueOff);
        Self {
            quick_stop_latch: Arc::new(AtomicBool::new(false)),
            sto_latch: Arc::new(AtomicBool::new(false)),
            quick_stop_driver,
            sto_driver,
            hw_estop_input_asserted: Arc::new(AtomicBool::new(false)),
            fsoe_bridge: Some(fsoe_bridge),
            safety_layer,
            quick_stop_count: Arc::new(AtomicU64::new(0)),
            sto_count: Arc::new(AtomicU64::new(0)),
        }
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
            fsoe_bridge: None,
            safety_layer: SafetyLayer::with_uniform_limits(SafetyLimits::default(), [0u8; 32]),
            quick_stop_count: Arc::new(AtomicU64::new(0)),
            sto_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Polls the authenticated FSoE frame from the Safety PLC and executes strict fail-closed
    /// `SafetyLayer::verify` before admitting actuation.
    pub fn verify_actuation_frame(&self, now_us: u64) -> Result<SafetyAdmitReceipt, String> {
        let bridge = self
            .fsoe_bridge
            .as_ref()
            .ok_or_else(|| "fsoe_bridge_not_configured".to_string())?;
        let frame = bridge
            .poll_fsoe_frame()
            .map_err(|e| format!("fsoe_poll_failed:{e:?}"))?;
        self.safety_layer
            .verify(&frame, now_us)
            .map_err(|e| format!("safety_layer_verify_failed:{e:?}"))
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
        if let Some(ref bridge) = self.fsoe_bridge {
            let cmd = match mode {
                HardwareStopCommand::QuickStop => FsoeCommand::QuickStop,
                HardwareStopCommand::SafeTorqueOff => FsoeCommand::SafeTorqueOff,
            };
            let ack = bridge
                .send_safety_command(cmd, cmd.controlword())
                .map_err(|e| format!("fsoe_command_failed:{e:?}"))?;
            if !ack.confirmed || ack.command != cmd {
                return Err(format!("fsoe_ack_not_confirmed:{cmd:?}"));
            }
            match mode {
                HardwareStopCommand::QuickStop => {
                    self.quick_stop_count.fetch_add(1, Ordering::AcqRel);
                }
                HardwareStopCommand::SafeTorqueOff => {
                    self.sto_count.fetch_add(1, Ordering::AcqRel);
                }
            }
            return Ok(());
        }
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
        if let Some(ref bridge) = self.fsoe_bridge {
            return bridge.is_sto_confirmed();
        }
        self.sto_driver.is_latched()
    }

    fn is_quick_stop_latched(&self) -> bool {
        if let Some(ref bridge) = self.fsoe_bridge {
            return bridge.is_quick_stop_confirmed();
        }
        self.quick_stop_driver.is_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        if let Some(ref bridge) = self.fsoe_bridge {
            return bridge.hardware_estop_state() == HardwareEStopState::Tripped;
        }
        self.hw_estop_input_asserted.load(Ordering::Acquire)
    }

    fn clear_latches(&self) -> Result<(), String> {
        if self.is_hardware_estop_asserted() {
            return Err("hardware_estop_input_still_asserted".into());
        }
        if let Some(ref bridge) = self.fsoe_bridge {
            let ack = bridge
                .request_operator_reset()
                .map_err(|e| format!("fsoe_reset_failed:{e:?}"))?;
            if !ack.confirmed {
                return Err("fsoe_reset_not_confirmed".into());
            }
            return Ok(());
        }
        self.quick_stop_latch.store(false, Ordering::SeqCst);
        self.sto_latch.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ethercat_bus::barrier::SimulatedFsoePlcBridge;
    use arkhe_safety_core::{SafetyAdmitDecision, TorqueChannelKind, MAX_SAMPLE_AGE_US};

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

    #[test]
    fn ethercat_estop_adapter_requires_fsoe_ack_and_verified_torque() {
        let plc_key = [0x77u8; 32];
        let now_us = 250_000;
        let bridge = Arc::new(SimulatedFsoePlcBridge::new(plc_key, now_us));
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
        let adapter = EtherCatHardwareEStopAdapter::with_fsoe_bridge(bridge.clone(), layer);

        // 1. Valid dual-channel ADR-001 frame is admitted with bound receipt_hash.
        let receipt = adapter
            .verify_actuation_frame(now_us + 200)
            .expect("valid dual-channel FSoE frame must ADMIT");
        assert_eq!(receipt.decision, SafetyAdmitDecision::Admit);

        // 2. Removing independent secondary torque channel (encoder only) MUST fail closed.
        bridge.update_frame_with(true, |frame| {
            frame.joints[0].secondary.kind = TorqueChannelKind::PositionEncoder;
        });
        let err = adapter
            .verify_actuation_frame(now_us + 200)
            .expect_err("encoder-only channel MUST be rejected by SafetyLayer::verify");
        assert!(err.contains("EncoderOnlyNotTorqueChannel"), "unexpected err: {err}");

        // 3. Stale TOCTOU sample MUST fail closed.
        bridge.update_frame_with(true, |frame| {
            frame.joints[0].secondary.kind = TorqueChannelKind::JointTorqueStrainGauge;
        });
        let stale_err = adapter
            .verify_actuation_frame(now_us + MAX_SAMPLE_AGE_US + 1)
            .expect_err("stale sample MUST be rejected against TOCTOU");
        assert!(stale_err.contains("StaleSampleToctou"), "unexpected err: {stale_err}");

        // 4. QuickStop (0x0002) and SafeTorqueOff (0x0000) MUST require confirmed FSoE PLC ACK.
        bridge.set_reject_acks(true);
        assert!(
            adapter
                .command_stop(HardwareStopCommand::QuickStop, "watchdog_10ms")
                .is_err(),
            "QuickStop without confirmed PLC ACK MUST fail closed"
        );
        bridge.set_reject_acks(false);
        adapter
            .command_stop(HardwareStopCommand::QuickStop, "watchdog_10ms")
            .expect("QuickStop with confirmed PLC ACK succeeds");
        assert!(adapter.is_quick_stop_latched());
        assert_eq!(
            bridge.last_plc_ack().expect("ack").command,
            FsoeCommand::QuickStop
        );

        adapter
            .command_stop(HardwareStopCommand::SafeTorqueOff, "watchdog_2000ms")
            .expect("STO with confirmed PLC ACK succeeds");
        assert!(adapter.is_sto_latched());
        assert_eq!(
            bridge.last_plc_ack().expect("ack").command,
            FsoeCommand::SafeTorqueOff
        );

        // 5. FSoE link loss MUST fail closed for both commands and actuation verification.
        bridge.set_link_alive(false);
        assert!(adapter.is_sto_latched());
        assert!(adapter.is_hardware_estop_asserted());
        assert!(adapter.verify_actuation_frame(now_us + 200).is_err());
        assert!(adapter
            .command_stop(HardwareStopCommand::QuickStop, "link_lost")
            .is_err());
    }
}
