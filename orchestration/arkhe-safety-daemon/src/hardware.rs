//! Hardware E-stop driver abstraction and EtherCAT CiA 402 preemption adapter (`CG-2`, `CG-4`, `CG-5`).
//!
//! Bridges `arkhe-safety-daemon` to `arkhe-ethercat-types::barrier::EtherCatPreemptionDriver`
//! (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`) plus a fail-closed physical
//! hardware E-stop input line. All hot-path operations are lock-free and allocation-free.

#[cfg(not(any(test, feature = "sim-test-only")))]
use arkhe_ethercat_types::barrier::FailClosedFsoePlcBridge;
#[cfg(any(test, feature = "sim-test-only"))]
use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
use arkhe_ethercat_types::barrier::{EtherCatPreemptionDriver, SafeStopMode};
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
    /// Commands a deterministic `QuickStop` or `SafeTorqueOff` stop via the FSoE Safety PLC.
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String>;

    /// Returns `true` if `SafeTorqueOff` is confirmed active by the Safety PLC.
    fn is_sto_latched(&self) -> bool;

    /// Returns `true` if `QuickStop` is confirmed active by the Safety PLC.
    fn is_quick_stop_latched(&self) -> bool;

    /// Polls the physical hardware E-stop input line from the Safety PLC (`true` = tripped).
    fn is_hardware_estop_asserted(&self) -> bool;

    /// Requests a supervised operator reset on the Safety PLC.
    /// Fails closed if the physical hardware E-stop input line is still asserted.
    fn clear_latches(&self) -> Result<(), String>;

    /// Optional access to the underlying FSoE Safety PLC bridge for 33-DOF telemetry monitoring.
    fn fsoe_bridge(&self) -> Option<Arc<dyn FsoePlcBridge + Send + Sync>> {
        None
    }

    /// Acesso opcional ao [`SafetyLayer`] autenticado associado ao driver FSoE.
    fn safety_layer(&self) -> Option<&SafetyLayer> {
        None
    }
}

/// Production adapter wiring `SafetyPlaneEngine` to `EtherCatPreemptionDriver`
/// (`SafeStopMode::QuickStop` and `SafeStopMode::SafeTorqueOff`), an FSoE Safety PLC bridge,
/// and `SafetyLayer::verify` — with zero in-memory `Arc<AtomicBool>` safety latches.
#[derive(Clone)]
pub struct EtherCatHardwareEStopAdapter {
    quick_stop_driver: EtherCatPreemptionDriver,
    sto_driver: EtherCatPreemptionDriver,
    fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
    #[cfg(any(test, feature = "sim-test-only"))]
    sim_bridge: Option<Arc<SimulatedFsoePlcBridge>>,
    safety_layer: SafetyLayer,
    quick_stop_count: Arc<AtomicU64>,
    sto_count: Arc<AtomicU64>,
}

impl std::fmt::Debug for EtherCatHardwareEStopAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtherCatHardwareEStopAdapter")
            .field("sto_confirmed", &self.fsoe_bridge.is_sto_confirmed())
            .field(
                "quick_stop_confirmed",
                &self.fsoe_bridge.is_quick_stop_confirmed(),
            )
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
    /// Creates an adapter backed by the FSoE PLC bridge.
    ///
    /// In production builds (`--no-default-features`), defaults to [`FailClosedFsoePlcBridge`]
    /// until a certified physical FSoE Safety PLC bridge is injected via [`Self::with_fsoe_bridge`].
    pub fn new() -> Self {
        let plc_key = [0x42u8; 32];
        #[cfg(any(test, feature = "sim-test-only"))]
        let (bridge, sim_bridge): (
            Arc<dyn FsoePlcBridge + Send + Sync>,
            Option<Arc<SimulatedFsoePlcBridge>>,
        ) = {
            let sim = Arc::new(SimulatedFsoePlcBridge::new(plc_key, 0));
            (sim.clone(), Some(sim))
        };
        #[cfg(not(any(test, feature = "sim-test-only")))]
        let bridge: Arc<dyn FsoePlcBridge + Send + Sync> = Arc::new(FailClosedFsoePlcBridge);
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
        let quick_stop_driver = EtherCatPreemptionDriver::with_fsoe_bridge(
            Arc::clone(&bridge),
            SafeStopMode::QuickStop,
        );
        let sto_driver = EtherCatPreemptionDriver::with_fsoe_bridge(
            Arc::clone(&bridge),
            SafeStopMode::SafeTorqueOff,
        );
        Self {
            quick_stop_driver,
            sto_driver,
            fsoe_bridge: bridge,
            #[cfg(any(test, feature = "sim-test-only"))]
            sim_bridge,
            safety_layer: layer,
            quick_stop_count: Arc::new(AtomicU64::new(0)),
            sto_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Creates a production adapter backed by a certified FSoE Safety PLC bridge and `SafetyLayer`.
    pub fn with_fsoe_bridge(
        fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
        safety_layer: SafetyLayer,
    ) -> Self {
        let quick_stop_driver = EtherCatPreemptionDriver::with_fsoe_bridge(
            Arc::clone(&fsoe_bridge),
            SafeStopMode::QuickStop,
        );
        let sto_driver = EtherCatPreemptionDriver::with_fsoe_bridge(
            Arc::clone(&fsoe_bridge),
            SafeStopMode::SafeTorqueOff,
        );
        Self {
            quick_stop_driver,
            sto_driver,
            fsoe_bridge,
            #[cfg(any(test, feature = "sim-test-only"))]
            sim_bridge: None,
            safety_layer,
            quick_stop_count: Arc::new(AtomicU64::new(0)),
            sto_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Polls the authenticated FSoE frame from the Safety PLC and executes strict fail-closed
    /// `SafetyLayer::verify` before admitting actuation.
    pub fn verify_actuation_frame(&self, now_us: u64) -> Result<SafetyAdmitReceipt, String> {
        let frame = self
            .fsoe_bridge
            .poll_fsoe_frame()
            .map_err(|e| format!("fsoe_poll_failed:{e:?}"))?;
        self.safety_layer
            .verify(&frame, now_us)
            .map_err(|e| format!("safety_layer_verify_failed:{e:?}"))
    }

    /// Asserts the physical hardware E-stop input line on the attached simulated PLC (HIL/tests).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn assert_hardware_estop(&self) {
        if let Some(ref sim) = self.sim_bridge {
            sim.trip_hardware_estop();
        }
        let _ = self.command_stop(
            HardwareStopCommand::SafeTorqueOff,
            "hardware_estop_input_asserted",
        );
    }

    /// Releases the physical hardware E-stop input line on the attached simulated PLC (HIL/tests).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn release_hardware_estop(&self) {
        if let Some(ref sim) = self.sim_bridge {
            sim.release_hardware_estop();
        }
    }

    pub fn safety_layer(&self) -> &SafetyLayer {
        &self.safety_layer
    }

    pub fn quick_stop_invocations(&self) -> u64 {
        self.quick_stop_count.load(Ordering::Acquire)
    }

    pub fn sto_invocations(&self) -> u64 {
        self.sto_count.load(Ordering::Acquire)
    }
}

impl HardwareEStopDriver for EtherCatHardwareEStopAdapter {
    fn command_stop(&self, mode: HardwareStopCommand, _reason: &str) -> Result<(), String> {
        let cmd = match mode {
            HardwareStopCommand::QuickStop => FsoeCommand::QuickStop,
            HardwareStopCommand::SafeTorqueOff => FsoeCommand::SafeTorqueOff,
        };
        let ack = self
            .fsoe_bridge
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
        Ok(())
    }

    fn is_sto_latched(&self) -> bool {
        self.sto_driver.is_latched()
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.quick_stop_driver.is_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.fsoe_bridge.hardware_estop_state() == HardwareEStopState::Tripped
    }

    fn clear_latches(&self) -> Result<(), String> {
        if self.is_hardware_estop_asserted() {
            return Err("hardware_estop_input_still_asserted".into());
        }
        let ack = self
            .fsoe_bridge
            .request_operator_reset()
            .map_err(|e| format!("fsoe_reset_failed:{e:?}"))?;
        if !ack.confirmed {
            return Err("fsoe_reset_not_confirmed".into());
        }
        Ok(())
    }

    fn fsoe_bridge(&self) -> Option<Arc<dyn FsoePlcBridge + Send + Sync>> {
        Some(Arc::clone(&self.fsoe_bridge))
    }

    fn safety_layer(&self) -> Option<&SafetyLayer> {
        Some(&self.safety_layer)
    }
}

/// Adaptador não bloqueante que integra `arkhe_gate::HardwareStopSink` (por exemplo,
/// `FileHardwareStopSink` para `--estop-file` / `--estop-gpio`) em [`HardwareEStopDriver`]
/// sem realizar I/O síncrono de disco/sysfs no loop de controle de 1 kHz ou na thread
/// watchdog de 10 ms.
///
/// Somente paradas de nível [`HardwareStopCommand::SafeTorqueOff`] (`DeEnergized`) acionam o
/// `HardwareStopSink`, preservando a recuperação via `OperatorReset` / `clear_latches()` após
/// [`HardwareStopCommand::QuickStop`]. Qualquer falha ao criar a thread, enfileirar no canal
/// (`try_send`) ou gravar no sink (`trigger_estop`) marca `sink_faulted = true` (fail-closed).
pub struct CompositeHardwareEStopDriver {
    primary: Arc<dyn HardwareEStopDriver>,
    sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    sink_tx: std::sync::mpsc::SyncSender<(arkhe_gate::WatchdogStage, String)>,
    sink_faulted: Arc<AtomicBool>,
    sto_dispatched: AtomicBool,
}

impl CompositeHardwareEStopDriver {
    /// Encapsula um driver primário em tempo real (como [`EtherCatHardwareEStopAdapter`]) e
    /// despacha escritas de `HardwareStopSink::trigger_estop` para uma thread dedicada em segundo plano.
    ///
    /// Falha fechado retornando `Err` caso a thread dedicada do sink não possa ser criada.
    pub fn try_new(
        primary: Arc<dyn HardwareEStopDriver>,
        sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    ) -> Result<Self, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(arkhe_gate::WatchdogStage, String)>(128);
        let bg_sink = Arc::clone(&sink);
        let sink_faulted = Arc::new(AtomicBool::new(false));
        let bg_faulted = Arc::clone(&sink_faulted);
        std::thread::Builder::new()
            .name("safety-hw-stop-sink".into())
            .spawn(move || {
                while let Ok((stage, reason)) = rx.recv() {
                    if let Err(err) = bg_sink.trigger_estop(stage, &reason) {
                        bg_faulted.store(true, Ordering::Release);
                        tracing::error!(
                            stage = stage.as_str(),
                            reason = %reason,
                            error = %err,
                            "falha de I/O em HardwareStopSink::trigger_estop; ativando latch fail-closed"
                        );
                    }
                }
            })
            .map_err(|e| format!("failed_to_spawn_hw_stop_sink_thread:{e}"))?;
        Ok(Self {
            primary,
            sink,
            sink_tx: tx,
            sink_faulted,
            sto_dispatched: AtomicBool::new(false),
        })
    }

    pub fn sink(&self) -> &Arc<dyn arkhe_gate::HardwareStopSink> {
        &self.sink
    }

    /// Indica se o canal ou o I/O de `HardwareStopSink` entrou em falha (fail-closed).
    pub fn is_sink_faulted(&self) -> bool {
        self.sink_faulted.load(Ordering::Acquire)
    }
}

impl HardwareEStopDriver for CompositeHardwareEStopDriver {
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
        let primary_res = self.primary.command_stop(mode, reason);
        match mode {
            HardwareStopCommand::QuickStop => {
                // QuickStop não aciona HardwareStopSink (sem clear_estop no trait) para
                // preservar a recuperação supervisionada via OperatorReset / clear_latches().
                if let Err(err) = primary_res {
                    return Err(err);
                }
                if self.sink_faulted.load(Ordering::Acquire) {
                    return Err("hardware_stop_sink_faulted".into());
                }
                Ok(())
            }
            HardwareStopCommand::SafeTorqueOff => {
                self.sto_dispatched.store(true, Ordering::Release);
                let send_err = match self
                    .sink_tx
                    .try_send((arkhe_gate::WatchdogStage::DeEnergized, reason.to_string()))
                {
                    Ok(()) => None,
                    Err(std::sync::mpsc::TrySendError::Full(_)) => {
                        self.sink_faulted.store(true, Ordering::Release);
                        Some("hardware_stop_sink_channel_full")
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                        self.sink_faulted.store(true, Ordering::Release);
                        Some("hardware_stop_sink_channel_disconnected")
                    }
                };
                match (primary_res, send_err) {
                    (Err(primary_err), Some(sink_err)) => Err(format!("{primary_err};{sink_err}")),
                    (Err(primary_err), None) => Err(primary_err),
                    (Ok(()), Some(sink_err)) => Err(sink_err.into()),
                    (Ok(()), None) => {
                        if self.sink_faulted.load(Ordering::Acquire) {
                            Err("hardware_stop_sink_io_fault".into())
                        } else {
                            Ok(())
                        }
                    }
                }
            }
        }
    }

    fn is_sto_latched(&self) -> bool {
        self.primary.is_sto_latched()
            || self.sink_faulted.load(Ordering::Acquire)
            || self.sto_dispatched.load(Ordering::Acquire)
            || self.sink.is_estop_active()
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.primary.is_quick_stop_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.primary.is_hardware_estop_asserted()
    }

    fn clear_latches(&self) -> Result<(), String> {
        if self.sink_faulted.load(Ordering::Acquire) {
            return Err("hardware_stop_sink_faulted".into());
        }
        if self.sto_dispatched.load(Ordering::Acquire) || self.sink.is_estop_active() {
            return Err("hardware_stop_sink_estop_active".into());
        }
        self.primary.clear_latches()
    }

    fn fsoe_bridge(&self) -> Option<Arc<dyn FsoePlcBridge + Send + Sync>> {
        self.primary.fsoe_bridge()
    }

    fn safety_layer(&self) -> Option<&SafetyLayer> {
        self.primary.safety_layer()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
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
        assert!(
            err.contains("EncoderOnlyNotTorqueChannel"),
            "unexpected err: {err}"
        );

        // 3. Stale TOCTOU sample MUST fail closed.
        bridge.update_frame_with(true, |frame| {
            frame.joints[0].secondary.kind = TorqueChannelKind::JointTorqueStrainGauge;
        });
        let stale_err = adapter
            .verify_actuation_frame(now_us + MAX_SAMPLE_AGE_US + 1)
            .expect_err("stale sample MUST be rejected against TOCTOU");
        assert!(
            stale_err.contains("StaleSampleToctou"),
            "unexpected err: {stale_err}"
        );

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
