//! Harness compartilhado para testes de integração de `arkhe-safety-daemon`.
//!
//! Injeta um [`HardwareEStopDriver`] determinístico via
//! [`SafetyPlaneEngine::with_hardware_driver`], permitindo executar os testes
//! de integração padrão com `default = []` sem alterar o comportamento
//! fail-closed de produção (`FailClosedFsoePlcBridge`).

use arkhe_safety_daemon::{
    audit::AuditJournalHandle,
    hardware::{HardwareEStopDriver, HardwareStopCommand},
    ipc::{SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::MonotonicClock,
};
use ed25519_dalek::SigningKey;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// Driver determinístico em memória para testes de integração sem depender de `sim-test-only`.
#[derive(Debug, Default)]
pub struct DeterministicTestHardwareDriver {
    sto_latched: AtomicBool,
    quick_stop_latched: AtomicBool,
    hardware_estop_asserted: AtomicBool,
}

impl DeterministicTestHardwareDriver {
    /// Cria um driver em estado nominal (sem latches ativos nem E-stop físico acionado).
    pub fn new() -> Self {
        Self::default()
    }
}

impl HardwareEStopDriver for DeterministicTestHardwareDriver {
    fn command_stop(&self, mode: HardwareStopCommand, _reason: &str) -> Result<(), String> {
        match mode {
            HardwareStopCommand::QuickStop => {
                self.quick_stop_latched.store(true, Ordering::Release);
            }
            HardwareStopCommand::SafeTorqueOff => {
                self.sto_latched.store(true, Ordering::Release);
            }
        }
        Ok(())
    }

    fn is_sto_latched(&self) -> bool {
        self.sto_latched.load(Ordering::Acquire)
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.quick_stop_latched.load(Ordering::Acquire)
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.hardware_estop_asserted.load(Ordering::Acquire)
    }

    fn clear_latches(&self) -> Result<(), String> {
        if self.is_hardware_estop_asserted() {
            return Err("hardware_estop_input_still_asserted".into());
        }
        self.quick_stop_latched.store(false, Ordering::Release);
        self.sto_latched.store(false, Ordering::Release);
        Ok(())
    }
}

/// Constrói um [`SafetyPlaneEngine`] de teste com [`DeterministicTestHardwareDriver`]
/// injetado via [`SafetyPlaneEngine::with_hardware_driver`].
pub fn build_test_engine(
    config: SafetyPlaneConfig,
    clock: Arc<dyn MonotonicClock>,
    receipt_signing_key: SigningKey,
    audit_journal: AuditJournalHandle,
) -> Result<SafetyPlaneEngine, String> {
    let driver = Arc::new(DeterministicTestHardwareDriver::new());
    SafetyPlaneEngine::new(config, clock, receipt_signing_key, audit_journal)
        .map(|engine| engine.with_hardware_driver(driver))
}
