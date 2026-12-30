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
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use thiserror::Error;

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

    /// Retorna `true` quando o driver exige quórum físico 3/5 de custódios para reset de latch.
    fn requires_custodian_quorum(&self) -> bool {
        false
    }

    /// Retorna `true` quando o latch físico foi disparado por perda ou revogação do beacon `LEASH`.
    fn is_leash_tripped(&self) -> bool {
        false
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
        #[cfg(any(test, feature = "sim-test-only"))]
        {
            Self::new_at_us(0)
        }
        #[cfg(not(any(test, feature = "sim-test-only")))]
        {
            let plc_key = [0x42u8; 32];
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
                safety_layer: layer,
                quick_stop_count: Arc::new(AtomicU64::new(0)),
                sto_count: Arc::new(AtomicU64::new(0)),
            }
        }
    }

    /// Cria um adaptador simulado com o timestamp inicial do [`SimulatedFsoePlcBridge`]
    /// alinhado a `initial_timestamp_us` (em microssegundos).
    ///
    /// Disponível apenas em testes ou com a feature `sim-test-only`.
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn new_at_us(initial_timestamp_us: u64) -> Self {
        let plc_key = [0x42u8; 32];
        let sim = Arc::new(SimulatedFsoePlcBridge::new(plc_key, initial_timestamp_us));
        let bridge: Arc<dyn FsoePlcBridge + Send + Sync> = sim.clone();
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
            sim_bridge: Some(sim),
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
        #[cfg(any(test, feature = "sim-test-only"))]
        if let Some(ref sim) = self.sim_bridge {
            sim.update_frame_with(true, |frame| {
                frame.sbc_brake = ack.sbc_brake;
            });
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
        #[cfg(any(test, feature = "sim-test-only"))]
        if let Some(ref sim) = self.sim_bridge {
            sim.update_frame_with(true, |frame| {
                frame.sbc_brake = ack.sbc_brake;
            });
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

enum SinkWorkerMessage {
    Trigger {
        stage: arkhe_gate::WatchdogStage,
        reason: String,
    },
    Clear {
        reply: std::sync::mpsc::SyncSender<Result<(), String>>,
    },
}

/// Adaptador não bloqueante que integra `arkhe_gate::HardwareStopSink` (por exemplo,
/// `FileHardwareStopSink` para `--estop-file` / `--estop-gpio`) em [`HardwareEStopDriver`]
/// sem realizar I/O síncrono de disco/sysfs no loop de controle de 1 kHz ou na thread
/// watchdog de 10 ms.
///
/// Qualquer falha ao criar a thread do sink, enfileirar no canal (`try_send`) ou executar
/// `trigger_estop` / `clear_estop` marca `sink_faulted = true` (fail-closed), mantendo
/// `is_sto_latched() == true`.
pub struct CompositeHardwareEStopDriver {
    primary: Arc<dyn HardwareEStopDriver>,
    sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    sink_tx: std::sync::mpsc::SyncSender<SinkWorkerMessage>,
    sink_faulted: Arc<AtomicBool>,
}

impl CompositeHardwareEStopDriver {
    /// Encapsula um driver primário em tempo real (como [`EtherCatHardwareEStopAdapter`]) e
    /// despacha operações de `HardwareStopSink` (`trigger_estop` e `clear_estop`) para uma
    /// thread dedicada em segundo plano.
    ///
    /// Falha fechado retornando `Err` caso a thread dedicada do sink não possa ser criada.
    pub fn try_new(
        primary: Arc<dyn HardwareEStopDriver>,
        sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    ) -> Result<Self, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<SinkWorkerMessage>(128);
        let sink_faulted = Arc::new(AtomicBool::new(false));
        let bg_sink = Arc::clone(&sink);
        let bg_faulted = Arc::clone(&sink_faulted);
        std::thread::Builder::new()
            .name("safety-hw-stop-sink".into())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        SinkWorkerMessage::Trigger { stage, reason } => {
                            if let Err(io_err) = bg_sink.trigger_estop(stage, &reason) {
                                bg_faulted.store(true, Ordering::SeqCst);
                                tracing::error!(
                                    stage = stage.as_str(),
                                    reason = %reason,
                                    error = %io_err,
                                    "falha ao acionar HardwareStopSink em segundo plano; driver travado em modo fail-closed"
                                );
                            }
                        }
                        SinkWorkerMessage::Clear { reply } => {
                            let clear_res = bg_sink.clear_estop();
                            match &clear_res {
                                Ok(()) => bg_faulted.store(false, Ordering::SeqCst),
                                Err(clear_err) => {
                                    bg_faulted.store(true, Ordering::SeqCst);
                                    tracing::error!(
                                        error = %clear_err,
                                        "falha ao limpar latch do HardwareStopSink em segundo plano; mantendo estado fail-closed"
                                    );
                                }
                            }
                            if let Err(send_err) = reply.send(clear_res) {
                                tracing::warn!(
                                    error = %send_err,
                                    "receptor de clear_latches encerrado antes da confirmação do worker do HardwareStopSink"
                                );
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("failed_to_spawn_hw_stop_sink_thread:{e}"))?;
        Ok(Self {
            primary,
            sink,
            sink_tx: tx,
            sink_faulted,
        })
    }

    /// Construtor infalível de compatibilidade: caso a inicialização da thread de segundo plano
    /// falhe, entra imediatamente em estado `sink_faulted` (fail-closed), travando
    /// `is_sto_latched()` em `true`.
    pub fn new(
        primary: Arc<dyn HardwareEStopDriver>,
        sink: Arc<dyn arkhe_gate::HardwareStopSink>,
    ) -> Self {
        match Self::try_new(Arc::clone(&primary), Arc::clone(&sink)) {
            Ok(driver) => driver,
            Err(err) => {
                let (tx, _rx) = std::sync::mpsc::sync_channel::<SinkWorkerMessage>(1);
                tracing::error!(
                    error = %err,
                    "falha ao inicializar thread de segundo plano do HardwareStopSink; driver travado em modo fail-closed"
                );
                Self {
                    primary,
                    sink,
                    sink_tx: tx,
                    sink_faulted: Arc::new(AtomicBool::new(true)),
                }
            }
        }
    }

    pub fn sink(&self) -> &Arc<dyn arkhe_gate::HardwareStopSink> {
        &self.sink
    }

    /// Retorna `true` se o worker ou o canal do `HardwareStopSink` entrou em falha fail-closed.
    pub fn is_sink_faulted(&self) -> bool {
        self.sink_faulted.load(Ordering::Acquire)
    }
}

impl HardwareEStopDriver for CompositeHardwareEStopDriver {
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
        let primary_res = self.primary.command_stop(mode, reason);
        let stage = match mode {
            HardwareStopCommand::QuickStop => arkhe_gate::WatchdogStage::ActiveStop,
            HardwareStopCommand::SafeTorqueOff => arkhe_gate::WatchdogStage::DeEnergized,
        };
        let sink_res = match self.sink_tx.try_send(SinkWorkerMessage::Trigger {
            stage,
            reason: reason.to_string(),
        }) {
            Ok(()) => {
                if self.sink_faulted.load(Ordering::Acquire) {
                    Err("hardware_stop_sink_faulted".to_string())
                } else {
                    Ok(())
                }
            }
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                tracing::error!(
                    stage = stage.as_str(),
                    reason = %reason,
                    "canal do HardwareStopSink saturado (Full); driver travado em modo fail-closed"
                );
                Err("hardware_stop_sink_channel_full".to_string())
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                tracing::error!(
                    stage = stage.as_str(),
                    reason = %reason,
                    "canal do HardwareStopSink desconectado (Disconnected); driver travado em modo fail-closed"
                );
                Err("hardware_stop_sink_channel_disconnected".to_string())
            }
        };
        match (primary_res, sink_res) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(primary_err), Ok(())) => Err(primary_err),
            (Ok(()), Err(sink_err)) => Err(sink_err),
            (Err(primary_err), Err(sink_err)) => Err(format!("{primary_err}; {sink_err}")),
        }
    }

    fn is_sto_latched(&self) -> bool {
        self.primary.is_sto_latched()
            || self.sink.is_estop_active()
            || self.sink_faulted.load(Ordering::Acquire)
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.primary.is_quick_stop_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.primary.is_hardware_estop_asserted()
    }

    fn clear_latches(&self) -> Result<(), String> {
        self.primary.clear_latches()?;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        match self
            .sink_tx
            .try_send(SinkWorkerMessage::Clear { reply: reply_tx })
        {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                return Err("hardware_stop_sink_channel_full".to_string());
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                return Err("hardware_stop_sink_channel_disconnected".to_string());
            }
        }
        match reply_rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                Err(err)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                Err("hardware_stop_sink_clear_timeout".to_string())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                self.sink_faulted.store(true, Ordering::SeqCst);
                Err("hardware_stop_sink_channel_disconnected".to_string())
            }
        }
    }

    fn fsoe_bridge(&self) -> Option<Arc<dyn FsoePlcBridge + Send + Sync>> {
        self.primary.fsoe_bridge()
    }

    fn safety_layer(&self) -> Option<&SafetyLayer> {
        self.primary.safety_layer()
    }

    fn requires_custodian_quorum(&self) -> bool {
        self.primary.requires_custodian_quorum()
    }

    fn is_leash_tripped(&self) -> bool {
        self.primary.is_leash_tripped()
    }
}

/// Número fixo de custódios físicos no conjunto de governança de emergência (`3/5`).
pub const PHYSICAL_CUSTODIAN_COUNT: usize = 5;
/// Limiar mínimo de assinaturas distintas válidas para autorização do quórum físico (`3/5`).
pub const PHYSICAL_CUSTODIAN_QUORUM_THRESHOLD: usize = 3;
/// Separador de domínio BLAKE3 para votos criptográficos do quórum físico `3/5`.
pub const PHYSICAL_CUSTODIAN_QUORUM_DOMAIN: &[u8] = b"ARKHE:PHYSICAL_CUSTODIAN_QUORUM:v1\0";
/// Código de erro fail-closed emitido quando `clear_latches` unilateral é tentado sob quórum 3/5.
pub const FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED: &str = "FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED";

/// Identidade e chave pública Ed25519 de um custódio físico autorizado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodianKey {
    pub custodian_id: String,
    pub verifying_key: VerifyingKey,
}

impl CustodianKey {
    /// Cria uma chave de custódio físico validando identificador não vazio.
    pub fn new(
        custodian_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, CustodianQuorumError> {
        let custodian_id = custodian_id.into();
        if custodian_id.trim().is_empty() {
            return Err(CustodianQuorumError::InvalidCustodianSet(
                "identificador de custódio vazio não permitido".into(),
            ));
        }
        Ok(Self {
            custodian_id,
            verifying_key,
        })
    }
}

/// Ações físicas protegidas pelo quórum `3/5` de custódios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CustodianAction {
    /// Comanda desligamento físico imediato (`SafeTorqueOff`) no barramento FSoE Safety PLC.
    EngagePhysicalKill,
    /// Autoriza limpeza supervisionada de latches físicos (`quorum_kill`, `LEASH` e PLC).
    ClearHardwareLatch,
    /// Autoriza renovação ou re-arme de época do beacon `LEASH`.
    RenewLeash,
}

impl CustodianAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EngagePhysicalKill => "ENGAGE_PHYSICAL_KILL",
            Self::ClearHardwareLatch => "CLEAR_HARDWARE_LATCH",
            Self::RenewLeash => "RENEW_LEASH",
        }
    }
}

/// Voto individual assinado em Ed25519 por um dos 5 custódios físicos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianVote {
    pub custodian_id: String,
    pub action: CustodianAction,
    pub epoch: u64,
    pub signature_hex: String,
}

/// Certificado de quórum físico reunindo os votos dos custódios para uma ação e época monotônica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianQuorumCertificate {
    pub action: CustodianAction,
    pub epoch: u64,
    pub reason: String,
    pub votes: Vec<CustodianVote>,
}

/// Recibo determinístico de verificação bem-sucedida de quórum `3/5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumVerificationReceipt {
    pub action: CustodianAction,
    pub epoch: u64,
    pub valid_custodians: Vec<String>,
    pub threshold: usize,
    pub total_custodians: usize,
    pub certificate_digest_hex: String,
}

/// Erros fail-closed na validação do conjunto e dos certificados do quórum físico `3/5`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CustodianQuorumError {
    #[error("conjunto de custódios físicos inválido: {0}")]
    InvalidCustodianSet(String),
    #[error(
        "quórum físico insuficiente: {valid} assinaturas válidas de {required} exigidas (3/5)"
    )]
    InsufficientQuorum { valid: usize, required: usize },
    #[error("regressão ou replay de época do quórum: fornecida {provided}, última aceita {last_accepted}")]
    EpochRegression { provided: u64, last_accepted: u64 },
    #[error("custódio desconhecido no certificado de quórum: {0}")]
    UnknownCustodian(String),
    #[error("voto duplicado do custódio no mesmo certificado: {0}")]
    DuplicateCustodianVote(String),
    #[error(
        "ação incompatível no certificado de quórum: esperada {expected:?}, encontrada {found:?}"
    )]
    ActionMismatch {
        expected: CustodianAction,
        found: CustodianAction,
    },
    #[error("época incompatível no voto do custódio {custodian_id}: esperada {expected}, encontrada {found}")]
    VoteEpochMismatch {
        custodian_id: String,
        expected: u64,
        found: u64,
    },
    #[error("assinatura Ed25519 inválida para o custódio {custodian_id}")]
    InvalidSignature { custodian_id: String },
    #[error("lock interno do quórum físico envenenado (fail-closed)")]
    QuorumLockPoisoned,
}

impl From<CustodianQuorumError> for String {
    fn from(err: CustodianQuorumError) -> Self {
        format!("FAIL_CLOSED_QUORUM_REJECTED:{err}")
    }
}

/// Decodifica estritamente uma assinatura Ed25519 em hexadecimal canônico (F0.1):
/// exige exatamente 128 bytes ASCII `[0-9a-f]` minúsculos, sem espaços ou prefixos.
pub fn decode_strict_ed25519_sig_hex(raw: &str) -> Result<[u8; 64], &'static str> {
    if raw.len() != 128 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(
            "assinatura Ed25519 deve conter exatamente 128 caracteres hexadecimais minúsculos",
        );
    }
    let mut out = [0u8; 64];
    hex::decode_to_slice(raw, &mut out)
        .map_err(|_| "falha ao decodificar assinatura Ed25519 em hexadecimal estrito")?;
    Ok(out)
}

/// Calcula o digest BLAKE3 canônico com separador de domínio para assinatura dos custódios.
pub fn canonical_custodian_vote_digest(
    action: CustodianAction,
    epoch: u64,
    reason: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PHYSICAL_CUSTODIAN_QUORUM_DOMAIN);
    hasher.update(action.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(&epoch.to_le_bytes());
    hasher.update(&(reason.len() as u64).to_le_bytes());
    hasher.update(reason.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Assina um voto de custódio físico com Ed25519 sobre o digest canônico da ação e época.
pub fn sign_custodian_vote(
    custodian_id: impl Into<String>,
    action: CustodianAction,
    epoch: u64,
    reason: &str,
    signing_key: &SigningKey,
) -> CustodianVote {
    let digest = canonical_custodian_vote_digest(action, epoch, reason);
    let sig = signing_key.sign(&digest);
    CustodianVote {
        custodian_id: custodian_id.into(),
        action,
        epoch,
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

/// Verificador fail-closed de quórum físico `3/5` custódios com época estritamente monotônica.
///
/// Opera inteiramente em memória (zero I/O de disco ou rede) para uso seguro próximo ao
/// barramento FSoE Safety PLC.
pub struct PhysicalCustodianQuorum {
    custodians: HashMap<String, VerifyingKey>,
    last_accepted_epoch: Mutex<u64>,
    verified_certificates: AtomicU64,
}

impl std::fmt::Debug for PhysicalCustodianQuorum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let last_epoch = self.last_accepted_epoch.lock().map(|g| *g).ok();
        f.debug_struct("PhysicalCustodianQuorum")
            .field("custodian_count", &self.custodians.len())
            .field("threshold", &PHYSICAL_CUSTODIAN_QUORUM_THRESHOLD)
            .field("last_accepted_epoch", &last_epoch)
            .field(
                "verified_certificates",
                &self.verified_certificates.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl PhysicalCustodianQuorum {
    /// Constrói o quórum físico exigindo exatamente 5 custódios com IDs e chaves públicas distintos.
    pub fn new(custodians: Vec<CustodianKey>) -> Result<Self, CustodianQuorumError> {
        if custodians.len() != PHYSICAL_CUSTODIAN_COUNT {
            return Err(CustodianQuorumError::InvalidCustodianSet(format!(
                "esperados exatamente {PHYSICAL_CUSTODIAN_COUNT} custódios, recebidos {}",
                custodians.len()
            )));
        }
        let mut by_id = HashMap::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
        let mut seen_keys = HashSet::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
        for key in custodians {
            if key.custodian_id.trim().is_empty() {
                return Err(CustodianQuorumError::InvalidCustodianSet(
                    "identificador de custódio vazio não permitido".into(),
                ));
            }
            if !seen_keys.insert(key.verifying_key.to_bytes()) {
                return Err(CustodianQuorumError::InvalidCustodianSet(format!(
                    "chave pública Ed25519 duplicada para o custódio '{}'",
                    key.custodian_id
                )));
            }
            if by_id
                .insert(key.custodian_id.clone(), key.verifying_key)
                .is_some()
            {
                return Err(CustodianQuorumError::InvalidCustodianSet(format!(
                    "identificador de custódio duplicado: '{}'",
                    key.custodian_id
                )));
            }
        }
        Ok(Self {
            custodians: by_id,
            last_accepted_epoch: Mutex::new(0),
            verified_certificates: AtomicU64::new(0),
        })
    }

    /// Retorna a última época monotônica aceita (ou erro fail-closed se o lock foi envenenado).
    pub fn last_accepted_epoch(&self) -> Result<u64, CustodianQuorumError> {
        self.last_accepted_epoch
            .lock()
            .map(|guard| *guard)
            .map_err(|_| CustodianQuorumError::QuorumLockPoisoned)
    }

    /// Total de certificados `3/5` verificados com sucesso.
    pub fn verified_certificates(&self) -> u64 {
        self.verified_certificates.load(Ordering::Acquire)
    }

    fn verify_votes_for_receipt(
        &self,
        cert: &CustodianQuorumCertificate,
        expected_action: CustodianAction,
    ) -> Result<QuorumVerificationReceipt, CustodianQuorumError> {
        let digest = canonical_custodian_vote_digest(cert.action, cert.epoch, &cert.reason);
        let mut seen_custodians = HashSet::with_capacity(cert.votes.len());
        let mut valid_custodians = Vec::with_capacity(cert.votes.len());

        for vote in &cert.votes {
            if !seen_custodians.insert(vote.custodian_id.as_str()) {
                return Err(CustodianQuorumError::DuplicateCustodianVote(
                    vote.custodian_id.clone(),
                ));
            }
            if vote.action != expected_action {
                return Err(CustodianQuorumError::ActionMismatch {
                    expected: expected_action,
                    found: vote.action,
                });
            }
            if vote.epoch != cert.epoch {
                return Err(CustodianQuorumError::VoteEpochMismatch {
                    custodian_id: vote.custodian_id.clone(),
                    expected: cert.epoch,
                    found: vote.epoch,
                });
            }
            let Some(vk) = self.custodians.get(&vote.custodian_id) else {
                return Err(CustodianQuorumError::UnknownCustodian(
                    vote.custodian_id.clone(),
                ));
            };
            let sig_bytes = decode_strict_ed25519_sig_hex(&vote.signature_hex).map_err(|_| {
                CustodianQuorumError::InvalidSignature {
                    custodian_id: vote.custodian_id.clone(),
                }
            })?;
            let sig = Signature::from_bytes(&sig_bytes);
            vk.verify_strict(&digest, &sig).map_err(|_| {
                CustodianQuorumError::InvalidSignature {
                    custodian_id: vote.custodian_id.clone(),
                }
            })?;
            valid_custodians.push(vote.custodian_id.clone());
        }

        if valid_custodians.len() < PHYSICAL_CUSTODIAN_QUORUM_THRESHOLD {
            return Err(CustodianQuorumError::InsufficientQuorum {
                valid: valid_custodians.len(),
                required: PHYSICAL_CUSTODIAN_QUORUM_THRESHOLD,
            });
        }

        valid_custodians.sort();
        Ok(QuorumVerificationReceipt {
            action: cert.action,
            epoch: cert.epoch,
            valid_custodians,
            threshold: PHYSICAL_CUSTODIAN_QUORUM_THRESHOLD,
            total_custodians: PHYSICAL_CUSTODIAN_COUNT,
            certificate_digest_hex: hex::encode(digest),
        })
    }

    /// Valida criptograficamente um certificado `3/5` para `expected_action` e executa `apply`
    /// dentro de uma seção crítica atômica protegida por `last_accepted_epoch`.
    ///
    /// - Se a validação criptográfica, a monotonicidade da época ou `apply` falhar, a época
    ///   **não** é avançada e `verified_certificates` permanece inalterado (fail-closed).
    /// - Se `apply` retornar `Ok(())`, a época é confirmada atomicamente antes da liberação do
    ///   lock, eliminando corridas entre preparação e commit de época.
    ///
    /// Disciplina de ordem de locks: `quorum.last_accepted_epoch` deve sempre preceder
    /// `SafetyPlaneEngine::inner` e drivers FSoE.
    pub fn commit_with<F, E>(
        &self,
        cert: &CustodianQuorumCertificate,
        expected_action: CustodianAction,
        apply: F,
    ) -> Result<QuorumVerificationReceipt, E>
    where
        F: FnOnce(&QuorumVerificationReceipt) -> Result<(), E>,
        E: From<CustodianQuorumError>,
    {
        if cert.action != expected_action {
            return Err(CustodianQuorumError::ActionMismatch {
                expected: expected_action,
                found: cert.action,
            }
            .into());
        }
        let mut epoch_guard = self
            .last_accepted_epoch
            .lock()
            .map_err(|_| CustodianQuorumError::QuorumLockPoisoned)?;
        if cert.epoch == 0 || cert.epoch <= *epoch_guard {
            return Err(CustodianQuorumError::EpochRegression {
                provided: cert.epoch,
                last_accepted: *epoch_guard,
            }
            .into());
        }
        let receipt = self.verify_votes_for_receipt(cert, expected_action)?;
        apply(&receipt)?;
        *epoch_guard = receipt.epoch;
        drop(epoch_guard);
        self.verified_certificates.fetch_add(1, Ordering::AcqRel);
        Ok(receipt)
    }

    /// Valida criptograficamente um certificado `3/5` para `expected_action` e verifica a
    /// monotonicidade da época **sem** commitar `last_accepted_epoch` nem incrementar o contador
    /// de certificados verificados.
    ///
    /// Prefira [`Self::commit_with`] para executar a mutação de estado e o commit de época em
    /// uma única seção crítica atômica.
    #[deprecated(note = "use PhysicalCustodianQuorum::commit_with para commit atômico de época")]
    pub fn prepare_certificate(
        &self,
        cert: &CustodianQuorumCertificate,
        expected_action: CustodianAction,
    ) -> Result<QuorumVerificationReceipt, CustodianQuorumError> {
        if cert.action != expected_action {
            return Err(CustodianQuorumError::ActionMismatch {
                expected: expected_action,
                found: cert.action,
            });
        }
        let last_accepted = self.last_accepted_epoch()?;
        if cert.epoch == 0 || cert.epoch <= last_accepted {
            return Err(CustodianQuorumError::EpochRegression {
                provided: cert.epoch,
                last_accepted,
            });
        }
        self.verify_votes_for_receipt(cert, expected_action)
    }

    /// Confirma atomicamente a época `epoch` previamente validada por [`Self::prepare_certificate`],
    /// rejeitando regressões concorrentes de forma fail-closed.
    ///
    /// Prefira [`Self::commit_with`] para executar a mutação de estado e o commit de época em
    /// uma única seção crítica atômica.
    #[deprecated(note = "use PhysicalCustodianQuorum::commit_with para commit atômico de época")]
    pub fn commit_epoch(&self, epoch: u64) -> Result<(), CustodianQuorumError> {
        let mut epoch_guard = self
            .last_accepted_epoch
            .lock()
            .map_err(|_| CustodianQuorumError::QuorumLockPoisoned)?;
        if epoch == 0 || epoch <= *epoch_guard {
            return Err(CustodianQuorumError::EpochRegression {
                provided: epoch,
                last_accepted: *epoch_guard,
            });
        }
        *epoch_guard = epoch;
        drop(epoch_guard);
        self.verified_certificates.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Verifica estritamente um certificado `3/5` para `expected_action`, avançando a época
    /// monotônica atomicamente somente após todas as assinaturas serem validadas.
    pub fn verify_certificate(
        &self,
        cert: &CustodianQuorumCertificate,
        expected_action: CustodianAction,
    ) -> Result<QuorumVerificationReceipt, CustodianQuorumError> {
        self.commit_with(cert, expected_action, |_| Ok(()))
    }
}

/// Decorator de [`HardwareEStopDriver`] que acopla o quórum físico `3/5` de custódios e o
/// disparo físico por perda/revogação do beacon `LEASH` diretamente acima do barramento FSoE.
///
/// - Qualquer parada (`command_stop`, `command_quorum_kill`, `notify_leash_loss`) permanece
///   sempre habilitada e fail-closed.
/// - `clear_latches()` unilateral é sempre bloqueado com [`FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED`];
///   somente [`Self::clear_latches_with_quorum`] com certificado `3/5` válido e época monotônica
///   autoriza o reset supervisionado.
pub struct QuorumGuardedHardwareEStopDriver {
    inner: Arc<dyn HardwareEStopDriver>,
    quorum: Arc<PhysicalCustodianQuorum>,
    quorum_kill_latched: Arc<AtomicBool>,
    leash_tripped: Arc<AtomicBool>,
}

impl QuorumGuardedHardwareEStopDriver {
    /// Encapsula um driver de hardware existente com governança física `3/5` e latch de `LEASH`.
    pub fn new(inner: Arc<dyn HardwareEStopDriver>, quorum: Arc<PhysicalCustodianQuorum>) -> Self {
        Self {
            inner,
            quorum,
            quorum_kill_latched: Arc::new(AtomicBool::new(false)),
            leash_tripped: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Acesso ao verificador de quórum físico `3/5`.
    pub fn quorum(&self) -> &Arc<PhysicalCustodianQuorum> {
        &self.quorum
    }

    /// Retorna `true` se um kill físico autorizado por quórum `3/5` estiver travado.
    pub fn is_quorum_kill_latched(&self) -> bool {
        self.quorum_kill_latched.load(Ordering::Acquire)
    }

    /// Executa kill físico imediato (`SafeTorqueOff`) mediante certificado válido de `3/5` custódios.
    pub fn command_quorum_kill(
        &self,
        cert: &CustodianQuorumCertificate,
    ) -> Result<QuorumVerificationReceipt, String> {
        let receipt = self
            .quorum
            .verify_certificate(cert, CustodianAction::EngagePhysicalKill)
            .map_err(|e| format!("FAIL_CLOSED_QUORUM_REJECTED:{e}"))?;
        // Trava o latch local antes do comando FSoE para preservar fail-closed mesmo em falha de barramento.
        self.quorum_kill_latched.store(true, Ordering::SeqCst);
        let reason = format!("quorum_3_of_5_kill:epoch={}:{}", receipt.epoch, cert.reason);
        self.inner
            .command_stop(HardwareStopCommand::SafeTorqueOff, &reason)?;
        Ok(receipt)
    }

    /// Dispara imediatamente `SafeTorqueOff` no barramento FSoE ao detectar expiração ou revogação
    /// do beacon `LEASH`, travando o latch físico até reset supervisionado por quórum `3/5`.
    pub fn notify_leash_loss(&self, reason: &str) -> Result<(), String> {
        self.leash_tripped.store(true, Ordering::SeqCst);
        let stop_reason = format!("leash_beacon_loss:{reason}");
        self.inner
            .command_stop(HardwareStopCommand::SafeTorqueOff, &stop_reason)
    }

    /// Limpa latches físicos (incluindo `quorum_kill` e `LEASH`) somente com certificado `3/5`
    /// válido (`ClearHardwareLatch`) e após o driver FSoE subjacente confirmar reset dentro da
    /// seção crítica atômica do quórum.
    pub fn clear_latches_with_quorum(
        &self,
        cert: &CustodianQuorumCertificate,
    ) -> Result<QuorumVerificationReceipt, String> {
        if self.inner.is_hardware_estop_asserted() {
            return Err("hardware_estop_input_still_asserted".into());
        }
        self.quorum
            .commit_with(cert, CustodianAction::ClearHardwareLatch, |_receipt| {
                if self.inner.is_hardware_estop_asserted() {
                    return Err("hardware_estop_input_still_asserted".into());
                }
                self.inner.clear_latches()?;
                self.quorum_kill_latched.store(false, Ordering::SeqCst);
                self.leash_tripped.store(false, Ordering::SeqCst);
                Ok(())
            })
    }
}

impl HardwareEStopDriver for QuorumGuardedHardwareEStopDriver {
    fn command_stop(&self, mode: HardwareStopCommand, reason: &str) -> Result<(), String> {
        self.inner.command_stop(mode, reason)
    }

    fn is_sto_latched(&self) -> bool {
        self.inner.is_sto_latched()
            || self.quorum_kill_latched.load(Ordering::Acquire)
            || self.leash_tripped.load(Ordering::Acquire)
    }

    fn is_quick_stop_latched(&self) -> bool {
        self.inner.is_quick_stop_latched()
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.inner.is_hardware_estop_asserted()
            || self.quorum_kill_latched.load(Ordering::Acquire)
            || self.leash_tripped.load(Ordering::Acquire)
    }

    fn clear_latches(&self) -> Result<(), String> {
        Err(FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED.to_string())
    }

    fn fsoe_bridge(&self) -> Option<Arc<dyn FsoePlcBridge + Send + Sync>> {
        self.inner.fsoe_bridge()
    }

    fn safety_layer(&self) -> Option<&SafetyLayer> {
        self.inner.safety_layer()
    }

    fn requires_custodian_quorum(&self) -> bool {
        true
    }

    fn is_leash_tripped(&self) -> bool {
        self.leash_tripped.load(Ordering::Acquire)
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

    fn sample_custodians() -> (Vec<CustodianKey>, Vec<SigningKey>) {
        let mut keys = Vec::new();
        let mut signers = Vec::new();
        for i in 0..PHYSICAL_CUSTODIAN_COUNT {
            let sk = SigningKey::from_bytes(&[(i as u8) + 0x11; 32]);
            keys.push(
                CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                    .expect("custódio válido"),
            );
            signers.push(sk);
        }
        (keys, signers)
    }

    #[test]
    fn physical_custodian_quorum_enforces_exact_5_custodians_and_3_of_5_threshold() {
        let (keys, signers) = sample_custodians();

        // Conjunto com menos de 5 custódios falha fechado.
        assert!(matches!(
            PhysicalCustodianQuorum::new(keys[..4].to_vec()),
            Err(CustodianQuorumError::InvalidCustodianSet(_))
        ));

        // Chave pública duplicada falha fechado.
        let mut dup_keys = keys.clone();
        dup_keys[4] = CustodianKey::new("custodio-5", signers[0].verifying_key()).unwrap();
        assert!(matches!(
            PhysicalCustodianQuorum::new(dup_keys),
            Err(CustodianQuorumError::InvalidCustodianSet(_))
        ));

        let quorum = PhysicalCustodianQuorum::new(keys).expect("quórum 3/5 válido");

        // 2/5 votos é insuficiente (fail-closed).
        let cert_2 = CustodianQuorumCertificate {
            action: CustodianAction::EngagePhysicalKill,
            epoch: 1,
            reason: "emergencia_fisica".into(),
            votes: vec![
                sign_custodian_vote(
                    "custodio-1",
                    CustodianAction::EngagePhysicalKill,
                    1,
                    "emergencia_fisica",
                    &signers[0],
                ),
                sign_custodian_vote(
                    "custodio-2",
                    CustodianAction::EngagePhysicalKill,
                    1,
                    "emergencia_fisica",
                    &signers[1],
                ),
            ],
        };
        assert_eq!(
            quorum.verify_certificate(&cert_2, CustodianAction::EngagePhysicalKill),
            Err(CustodianQuorumError::InsufficientQuorum {
                valid: 2,
                required: 3,
            })
        );

        // Voto duplicado do mesmo custódio para inflar 2/5 -> 3/5 falha fechado.
        let mut cert_dup = cert_2.clone();
        cert_dup.votes.push(cert_2.votes[0].clone());
        assert_eq!(
            quorum.verify_certificate(&cert_dup, CustodianAction::EngagePhysicalKill),
            Err(CustodianQuorumError::DuplicateCustodianVote(
                "custodio-1".into()
            ))
        );

        // 3/5 assinaturas distintas válidas são aceitas e avançam a época monotônica.
        let mut cert_3 = cert_2;
        cert_3.votes.push(sign_custodian_vote(
            "custodio-4",
            CustodianAction::EngagePhysicalKill,
            1,
            "emergencia_fisica",
            &signers[3],
        ));
        let receipt = quorum
            .verify_certificate(&cert_3, CustodianAction::EngagePhysicalKill)
            .expect("quórum 3/5 válido deve ser aceito");
        assert_eq!(receipt.epoch, 1);
        assert_eq!(
            receipt.valid_custodians,
            vec!["custodio-1", "custodio-2", "custodio-4"]
        );
        assert_eq!(quorum.last_accepted_epoch().unwrap(), 1);

        // Replay da mesma época (1 <= 1) falha fechado.
        assert_eq!(
            quorum.verify_certificate(&cert_3, CustodianAction::EngagePhysicalKill),
            Err(CustodianQuorumError::EpochRegression {
                provided: 1,
                last_accepted: 1,
            })
        );
    }

    #[test]
    fn quorum_guarded_driver_enforces_sto_on_quorum_kill_leash_loss_and_blocks_unilateral_reset() {
        let (keys, signers) = sample_custodians();
        let quorum = Arc::new(PhysicalCustodianQuorum::new(keys).expect("quórum 3/5"));
        let primary = Arc::new(EtherCatHardwareEStopAdapter::new());
        let guarded = QuorumGuardedHardwareEStopDriver::new(primary.clone(), quorum);

        assert!(guarded.requires_custodian_quorum());
        assert!(!guarded.is_sto_latched());
        assert!(!guarded.is_leash_tripped());

        // 1. Perda do beacon LEASH dispara imediatamente STO no barramento FSoE.
        guarded
            .notify_leash_loss("leash_ttl_expired")
            .expect("STO por perda de LEASH deve ser confirmado pelo PLC");
        assert!(guarded.is_leash_tripped());
        assert!(guarded.is_sto_latched());
        assert!(guarded.is_hardware_estop_asserted());
        assert_eq!(primary.sto_invocations(), 1);

        // 2. Reset unilateral sem quórum 3/5 é bloqueado fail-closed.
        let unilateral_err = guarded
            .clear_latches()
            .expect_err("clear_latches unilateral deve falhar fechado");
        assert_eq!(unilateral_err, FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED);
        assert!(guarded.is_sto_latched());

        // 3. Reset com quórum 3/5 válido (época 1) limpa latches físicos e do PLC.
        let reset_cert = CustodianQuorumCertificate {
            action: CustodianAction::ClearHardwareLatch,
            epoch: 1,
            reason: "inspecao_fisica_concluida".into(),
            votes: [0usize, 2, 4]
                .into_iter()
                .map(|idx| {
                    sign_custodian_vote(
                        format!("custodio-{}", idx + 1),
                        CustodianAction::ClearHardwareLatch,
                        1,
                        "inspecao_fisica_concluida",
                        &signers[idx],
                    )
                })
                .collect(),
        };
        let reset_receipt = guarded
            .clear_latches_with_quorum(&reset_cert)
            .expect("reset supervisionado 3/5 deve liberar latches");
        assert_eq!(reset_receipt.epoch, 1);
        assert!(!guarded.is_leash_tripped());
        assert!(!guarded.is_sto_latched());

        // 4. Kill físico autorizado por quórum 3/5 (época 2) dispara STO no PLC.
        let kill_cert = CustodianQuorumCertificate {
            action: CustodianAction::EngagePhysicalKill,
            epoch: 2,
            reason: "contencao_p11_emergencial".into(),
            votes: [1usize, 3, 4]
                .into_iter()
                .map(|idx| {
                    sign_custodian_vote(
                        format!("custodio-{}", idx + 1),
                        CustodianAction::EngagePhysicalKill,
                        2,
                        "contencao_p11_emergencial",
                        &signers[idx],
                    )
                })
                .collect(),
        };
        let kill_receipt = guarded
            .command_quorum_kill(&kill_cert)
            .expect("kill físico 3/5 deve acionar STO");
        assert_eq!(kill_receipt.epoch, 2);
        assert!(guarded.is_quorum_kill_latched());
        assert!(guarded.is_sto_latched());
        assert_eq!(primary.sto_invocations(), 2);
    }
}
