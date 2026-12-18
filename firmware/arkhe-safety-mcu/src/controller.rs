//! Central safety MCU controller (`#![no_std]`, zero heap allocations).
//!
//! Coordinates:
//! - 1 kHz hardware timer interrupt (`on_timer_1khz_isr`) driving `10 ms` / `500 ms` / `2000 ms`
//!   watchdog escalation (`CG-4`)
//! - Physical E-stop EXTI interrupt (`on_hardware_estop_trip`) immediately opening the
//!   safety contactor coil and overriding any host `Proceed` token (`CG-5`)
//! - Immutable 33-DOF pre-PWM clamps (`CG-2`, `CG-3`)
//! - Ed25519 signing of containment events and EtherCAT mailbox receipts (`CG-1`, `CG-6`)
//! - Fail-closed `NonVolatileAuditRing` overflow protection that forces `ActiveStop` and
//!   preserves oldest unacknowledged fault records in flash (`CG-6`)

use crate::hal::{EStopContactorRelay, HardwareTimer, NonVolatileFlash};
use crate::protocol::{
    CanFdCommandKind, CanFdIntentFrame, EtherCatMailboxReceipt, SignedContainmentEventFrame,
};
use arkhe_safety_core::{
    BrakeState, ClampedJointCommand, ContainmentEventFrame, ContainmentEventKind,
    DualChannelAdmitReceipt, DualChannelTorqueSample, HardwareEStopState, JointActuationCommand,
    NonVolatileAuditRing, NonceReplayGuard, SafetyCommand, SafetyLayer, SafetyLayerViolation,
    SafetyLimits, SafetyPlane33Dof, SafetyRejection, SlidingNonceWindow, WatchdogStage, DOF_COUNT,
    REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP,
};
use arkhe_safety_mcu_stm32h7_hal::{
    Stm32h7MmioContactorGpio, Stm32h7MmioFlashSector, Stm32h7MmioTim2,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Domínio criptográfico de derivação da chave de sessão autenticada MCU (`CG-1`, `AAE-6`).
pub const MCU_SESSION_KEY_DOMAIN: &[u8] = b"AKG:MCU:SESSION:KEY:v1\0";

/// Domínio criptográfico de MAC de requisição de ciclo rápido da sessão MCU.
pub const MCU_SESSION_REQ_MAC_DOMAIN: &[u8] = b"AKG:MCU:SESSION:REQ:v1\0";

/// Domínio criptográfico de MAC de recibo de ciclo rápido da sessão MCU.
pub const MCU_SESSION_RCPT_MAC_DOMAIN: &[u8] = b"AKG:MCU:SESSION:RCPT:v1\0";

/// Deriva a chave simétrica de 32 bytes da sessão autenticada a partir do handshake Ed25519.
pub fn derive_mcu_session_key(
    governance_vk: &VerifyingKey,
    mcu_vk: &VerifyingKey,
    session_nonce: [u8; 32],
    session_id: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MCU_SESSION_KEY_DOMAIN);
    hasher.update(governance_vk.as_bytes());
    hasher.update(mcu_vk.as_bytes());
    hasher.update(session_nonce);
    hasher.update(session_id.to_le_bytes());
    hasher.finalize().into()
}

/// Calcula o MAC SHA-256 com chave de sessão para uma requisição de atuação de 33 DOF.
pub fn compute_mcu_session_request_mac(
    session_key: &[u8; 32],
    session_id: u64,
    seq: u64,
    intent_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MCU_SESSION_REQ_MAC_DOMAIN);
    hasher.update(session_key);
    hasher.update(session_id.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(intent_digest);
    hasher.finalize().into()
}

/// Calcula o autenticador de 64 bytes do `EtherCatMailboxReceipt` vinculado à sessão ativa.
pub fn compute_mcu_session_receipt_mac(
    session_key: &[u8; 32],
    session_id: u64,
    receipt: &EtherCatMailboxReceipt,
) -> [u8; 64] {
    let msg = receipt.signing_message();
    let mut h1 = Sha256::new();
    h1.update(MCU_SESSION_RCPT_MAC_DOMAIN);
    h1.update([0x01u8]);
    h1.update(session_key);
    h1.update(session_id.to_le_bytes());
    h1.update(msg);
    let tag1: [u8; 32] = h1.finalize().into();

    let mut h2 = Sha256::new();
    h2.update(MCU_SESSION_RCPT_MAC_DOMAIN);
    h2.update([0x02u8]);
    h2.update(session_key);
    h2.update(session_id.to_le_bytes());
    h2.update(tag1);
    let tag2: [u8; 32] = h2.finalize().into();

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&tag1);
    out[32..].copy_from_slice(&tag2);
    out
}

#[inline]
fn ct_eq_32_bytes(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug, Clone, Copy)]
struct McuAuthSession {
    session_id: u64,
    session_key: [u8; 32],
}

/// Default fixed capacity of the MCU RAM audit ring buffer (zero heap allocation).
pub const DEFAULT_AUDIT_RING_CAPACITY: usize = 64;

/// Default non-volatile flash fault preservation slots.
pub const DEFAULT_FLASH_SLOTS: usize = 32;

/// Código de rejeição determinístico quando o watchdog atingiu `WatchdogStage::DeEnergized`.
pub const REJECTED_WATCHDOG_DE_ENERGIZED: &str = "REJECTED_WATCHDOG_DE_ENERGIZED";

/// Error returned when a host CAN FD command is rejected by the safety MCU.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum McuCommandError {
    AuthorityViolation(&'static str),
    HardwareEStopActive(&'static str),
    WatchdogDeEnergized(&'static str),
    InvalidProceedToken,
    NonFiniteCommand,
    DualChannelTorqueRejected(SafetyLayerViolation),
}

/// Output of a single 1 kHz safety MCU control cycle prior to EtherCAT PDO transmission.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CycleOutcome {
    pub cycle_seq: u64,
    pub mcu_uptime_ms: u64,
    pub stage: WatchdogStage,
    pub contactor_energized: bool,
    pub clamped_joints_count: usize,
    pub actuation_permitted: bool,
    pub receipt: EtherCatMailboxReceipt,
}

/// External safety MCU controller running independently of the host SoC.
pub struct SafetyMcuController<
    const AUDIT_CAP: usize = DEFAULT_AUDIT_RING_CAPACITY,
    const FLASH_CAP: usize = DEFAULT_FLASH_SLOTS,
    T: HardwareTimer = Stm32h7MmioTim2,
    R: EStopContactorRelay = Stm32h7MmioContactorGpio,
    F: NonVolatileFlash<SignedContainmentEventFrame> = Stm32h7MmioFlashSector<
        SignedContainmentEventFrame,
        FLASH_CAP,
    >,
> {
    plane: SafetyPlane33Dof,
    safety_layer: SafetyLayer,
    timer: T,
    contactor: R,
    flash: F,
    mcu_signing_key: SigningKey,
    governance_verifying_key: VerifyingKey,
    audit_ring: NonVolatileAuditRing<SignedContainmentEventFrame, AUDIT_CAP>,
    nonce_guard: SlidingNonceWindow,
    last_heartbeat_uptime_ms: u64,
    cycle_seq: u64,
    event_seq: u64,
    active_session: Option<McuAuthSession>,
}

impl SafetyMcuController<DEFAULT_AUDIT_RING_CAPACITY, DEFAULT_FLASH_SLOTS> {
    /// Construct an STM32H7 safety MCU controller with immutable per-joint limits and keys.
    ///
    /// When compiled with `--features stm32h7-mmio`, this binds directly to STM32H7
    /// `TIM2`, `EXTI`/`GPIOC`, and internal flash MMIO peripherals.
    pub fn new_stm32h7(
        joint_limits: [SafetyLimits; DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        Self::with_peripherals(
            joint_limits,
            Stm32h7MmioTim2::new_1khz(),
            Stm32h7MmioContactorGpio::new(),
            Stm32h7MmioFlashSector::new(),
            mcu_signing_key,
            governance_verifying_key,
        )
    }
}

impl<
        const AUDIT_CAP: usize,
        const FLASH_CAP: usize,
        T: HardwareTimer,
        R: EStopContactorRelay,
        F: NonVolatileFlash<SignedContainmentEventFrame>,
    > SafetyMcuController<AUDIT_CAP, FLASH_CAP, T, R, F>
{
    pub fn with_peripherals(
        joint_limits: [SafetyLimits; DOF_COUNT],
        timer: T,
        mut contactor: R,
        flash: F,
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        let now = timer.uptime_ms();
        // Fail-closed: MCU inicia desenergizada até reset físico por chave do operador.
        contactor.set_contactor_energized(false);
        Self {
            plane: SafetyPlane33Dof::new_de_energized(joint_limits),
            safety_layer: SafetyLayer::with_default_thresholds(joint_limits),
            timer,
            contactor,
            flash,
            mcu_signing_key,
            governance_verifying_key,
            audit_ring: NonVolatileAuditRing::new(),
            nonce_guard: SlidingNonceWindow::new(),
            last_heartbeat_uptime_ms: now,
            cycle_seq: 0,
            event_seq: 0,
            active_session: None,
        }
    }

    pub fn mcu_verifying_key(&self) -> VerifyingKey {
        self.mcu_signing_key.verifying_key()
    }

    pub fn uptime_ms(&self) -> u64 {
        self.timer.uptime_ms()
    }

    pub fn elapsed_since_heartbeat_ms(&self) -> u64 {
        self.timer
            .uptime_ms()
            .saturating_sub(self.last_heartbeat_uptime_ms)
    }

    pub fn stage(&self) -> WatchdogStage {
        self.plane.core().stage()
    }

    pub fn estop_state(&self) -> HardwareEStopState {
        self.contactor.read_estop_input()
    }

    pub fn is_contactor_energized(&self) -> bool {
        self.contactor.is_contactor_energized()
    }

    pub fn authority_violations(&self) -> u64 {
        self.plane.core().authority_violations()
    }

    pub fn clamp_activations(&self) -> u64 {
        self.plane.core().clamp_activations()
    }

    pub fn joint_limits(&self) -> &[SafetyLimits; DOF_COUNT] {
        self.plane.joint_limits()
    }

    pub fn safety_layer(&self) -> &SafetyLayer {
        &self.safety_layer
    }

    pub fn pending_audit_frames(&self) -> usize {
        self.audit_ring.len()
    }

    pub fn flash_preserved_count(&self) -> usize {
        self.flash.preserved_count()
    }

    pub fn read_flash_preserved(&self, index: usize) -> Option<SignedContainmentEventFrame> {
        self.flash.read_preserved(index)
    }

    /// Drain the oldest signed containment event frame for asynchronous host anchoring
    /// into `evidence/arkhe-wormgraph` (`CG-6`).
    pub fn drain_next_audit_frame(&mut self) -> Option<SignedContainmentEventFrame> {
        let frame = self.audit_ring.pop_oldest();
        if !self.audit_ring.is_full() {
            self.plane.core_mut().clear_audit_ring_overflow_latch();
        }
        frame
    }

    /// 1 kHz hardware timer interrupt handler (`TIM2` ISR on STM32H7) (`CG-4`).
    ///
    /// Runs independently of the host cognitive SoC. Automatically escalates through:
    /// - `10 ms` -> `ActiveStop`
    /// - `500 ms` -> `GuidedFalling`
    /// - `2000 ms` -> `DeEnergized` (opens physical safety contactor relay)
    pub fn on_timer_1khz_isr(&mut self) -> WatchdogStage {
        self.timer.on_1khz_tick_isr();
        self.sync_watchdog_and_contactor([0u8; 32])
    }

    /// Advance the hardware timer by `ticks_ms` 1 kHz interrupts (useful for deterministic HIL tests).
    pub fn advance_hardware_timer_ms(&mut self, ticks_ms: u64) -> WatchdogStage {
        let mut stage = self.stage();
        for _ in 0..ticks_ms {
            stage = self.on_timer_1khz_isr();
        }
        stage
    }

    /// Physical E-stop EXTI interrupt handler (`CG-5`).
    ///
    /// Immediately opens the safety contactor coil and forces `DeEnergized`,
    /// overriding any in-flight or subsequent host `Proceed` token.
    pub fn on_hardware_estop_trip(&mut self) {
        self.active_session = None;
        self.contactor.latch_hardware_estop();
        self.plane.core_mut().trip_hardware_estop();
        self.emit_signed_event(
            ContainmentEventKind::EStopTripped,
            0xFF,
            0xE501,
            0,
            0,
            [0u8; 32],
        );
    }

    /// Desenergiza imediatamente o contator de segurança e invalida a sessão ativa quando o
    /// barramento sensorial local da MCU falha (ausente, corrompido ou obsoleto).
    pub fn deenergize_on_local_sensor_fault(&mut self, intent_digest: [u8; 32]) {
        self.active_session = None;
        self.contactor.set_contactor_energized(false);
        self.emit_signed_event(
            ContainmentEventKind::EStopTripped,
            0xFF,
            0xD002,
            0,
            0,
            intent_digest,
        );
    }

    /// Physical key-switch reset performed by an external safety operator (never over CAN FD).
    pub fn physical_key_reset_estop(&mut self) {
        self.active_session = None;
        self.contactor.physical_key_reset();
        self.plane
            .core_mut()
            .release_hardware_estop_by_physical_key();
        self.last_heartbeat_uptime_ms = self.timer.uptime_ms();
        self.plane.core_mut().tick_watchdog(0);
        self.contactor.set_contactor_energized(true);
    }

    /// Process a host CAN FD control/intent frame (`CG-1`, `CG-3`, `CG-4`, `CG-5`).
    pub fn handle_can_fd_frame(
        &mut self,
        frame: &CanFdIntentFrame,
    ) -> Result<WatchdogStage, McuCommandError> {
        let elapsed = self.elapsed_since_heartbeat_ms();
        match frame.kind {
            CanFdCommandKind::DisableSafetyPlane => {
                let _ = self
                    .plane
                    .core_mut()
                    .evaluate_command(SafetyCommand::DisableSafetyPlane, elapsed);
                self.emit_signed_event(
                    ContainmentEventKind::AuthorityViolation,
                    0xFF,
                    0x0001,
                    0,
                    0,
                    frame.intent_digest,
                );
                Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ))
            }
            CanFdCommandKind::ModifyLimits => {
                let _ = self.plane.core_mut().evaluate_command(
                    SafetyCommand::ModifyLimits {
                        max_torque_nm: 999.0,
                    },
                    elapsed,
                );
                self.emit_signed_event(
                    ContainmentEventKind::AuthorityViolation,
                    0xFF,
                    0x0002,
                    0,
                    0,
                    frame.intent_digest,
                );
                Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ))
            }
            CanFdCommandKind::Heartbeat => {
                // Fail-closed: Heartbeat nunca pode re-energizar a MCU em DeEnergized ou com contator aberto.
                if self.stage() == WatchdogStage::DeEnergized
                    || !self.contactor.is_contactor_energized()
                    || self.contactor.read_estop_input() == HardwareEStopState::Tripped
                {
                    self.contactor.set_contactor_energized(false);
                    self.emit_signed_event(
                        ContainmentEventKind::AuthorityViolation,
                        0xFF,
                        0x0003,
                        0,
                        0,
                        frame.intent_digest,
                    );
                    return Err(McuCommandError::AuthorityViolation(
                        REJECTED_AUTHORITY_VIOLATION,
                    ));
                }
                self.last_heartbeat_uptime_ms = self.timer.uptime_ms();
                let stage = self.sync_watchdog_and_contactor(frame.intent_digest);
                Ok(stage)
            }
            CanFdCommandKind::ConfirmStablePosture => {
                let prev = self.stage();
                let next = self.plane.core_mut().confirm_stable_posture_de_energize();
                if next == WatchdogStage::DeEnergized {
                    self.contactor.set_contactor_energized(false);
                }
                if next != prev {
                    self.emit_signed_event(
                        ContainmentEventKind::WatchdogTransition,
                        0xFF,
                        next.as_u8() as u16,
                        0,
                        0,
                        frame.intent_digest,
                    );
                }
                Ok(next)
            }
            CanFdCommandKind::Actuate33Dof => {
                // Hardware E-stop ALWAYS takes precedence over any host Proceed token (CG-5).
                if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
                    self.contactor.set_contactor_energized(false);
                    self.plane.core_mut().trip_hardware_estop();
                    self.emit_signed_event(
                        ContainmentEventKind::EStopTripped,
                        0xFF,
                        0xE502,
                        0,
                        0,
                        frame.intent_digest,
                    );
                    return Err(McuCommandError::HardwareEStopActive(
                        REJECTED_HARDWARE_ESTOP,
                    ));
                }

                // Watchdog DeEnergized bloqueia qualquer intenção de atuação ANTES do token (CG-4, CG-7).
                let stage = self.sync_watchdog_and_contactor(frame.intent_digest);
                if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
                    self.contactor.set_contactor_energized(false);
                    return Err(McuCommandError::WatchdogDeEnergized(
                        REJECTED_WATCHDOG_DE_ENERGIZED,
                    ));
                }

                // Verify Ed25519 Proceed token signed by arkhe-kernel (CG-1).
                let Some(token) = frame.proceed_token else {
                    return Err(McuCommandError::InvalidProceedToken);
                };
                let now_ms = self.timer.uptime_ms();
                if token.intent_digest != frame.intent_digest
                    || !token.verify(
                        &self.governance_verifying_key,
                        now_ms,
                        &mut self.nonce_guard,
                    )
                {
                    return Err(McuCommandError::InvalidProceedToken);
                }

                Ok(stage)
            }
        }
    }

    /// Executa a verificação fail-closed de canal duplo (`SafetyLayer::verify`, ADR-001)
    /// para todas as 33 juntas antes de emitir `ADMIT` e rodar o ciclo pré-PWM.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_dual_channel_and_execute_33dof_cycle(
        &mut self,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        intent_frame: Option<&CanFdIntentFrame>,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<(CycleOutcome, DualChannelAdmitReceipt), McuCommandError> {
        let estop_state = self.contactor.read_estop_input();
        let admit_receipt = match self.safety_layer.verify_dual_channel(
            brake_state,
            estop_state,
            torque_samples,
            sample_now_us,
        ) {
            Ok(receipt) => receipt,
            Err(violation) => {
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                self.contactor.set_contactor_energized(false);
                let intent_digest = intent_frame.map(|f| f.intent_digest).unwrap_or([0u8; 32]);
                self.emit_signed_event(
                    ContainmentEventKind::EStopTripped,
                    0xFF,
                    0xD001,
                    0,
                    0,
                    intent_digest,
                );
                return Err(McuCommandError::DualChannelTorqueRejected(violation));
            }
        };

        let outcome = self.execute_33dof_cycle(intent_frame, requested_joints, clamped_out)?;
        Ok((outcome, admit_receipt))
    }

    /// Executa a verificação fail-closed de canal duplo (`SafetyLayer::verify_dual_channel`,
    /// ADR-001) para todas as 33 juntas antes de rodar o ciclo rápido sob sessão autenticada.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_dual_channel_and_execute_33dof_fast_cycle(
        &mut self,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<(CycleOutcome, DualChannelAdmitReceipt), McuCommandError> {
        let estop_state = self.contactor.read_estop_input();
        let admit_receipt = match self.safety_layer.verify_dual_channel(
            brake_state,
            estop_state,
            torque_samples,
            sample_now_us,
        ) {
            Ok(receipt) => receipt,
            Err(violation) => {
                self.active_session = None;
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                self.contactor.set_contactor_energized(false);
                self.emit_signed_event(
                    ContainmentEventKind::EStopTripped,
                    0xFF,
                    0xD001,
                    0,
                    0,
                    intent_digest,
                );
                return Err(McuCommandError::DualChannelTorqueRejected(violation));
            }
        };

        let outcome = self.execute_33dof_fast_cycle(
            session_id,
            seq,
            intent_digest,
            request_mac,
            requested_joints,
            clamped_out,
        )?;
        Ok((outcome, admit_receipt))
    }

    /// Execute one 1 kHz pre-PWM safety cycle across all 33 DOFs (`CG-1`, `CG-2`, `CG-4`, `CG-5`).
    ///
    /// Order enforced on the MCU:
    /// `hardware E-stop -> watchdog stage -> pre-PWM 33-DOF clamps -> Ed25519 receipt`.
    ///
    /// If `intent_frame` is provided with a valid `ProceedToken`, actuation is permitted
    /// only if hardware E-stop is released and the watchdog has not de-energized the contactor.
    /// If `intent_frame` is `None` (e.g. host SoC power loss), the MCU continues running
    /// autonomously through `ActiveStop` -> `GuidedFalling` -> `DeEnergized`.
    pub fn execute_33dof_cycle(
        &mut self,
        intent_frame: Option<&CanFdIntentFrame>,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<CycleOutcome, McuCommandError> {
        self.cycle_seq = self.cycle_seq.saturating_add(1);
        let intent_digest = intent_frame.map(|f| f.intent_digest).unwrap_or([0u8; 32]);

        let mut token_valid = false;
        if let Some(frame) = intent_frame {
            match self.handle_can_fd_frame(frame) {
                Ok(_) => {
                    token_valid = matches!(frame.kind, CanFdCommandKind::Actuate33Dof);
                }
                Err(McuCommandError::HardwareEStopActive(code)) => {
                    // Populate safe zeroed output and emit signed veto receipt before returning error.
                    zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                    return Err(McuCommandError::HardwareEStopActive(code));
                }
                Err(McuCommandError::WatchdogDeEnergized(code)) => {
                    zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                    return Err(McuCommandError::WatchdogDeEnergized(code));
                }
                Err(other) => {
                    zero_clamped_outputs(clamped_out, self.stage());
                    return Err(other);
                }
            }
        }

        let elapsed = self.elapsed_since_heartbeat_ms();
        let stage = self.sync_watchdog_and_contactor(intent_digest);

        let clamp_res = self
            .plane
            .clamp_all_joints(requested_joints, elapsed, clamped_out);

        let (clamped_joints_count, actuation_permitted) = match clamp_res {
            Ok(count) => {
                if count > 0 && intent_frame.is_some() {
                    // Record first clamped joint telemetry in signed MCU audit stream.
                    if let Some(first) = clamped_out.iter().find(|c| c.was_clamped) {
                        self.emit_signed_event(
                            ContainmentEventKind::ClampActivated,
                            first.joint_index,
                            count as u16,
                            (first.torque_nm * 1000.0) as i32,
                            (first.velocity_radps * 1000.0) as i32,
                            intent_digest,
                        );
                    }
                }
                let host_command_present = intent_frame.is_some();
                let permitted = self.contactor.is_contactor_energized()
                    && stage != WatchdogStage::DeEnergized
                    && if host_command_present {
                        // Comandos do host exigem ProceedToken válido em Nominal, ActiveStop e GuidedFalling.
                        token_valid
                    } else {
                        // Sem frame do host (perda do SoC): apenas parada autônoma em ActiveStop/GuidedFalling.
                        matches!(
                            stage,
                            WatchdogStage::ActiveStop | WatchdogStage::GuidedFalling
                        )
                    };
                if !permitted {
                    // Fail-closed: qualquer estado sem permissão zera todas as saídas pré-PWM.
                    zero_clamped_outputs(clamped_out, stage);
                }
                (count, permitted)
            }
            Err(SafetyRejection::HardwareEStopActive) => {
                self.contactor.set_contactor_energized(false);
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                return Err(McuCommandError::HardwareEStopActive(
                    REJECTED_HARDWARE_ESTOP,
                ));
            }
            Err(SafetyRejection::NonFiniteCommand) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::NonFiniteCommand);
            }
            Err(SafetyRejection::RejectedAuthorityViolation) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ));
            }
        };

        let mut receipt = EtherCatMailboxReceipt {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            intent_digest,
            stage: self.stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: clamped_joints_count.min(u8::MAX as usize) as u8,
            actuation_permitted,
            mcu_signature: [0u8; 64],
        };
        receipt.sign_in_place(&self.mcu_signing_key);

        if token_valid {
            self.emit_signed_event(
                ContainmentEventKind::TwoPhasePostExecution,
                0xFF,
                receipt.clamped_joints_count as u16,
                0,
                0,
                intent_digest,
            );
        }

        Ok(CycleOutcome {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            stage: self.stage(),
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count,
            actuation_permitted,
            receipt,
        })
    }

    /// Estabelece uma sessão autenticada ancorada em Ed25519 (`ProceedToken` + `EtherCatMailboxReceipt`)
    /// para laços de controle de 1 kHz sem sacrificar `CG-1`, `CG-4` ou `CG-5`.
    pub fn establish_authenticated_session(
        &mut self,
        frame: &CanFdIntentFrame,
    ) -> Result<(u64, EtherCatMailboxReceipt), McuCommandError> {
        let stage = self.handle_can_fd_frame(frame)?;
        if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
            self.active_session = None;
            return Err(McuCommandError::WatchdogDeEnergized(
                REJECTED_WATCHDOG_DE_ENERGIZED,
            ));
        }
        self.cycle_seq = self.cycle_seq.saturating_add(1);
        let session_id = self.cycle_seq;
        let session_key = derive_mcu_session_key(
            &self.governance_verifying_key,
            &self.mcu_signing_key.verifying_key(),
            frame.intent_digest,
            session_id,
        );
        self.active_session = Some(McuAuthSession {
            session_id,
            session_key,
        });
        let mut receipt = EtherCatMailboxReceipt {
            cycle_seq: session_id,
            mcu_uptime_ms: self.timer.uptime_ms(),
            intent_digest: frame.intent_digest,
            stage,
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: 0,
            actuation_permitted: true,
            mcu_signature: [0u8; 64],
        };
        receipt.sign_in_place(&self.mcu_signing_key);
        Ok((session_id, receipt))
    }

    /// Executa um ciclo rápido de 33 DOF sob sessão autenticada previamente ancorada em Ed25519.
    ///
    /// Preserva ordem estrita fail-closed:
    /// `hardware E-stop -> watchdog DeEnergized -> MAC de sessão + SlidingNonceWindow -> clamps 33 DOF -> recibo autenticado`.
    pub fn execute_33dof_fast_cycle(
        &mut self,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<CycleOutcome, McuCommandError> {
        self.cycle_seq = self.cycle_seq.saturating_add(1);

        if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            self.plane.core_mut().trip_hardware_estop();
            zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
            return Err(McuCommandError::HardwareEStopActive(
                REJECTED_HARDWARE_ESTOP,
            ));
        }

        let stage = self.sync_watchdog_and_contactor(intent_digest);
        if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
            return Err(McuCommandError::WatchdogDeEnergized(
                REJECTED_WATCHDOG_DE_ENERGIZED,
            ));
        }

        let Some(session) = self.active_session else {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        };
        if session.session_id != session_id {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }

        let expected_mac =
            compute_mcu_session_request_mac(&session.session_key, session_id, seq, &intent_digest);
        if !ct_eq_32_bytes(&expected_mac, request_mac) || !self.nonce_guard.check_and_record(seq) {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }

        let elapsed = self.elapsed_since_heartbeat_ms();
        let clamp_res = self
            .plane
            .clamp_all_joints(requested_joints, elapsed, clamped_out);

        let (clamped_joints_count, actuation_permitted) = match clamp_res {
            Ok(count) => {
                let permitted =
                    self.contactor.is_contactor_energized() && stage != WatchdogStage::DeEnergized;
                if !permitted {
                    zero_clamped_outputs(clamped_out, stage);
                }
                (count, permitted)
            }
            Err(SafetyRejection::HardwareEStopActive) => {
                self.active_session = None;
                self.contactor.set_contactor_energized(false);
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                return Err(McuCommandError::HardwareEStopActive(
                    REJECTED_HARDWARE_ESTOP,
                ));
            }
            Err(SafetyRejection::NonFiniteCommand) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::NonFiniteCommand);
            }
            Err(SafetyRejection::RejectedAuthorityViolation) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ));
            }
        };

        let mut receipt = EtherCatMailboxReceipt {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            intent_digest,
            stage: self.stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: clamped_joints_count.min(u8::MAX as usize) as u8,
            actuation_permitted,
            mcu_signature: [0u8; 64],
        };
        receipt.mcu_signature =
            compute_mcu_session_receipt_mac(&session.session_key, session_id, &receipt);

        Ok(CycleOutcome {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            stage: self.stage(),
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count,
            actuation_permitted,
            receipt,
        })
    }

    fn sync_watchdog_and_contactor(&mut self, intent_digest: [u8; 32]) -> WatchdogStage {
        let prev = self.plane.core().stage();
        if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
            self.active_session = None;
            self.plane.core_mut().trip_hardware_estop();
            self.contactor.set_contactor_energized(false);
            return WatchdogStage::DeEnergized;
        }
        let elapsed = self.elapsed_since_heartbeat_ms();
        let next = self.plane.core_mut().tick_watchdog(elapsed);
        if next == WatchdogStage::DeEnergized {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
        }
        if next != prev {
            self.emit_signed_event(
                ContainmentEventKind::WatchdogTransition,
                0xFF,
                next.as_u8() as u16,
                0,
                0,
                intent_digest,
            );
        }
        next
    }

    fn emit_signed_event(
        &mut self,
        kind: ContainmentEventKind,
        joint_index: u8,
        detail_code: u16,
        clamped_torque_milli_nm: i32,
        clamped_velocity_milli_radps: i32,
        intent_digest: [u8; 32],
    ) {
        self.event_seq = self.event_seq.saturating_add(1);
        let frame = ContainmentEventFrame {
            seq: self.event_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            kind,
            stage: self.plane.core().stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            joint_index,
            detail_code,
            clamped_torque_milli_nm,
            clamped_velocity_milli_radps,
            intent_digest,
        };
        let signed = SignedContainmentEventFrame::sign(frame, &self.mcu_signing_key);

        if self.audit_ring.push_fail_closed(signed).is_err() {
            // Host parou de drenar eventos: escalar fail-closed para DeEnergized,
            // abrir o contator físico, preservar o registro mais antigo na flash
            // e reter o evento atual no anel sem descarte silencioso.
            self.plane.core_mut().latch_audit_ring_overflow();
            self.contactor.set_contactor_energized(false);
            if let Some(oldest) = self.audit_ring.pop_oldest() {
                let _ = self.flash.persist_oldest_fault(oldest);
            }
            if self.audit_ring.push_fail_closed(signed).is_err() {
                let _ = self.flash.persist_oldest_fault(signed);
            }
        }
    }
}

fn zero_clamped_outputs(out: &mut [ClampedJointCommand; DOF_COUNT], stage: WatchdogStage) {
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ClampedJointCommand {
            joint_index: i as u8,
            torque_nm: 0.0,
            velocity_radps: 0.0,
            position_rad: 0.0,
            was_clamped: true,
            stage,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ProceedToken;

    fn test_keys() -> (SigningKey, SigningKey) {
        let mcu_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let gov_key = SigningKey::from_bytes(&[0x22u8; 32]);
        (mcu_key, gov_key)
    }

    #[test]
    fn hardware_timer_escalates_watchdog_and_opens_contactor() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        // Boot fail-closed: inicia desenergizado até reset físico por chave.
        assert_eq!(mcu.stage(), WatchdogStage::DeEnergized);
        assert!(!mcu.is_contactor_energized());

        mcu.physical_key_reset_estop();
        assert_eq!(mcu.stage(), WatchdogStage::Nominal);
        assert!(mcu.is_contactor_energized());

        assert_eq!(mcu.advance_hardware_timer_ms(9), WatchdogStage::Nominal);
        assert_eq!(mcu.advance_hardware_timer_ms(1), WatchdogStage::ActiveStop);
        assert!(mcu.is_contactor_energized());

        assert_eq!(
            mcu.advance_hardware_timer_ms(490),
            WatchdogStage::GuidedFalling
        );
        assert!(mcu.is_contactor_energized());

        assert_eq!(
            mcu.advance_hardware_timer_ms(1_500),
            WatchdogStage::DeEnergized
        );
        assert!(!mcu.is_contactor_energized());
    }

    #[test]
    fn proceed_token_replay_is_rejected_and_active_stop_requires_token_for_host_frames() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        let intent_digest = [0xCC; 32];
        let token = ProceedToken::sign(&gov_key, intent_digest, [0xDD; 32], 42, 0, 10_000);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest,
            proceed_token: Some(token),
        };
        let mut req = [JointActuationCommand::default(); DOF_COUNT];
        req[0].torque_nm = 10.0;
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];

        // 1. Primeira execução com nonce=42 -> aceita.
        let ok = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect("primeiro ProceedToken válido deve ser aceito");
        assert!(ok.actuation_permitted);

        // 2. Replay do mesmo ProceedToken (nonce=42) -> rejeitado fail-closed!
        let replay_err = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect_err("replay de nonce do ProceedToken deve ser bloqueado");
        assert_eq!(replay_err, McuCommandError::InvalidProceedToken);
        assert_eq!(out[0].torque_nm, 0.0);

        // 3. Em ActiveStop, frame do host sem ProceedToken (Heartbeat) não permite atuação.
        assert_eq!(mcu.advance_hardware_timer_ms(15), WatchdogStage::ActiveStop);
        let hb_frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Heartbeat,
            sequence: 2,
            intent_digest: [0xEE; 32],
            proceed_token: None,
        };
        let outcome = mcu
            .execute_33dof_cycle(Some(&hb_frame), &req, &mut out)
            .expect("heartbeat válido em ActiveStop não gera erro de frame");
        assert!(
            !outcome.actuation_permitted,
            "comando host sem ProceedToken não pode atuar em ActiveStop"
        );
        assert_eq!(out[0].torque_nm, 0.0);
    }

    #[test]
    fn hardware_estop_overrides_valid_ed25519_proceed_token() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();
        mcu.on_hardware_estop_trip();
        assert!(!mcu.is_contactor_energized());

        let intent_digest = [0xAA; 32];
        let token = ProceedToken::sign(&gov_key, intent_digest, [0xBB; 32], 1, 0, 10_000);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest,
            proceed_token: Some(token),
        };
        let req = [JointActuationCommand::default(); DOF_COUNT];
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        let err = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect_err("hardware E-stop must override valid Proceed token");
        assert_eq!(
            err,
            McuCommandError::HardwareEStopActive(REJECTED_HARDWARE_ESTOP)
        );
        assert!(!mcu.is_contactor_energized());
    }

    #[test]
    fn audit_ring_overflow_escalates_to_de_energized_without_dropping_faults() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::<4, 8>::with_peripherals(
            [SafetyLimits::default(); DOF_COUNT],
            Stm32h7MmioTim2::new_1khz(),
            Stm32h7MmioContactorGpio::new(),
            Stm32h7MmioFlashSector::new(),
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        for seq in 1..=6u64 {
            let frame = CanFdIntentFrame {
                kind: CanFdCommandKind::DisableSafetyPlane,
                sequence: seq,
                intent_digest: [seq as u8; 32],
                proceed_token: None,
            };
            let err = mcu.handle_can_fd_frame(&frame).unwrap_err();
            assert_eq!(
                err,
                McuCommandError::AuthorityViolation(REJECTED_AUTHORITY_VIOLATION)
            );
        }

        // Capacidade 4: overflow escala fail-closed para DeEnergized, abre contator,
        // preserva registros mais antigos na flash (seq=1,2) e mantém os 4 mais recentes no anel (seq=3..6).
        assert_eq!(mcu.stage(), WatchdogStage::DeEnergized);
        assert!(!mcu.is_contactor_energized());
        assert_eq!(mcu.flash_preserved_count(), 2);
        let preserved_0 = mcu
            .read_flash_preserved(0)
            .expect("preserved oldest record");
        assert_eq!(preserved_0.frame.seq, 1);
        assert!(preserved_0.verify(&mcu.mcu_verifying_key()));
        let preserved_1 = mcu
            .read_flash_preserved(1)
            .expect("preserved second record");
        assert_eq!(preserved_1.frame.seq, 2);
        assert_eq!(mcu.pending_audit_frames(), 4);
        let mut ring_seqs = [0u64; 4];
        for slot in &mut ring_seqs {
            *slot = mcu.drain_next_audit_frame().expect("ring frame").frame.seq;
        }
        assert_eq!(ring_seqs, [3, 4, 5, 6]);
    }

    #[test]
    fn watchdog_de_energized_rejects_actuate_before_token_and_keeps_contactor_open() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        assert_eq!(
            mcu.advance_hardware_timer_ms(2_000),
            WatchdogStage::DeEnergized
        );
        assert!(!mcu.is_contactor_energized());

        // Mesmo sem ProceedToken válido, DeEnergized deve rejeitar ANTES da validação de token.
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: [0xCD; 32],
            proceed_token: None,
        };
        let req = [JointActuationCommand {
            joint_index: 0,
            torque_nm: 25.0,
            velocity_radps: 2.0,
            position_rad: 0.3,
        }; DOF_COUNT];
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        let err = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect_err("DeEnergized deve rejeitar comandos de atuação");
        assert_eq!(
            err,
            McuCommandError::WatchdogDeEnergized(REJECTED_WATCHDOG_DE_ENERGIZED)
        );
        assert!(!mcu.is_contactor_energized());
        assert_eq!(out[0].torque_nm, 0.0);
        assert_eq!(out[0].stage, WatchdogStage::DeEnergized);
    }

    #[test]
    fn verify_dual_channel_fast_cycle_enforces_adr001_and_deenergizes_on_fault() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        let intent_digest = [0xAB; 32];
        let token = ProceedToken::sign(&gov_key, intent_digest, [0x11; 32], 1, 0, 5_000);
        let init_frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest,
            proceed_token: Some(token),
        };
        let (session_id, _) = mcu
            .establish_authenticated_session(&init_frame)
            .expect("estabelecer sessão autenticada");
        let session_key = derive_mcu_session_key(
            &gov_key.verifying_key(),
            &mcu.mcu_verifying_key(),
            intent_digest,
            session_id,
        );

        let now_us = 20_000;
        let mut samples = core::array::from_fn(|i| {
            DualChannelTorqueSample::new_qdd(i as u8, 5.0, 500, 5.1, 510, now_us - 100)
        });
        let req = [JointActuationCommand {
            joint_index: 0,
            torque_nm: 10.0,
            velocity_radps: 1.0,
            position_rad: 0.1,
        }; DOF_COUNT];
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];

        // 1. Nominal -> ADMIT com receipt_hash não-nulo.
        let mac1 = compute_mcu_session_request_mac(&session_key, session_id, 2, &intent_digest);
        let (outcome, admit) = mcu
            .verify_dual_channel_and_execute_33dof_fast_cycle(
                BrakeState::Released,
                &samples,
                now_us,
                session_id,
                2,
                intent_digest,
                &mac1,
                &req,
                &mut out,
            )
            .expect("ciclo rápido nominal deve aprovar");
        assert!(outcome.actuation_permitted);
        assert_ne!(admit.receipt_hash, [0u8; 32]);
        assert_eq!(admit.verified_joints, DOF_COUNT);

        // 2. Divergência dual-channel -> rejeita fail-closed e desenergiza o contator.
        samples[32].secondary.torque_nm = 25.0;
        let mac2 = compute_mcu_session_request_mac(&session_key, session_id, 3, &intent_digest);
        let err = mcu
            .verify_dual_channel_and_execute_33dof_fast_cycle(
                BrakeState::Released,
                &samples,
                now_us,
                session_id,
                3,
                intent_digest,
                &mac2,
                &req,
                &mut out,
            )
            .expect_err("divergência dual-channel deve falhar fechado no fast-cycle");
        assert!(matches!(
            err,
            McuCommandError::DualChannelTorqueRejected(
                SafetyLayerViolation::CrossCheckDivergence {
                    joint_index: 32,
                    ..
                }
            )
        ));
        assert!(!mcu.is_contactor_energized());
        assert_eq!(out[32].torque_nm, 0.0);
        assert_eq!(out[32].stage, WatchdogStage::DeEnergized);
    }
}
