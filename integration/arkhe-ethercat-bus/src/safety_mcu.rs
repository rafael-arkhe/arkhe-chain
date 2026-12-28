//! Hardware-level integration wiring the external `#![no_std]` safety MCU
//! (`arkhe-safety-mcu`) directly ahead of the 33-DOF redundant EtherCAT ring
//! (`EtherCatMaster<T>`) and physical E-stop contactor circuit (`CG-2`, `CG-4`, `CG-5`).
//!
//! Enforces the canonical ordering `safety -> token -> execution`:
//! 1. Hardware timer ISR drives `10 ms` (`ActiveStop`), `500 ms` (`GuidedFalling`),
//!    and `2000 ms` (`DeEnergized`) watchdog escalation independently of the host SoC.
//! 2. Physical E-stop EXTI trips immediately cut actuator release and open the safety
//!    contactor coil even if a valid Ed25519 `Proceed` token is presented.
//! 3. All 33 joint commands pass through MCU pre-PWM clamps before `RxPdo` frames are
//!    transmitted over the redundant EtherCAT ring.

use crate::actuators::{ActuatorMap, JointCommand, DOF_COUNT};
use crate::barrier::SafeStopMode;
use crate::ipc::AuthorizedStepRequest;
use crate::master::{EtherCatMaster, MasterError};
use crate::ring::{RedundantRingTransport, RingCycleReport};
use arkhe_safety_core::{
    BrakeState, ClampedJointCommand, DualChannelAdmitReceipt, DualChannelTorqueSample,
    HardwareEStopState, JointActuationCommand, SafetyLimits, WatchdogStage,
};
use arkhe_safety_mcu::{
    CanFdCommandKind, CanFdIntentFrame, CycleOutcome, McuCommandError, SafetyMcuController,
    SignedContainmentEventFrame,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use thiserror::Error;

/// Error returned by the [`SafetyMcuEtherCatBridge`].
#[derive(Debug, Error)]
pub enum SafetyMcuBusError {
    #[error("safety MCU rejected command: {0:?}")]
    McuRejected(McuCommandError),
    #[error("invalid authorized step request: {0}")]
    InvalidStepRequest(String),
    #[error("EtherCAT master error: {0}")]
    Master(#[from] MasterError),
}

/// Output of a single 1 kHz safety-MCU-gated EtherCAT PDO cycle.
#[derive(Debug, Clone)]
pub struct SafetyMcuCycleReport {
    pub mcu_outcome: CycleOutcome,
    pub clamped_commands: [ClampedJointCommand; DOF_COUNT],
    pub ring_report: RingCycleReport,
}

/// Derives immutable per-joint [`SafetyLimits`] for all 33 DOFs from the canonical
/// [`ActuatorMap::humanoid_33dof()`].
pub fn safety_limits_from_actuator_map(map: &ActuatorMap) -> [SafetyLimits; DOF_COUNT] {
    let mut limits = [SafetyLimits::default(); DOF_COUNT];
    for (idx, spec) in map
        .upper_body()
        .iter()
        .chain(map.lower_body().iter())
        .enumerate()
    {
        limits[idx] = SafetyLimits::new(
            f64::from(spec.limits.max_torque_nm),
            f64::from(spec.limits.max_velocity_rad_s),
            f64::from(spec.limits.min_position_rad),
            f64::from(spec.limits.max_position_rad),
        );
    }
    limits
}

/// Wires the external STM32H7 [`SafetyMcuController`] directly ahead of the 33-DOF
/// redundant EtherCAT ring [`EtherCatMaster<T>`].
pub struct SafetyMcuEtherCatBridge<T: RedundantRingTransport> {
    mcu: SafetyMcuController,
    master: EtherCatMaster<T>,
    clamped_scratch: [ClampedJointCommand; DOF_COUNT],
    last_requested: [JointCommand; DOF_COUNT],
    double_link_fault_latched: bool,
    deenergized_preempted: bool,
    heartbeat_seq: u64,
}

impl<T: RedundantRingTransport> SafetyMcuEtherCatBridge<T> {
    /// Construct a bridge with immutable 33-DOF per-joint limits derived from `EtherCatMaster`.
    pub fn new(
        mut master: EtherCatMaster<T>,
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        master.set_external_watchdog_managed(true);
        let limits = safety_limits_from_actuator_map(master.actuator_map());
        let mcu =
            SafetyMcuController::new_stm32h7(limits, mcu_signing_key, governance_verifying_key);
        Self {
            mcu,
            master,
            clamped_scratch: [ClampedJointCommand::default(); DOF_COUNT],
            last_requested: [JointCommand::default(); DOF_COUNT],
            double_link_fault_latched: false,
            deenergized_preempted: false,
            heartbeat_seq: 0,
        }
    }

    /// Registra heartbeat de cliente no MCU de segurança (suprimido se houver falha dupla de enlace).
    pub fn record_client_heartbeat(&mut self) -> Result<WatchdogStage, SafetyMcuBusError> {
        if self.double_link_fault_latched {
            return Ok(self.mcu.stage());
        }
        self.heartbeat_seq = self.heartbeat_seq.saturating_add(1);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Heartbeat,
            sequence: self.heartbeat_seq,
            intent_digest: [0u8; 32],
            proceed_token: None,
        };
        let stage = self
            .mcu
            .handle_can_fd_frame(&frame)
            .map_err(SafetyMcuBusError::McuRejected)?;
        self.master.set_watchdog_stage(stage);
        Ok(stage)
    }

    /// Reabilita o watchdog e o contator do MCU após reconciliação explícita de operador.
    pub fn reset_after_operator_reconciliation(&mut self) {
        self.double_link_fault_latched = false;
        self.deenergized_preempted = false;
        self.mcu.physical_key_reset_estop();
        self.master.set_watchdog_stage(self.mcu.stage());
    }

    /// Executa um passo autorizado já decodificado (`CanFdIntentFrame` + 33 comandos)
    /// seguindo estritamente `safety -> token -> execution` com zero alocações no heap.
    pub fn execute_decoded_step(
        &mut self,
        frame: &CanFdIntentFrame,
        commands: &[JointCommand; DOF_COUNT],
    ) -> Result<SafetyMcuCycleReport, SafetyMcuBusError> {
        let report = self.step_1khz_cycle_unverified(Some(frame), commands)?;
        self.last_requested = *commands;
        Ok(report)
    }

    /// Valida e executa um `AuthorizedStepRequest` assinado pelo `AuthorizedActionExecutor`
    /// seguindo estritamente `safety -> token -> execution`.
    pub fn execute_authorized_step(
        &mut self,
        request: &AuthorizedStepRequest,
    ) -> Result<SafetyMcuCycleReport, SafetyMcuBusError> {
        let (frame, commands) = request
            .into_mcu_frame_and_commands()
            .map_err(SafetyMcuBusError::InvalidStepRequest)?;
        self.execute_decoded_step(&frame, &commands)
    }

    /// Executa um ciclo autônomo de 1 kHz do daemon usando os últimos comandos conhecidos,
    /// avançando o watchdog hierárquico (`10 ms ActiveStop -> 500 ms GuidedFalling -> 2000 ms DeEnergized`).
    pub fn step_autonomous_1khz_cycle(
        &mut self,
    ) -> Result<SafetyMcuCycleReport, SafetyMcuBusError> {
        let requested = self.last_requested;
        self.step_1khz_cycle_unverified(None, &requested)
    }

    pub fn mcu(&self) -> &SafetyMcuController {
        &self.mcu
    }

    pub fn mcu_mut(&mut self) -> &mut SafetyMcuController {
        &mut self.mcu
    }

    pub fn master(&self) -> &EtherCatMaster<T> {
        &self.master
    }

    pub fn master_mut(&mut self) -> &mut EtherCatMaster<T> {
        &mut self.master
    }

    /// Trip the physical hardware E-stop EXTI line (`CG-5`), immediately opening the
    /// safety contactor and commanding Safe Torque Off across all 33 EtherCAT drives.
    pub fn trip_hardware_estop(&mut self) {
        self.mcu.on_hardware_estop_trip();
        self.master.trigger_barrier_preemption(
            "hardware-estop-exti",
            SafeStopMode::SafeTorqueOff,
            "physical hardware E-stop tripped on safety MCU",
        );
    }

    /// Drain all currently buffered hardware-signed MCU containment event frames
    /// for asynchronous host anchoring into `evidence/arkhe-wormgraph` (`CG-6`).
    pub fn drain_audit_frames(&mut self) -> Vec<SignedContainmentEventFrame> {
        let mut drained = Vec::new();
        while let Some(frame) = self.mcu.drain_next_audit_frame() {
            drained.push(frame);
        }
        drained
    }

    /// Executa um ciclo legado de 1 kHz sem verificação de amostras de torque em canal duplo (ADR-001).
    ///
    /// Restrito a `sim-test-only` e obsoleto: novos chamadores devem utilizar
    /// [`Self::step_1khz_cycle_verified`].
    #[cfg(feature = "sim-test-only")]
    #[deprecated(
        note = "use `step_1khz_cycle_verified` com amostras de torque em canal duplo (ADR-001)"
    )]
    pub fn step_1khz_cycle(
        &mut self,
        intent_frame: Option<&CanFdIntentFrame>,
        requested: &[JointCommand; DOF_COUNT],
    ) -> Result<SafetyMcuCycleReport, SafetyMcuBusError> {
        self.step_1khz_cycle_unverified(intent_frame, requested)
    }

    fn step_1khz_cycle_unverified(
        &mut self,
        intent_frame: Option<&CanFdIntentFrame>,
        requested: &[JointCommand; DOF_COUNT],
    ) -> Result<SafetyMcuCycleReport, SafetyMcuBusError> {
        // 1. Hardware timer tick (independent of host SoC).
        let _ = self.mcu.on_timer_1khz_isr();

        // 2. Convert 33-DOF requests to no_std MCU actuation structs.
        let mut mcu_req = [JointActuationCommand::default(); DOF_COUNT];
        for i in 0..DOF_COUNT {
            mcu_req[i] = JointActuationCommand {
                joint_index: i as u8,
                torque_nm: f64::from(requested[i].target_torque_nm),
                velocity_radps: f64::from(requested[i].target_velocity_rad_s),
                position_rad: f64::from(requested[i].target_position_rad),
            };
        }

        // 3. Execute MCU safety plane pre-PWM clamps + E-stop + watchdog.
        let outcome =
            match self
                .mcu
                .execute_33dof_cycle(intent_frame, &mcu_req, &mut self.clamped_scratch)
            {
                Ok(outcome) => outcome,
                Err(err) => {
                    // Fail-closed: immediately command STO on the redundant EtherCAT ring.
                    if self.mcu.estop_state() == HardwareEStopState::Tripped
                        || !self.mcu.is_contactor_energized()
                    {
                        self.master.trigger_barrier_preemption(
                            "mcu-safety-veto",
                            SafeStopMode::SafeTorqueOff,
                            "safety MCU vetoed actuation before PWM",
                        );
                    }
                    return Err(SafetyMcuBusError::McuRejected(err));
                }
            };

        // 4. Apply pre-PWM clamped commands to EtherCAT master or de-energize on contactor open.
        self.master.set_watchdog_stage(outcome.stage);
        if outcome.stage == WatchdogStage::DeEnergized || !outcome.contactor_energized {
            if !self.deenergized_preempted {
                self.deenergized_preempted = true;
                self.master.trigger_barrier_preemption(
                    "mcu-watchdog-deenergized",
                    SafeStopMode::SafeTorqueOff,
                    "safety MCU watchdog de-energized safety contactor",
                );
            }
        } else {
            self.deenergized_preempted = false;
            let mut clamped_ethercat = [JointCommand::default(); DOF_COUNT];
            for i in 0..DOF_COUNT {
                clamped_ethercat[i] = JointCommand {
                    target_position_rad: self.clamped_scratch[i].position_rad as f32,
                    target_velocity_rad_s: self.clamped_scratch[i].velocity_radps as f32,
                    target_torque_nm: self.clamped_scratch[i].torque_nm as f32,
                    mode: requested[i].mode,
                };
            }
            self.master.set_commands(clamped_ethercat)?;
        }

        // 5. Exchange PDO frames across the redundant 33-DOF EtherCAT ring.
        // Em falha dupla de enlace, retém a escalação hierárquica no MCU (10 ms / 500 ms / 2000 ms)
        // em vez de saltar diretamente para SafeTorqueOff.
        let ring_report = match self.master.run_pdo_cycle() {
            Ok(report) => report,
            Err(MasterError::DoubleLinkLoss { .. }) => {
                self.double_link_fault_latched = true;
                self.master.last_ring_report()
            }
            Err(err) => return Err(SafetyMcuBusError::Master(err)),
        };

        Ok(SafetyMcuCycleReport {
            mcu_outcome: outcome,
            clamped_commands: self.clamped_scratch,
            ring_report,
        })
    }

    /// Simulate host SoC power loss / freeze for `elapsed_ms` 1 kHz hardware timer ticks
    /// without any host CAN FD frames (`CG-4`, `CG-7`).
    ///
    /// Executes active-stop (`10 ms`) and guided-falling (`500 ms`) profiles over the
    /// redundant EtherCAT ring and de-energizes the safety contactor at `2000 ms`.
    pub fn simulate_host_power_loss_ms(
        &mut self,
        elapsed_ms: u64,
        last_requested: &[JointCommand; DOF_COUNT],
    ) -> Result<Vec<WatchdogStage>, SafetyMcuBusError> {
        let mut observed_stages = Vec::new();
        let mut last_stage = self.mcu.stage();
        observed_stages.push(last_stage);

        for _ in 0..elapsed_ms {
            let report = self.step_1khz_cycle_unverified(None, last_requested)?;
            if report.mcu_outcome.stage != last_stage {
                last_stage = report.mcu_outcome.stage;
                observed_stages.push(last_stage);
            }
        }
        Ok(observed_stages)
    }

    /// Contrato canônico de ciclo único de 1 kHz verificado, exigindo aprovação prévia de
    /// `SafetyLayer::verify` sobre amostras de torque em canal duplo (ADR-001) para todas as 33 juntas.
    ///
    /// Invariantes garantidos pelo pipeline unificado:
    /// 1. Em caso de qualquer violação (freio engajado, E-stop, canal primário/secundário
    ///    inválido, encoder isolado, divergência cruzada, excesso de limite ou TOCTOU),
    ///    dispara preempção imediata `SafeTorqueOff` no anel redundante EtherCAT.
    /// 2. Sincroniza o estágio de watchdog do MCU no mestre EtherCAT (`set_watchdog_stage`).
    /// 3. Aplica preempção idempotente em `WatchdogStage::DeEnergized` ou contator aberto
    ///    via latch `deenergized_preempted` (`SafeTorqueOff` único por transição).
    /// 4. Em perda dupla de enlace (`MasterError::DoubleLinkLoss`), ativa o latch
    ///    `double_link_fault_latched` e retém a escalação hierárquica no MCU
    ///    (`10 ms ActiveStop -> 500 ms GuidedFalling -> 2000 ms DeEnergized`).
    pub fn step_1khz_cycle_verified(
        &mut self,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        intent_frame: Option<&CanFdIntentFrame>,
        requested: &[JointCommand; DOF_COUNT],
    ) -> Result<(SafetyMcuCycleReport, DualChannelAdmitReceipt), SafetyMcuBusError> {
        let _ = self.mcu.on_timer_1khz_isr();

        let mut mcu_req = [JointActuationCommand::default(); DOF_COUNT];
        for i in 0..DOF_COUNT {
            mcu_req[i] = JointActuationCommand {
                joint_index: i as u8,
                torque_nm: f64::from(requested[i].target_torque_nm),
                velocity_radps: f64::from(requested[i].target_velocity_rad_s),
                position_rad: f64::from(requested[i].target_position_rad),
            };
        }

        let (outcome, admit_receipt) = match self.mcu.verify_dual_channel_and_execute_33dof_cycle(
            brake_state,
            torque_samples,
            sample_now_us,
            intent_frame,
            &mcu_req,
            &mut self.clamped_scratch,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.master.trigger_barrier_preemption(
                    "mcu-dual-channel-safety-veto",
                    SafeStopMode::SafeTorqueOff,
                    "SafetyLayer::verify rejeitou atuação por violação fail-closed",
                );
                return Err(SafetyMcuBusError::McuRejected(err));
            }
        };

        if outcome.stage == WatchdogStage::DeEnergized || !outcome.contactor_energized {
            self.master.trigger_barrier_preemption(
                "mcu-watchdog-deenergized",
                SafeStopMode::SafeTorqueOff,
                "safety MCU watchdog de-energized safety contactor",
            );
        } else {
            let mut clamped_ethercat = [JointCommand::default(); DOF_COUNT];
            for i in 0..DOF_COUNT {
                clamped_ethercat[i] = JointCommand {
                    target_position_rad: self.clamped_scratch[i].position_rad as f32,
                    target_velocity_rad_s: self.clamped_scratch[i].velocity_radps as f32,
                    target_torque_nm: self.clamped_scratch[i].torque_nm as f32,
                    mode: requested[i].mode,
                };
            }
            self.master.set_commands(clamped_ethercat)?;
        }

        let ring_report = self.master.run_pdo_cycle()?;

        Ok((
            SafetyMcuCycleReport {
                mcu_outcome: outcome,
                clamped_commands: self.clamped_scratch,
                ring_report,
            },
            admit_receipt,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cia402::OperationMode;
    use crate::ring::InMemoryRedundantRing;
    use arkhe_safety_core::{
        SafetyLayerDecision, SafetyLayerViolation, TorqueChannelKind, MAX_SAMPLE_AGE_US,
        UPPER_DOF_COUNT,
    };
    use arkhe_safety_mcu::{CanFdCommandKind, ProceedToken};

    fn valid_33dof_samples(now_us: u64) -> [DualChannelTorqueSample; DOF_COUNT] {
        core::array::from_fn(|i| {
            if i < UPPER_DOF_COUNT {
                DualChannelTorqueSample::new_qdd(i as u8, 8.0, 800, 8.2, 820, now_us - 100)
            } else {
                DualChannelTorqueSample::new_sea(i as u8, 12.0, 1200, 11.8, 1180, now_us - 100)
            }
        })
    }

    #[test]
    fn safety_mcu_bridge_rejects_unverified_or_stale_dual_channel_torque() {
        let mcu_key = SigningKey::from_bytes(&[0x51; 32]);
        let gov_key = SigningKey::from_bytes(&[0x52; 32]);
        let master = EtherCatMaster::new(InMemoryRedundantRing::new());
        let mut bridge = SafetyMcuEtherCatBridge::new(master, mcu_key, gov_key.verifying_key());
        bridge.reset_after_operator_reconciliation();

        let intent_digest = [0x99; 32];
        let token = ProceedToken::sign(&gov_key, intent_digest, [0x77; 32], 1, 0, 10_000);
        let can_frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest,
            proceed_token: Some(token),
        };
        let requested = [JointCommand {
            target_position_rad: 0.1,
            target_velocity_rad_s: 0.5,
            target_torque_nm: 8.0,
            mode: OperationMode::CyclicSynchronousTorque,
        }; DOF_COUNT];

        let now_us = 25_000;

        // 1. Amostra válida em canal duplo aprova e emite receipt_hash vinculado antes de ADMIT.
        let good_samples = valid_33dof_samples(now_us);
        let (report, admit) = bridge
            .step_1khz_cycle_verified(
                BrakeState::Released,
                &good_samples,
                now_us,
                Some(&can_frame),
                &requested,
            )
            .expect("leituras íntegras de canal duplo devem ser admitidas");
        assert_eq!(admit.decision, SafetyLayerDecision::Admit);
        assert_ne!(admit.receipt_hash, [0u8; 32]);
        assert!(report.mcu_outcome.actuation_permitted);

        // 2. Amostra com canal secundário apenas de encoder (violação ADR-001) falha fechado e dispara STO.
        let mut encoder_only_samples = valid_33dof_samples(now_us);
        encoder_only_samples[3].secondary.kind = TorqueChannelKind::PositionEncoderOnly;
        let err = bridge
            .step_1khz_cycle_verified(
                BrakeState::Released,
                &encoder_only_samples,
                now_us,
                Some(&can_frame),
                &requested,
            )
            .expect_err("canal secundário apenas de encoder deve ser rejeitado");
        assert!(matches!(
            err,
            SafetyMcuBusError::McuRejected(McuCommandError::DualChannelTorqueRejected(
                SafetyLayerViolation::SecondaryChannelInvalid {
                    joint_index: 3,
                    kind: TorqueChannelKind::PositionEncoderOnly
                }
            ))
        ));
        assert!(!bridge.mcu().is_contactor_energized());
        assert!(bridge.master().all_drives_safe());

        // 3. Amostra stale além de MAX_SAMPLE_AGE_US (violação TOCTOU) falha fechado imediatamente.
        let mut stale_samples = valid_33dof_samples(now_us);
        stale_samples[18].sampled_at_us = now_us - MAX_SAMPLE_AGE_US - 1;
        let err_stale = bridge
            .step_1khz_cycle_verified(
                BrakeState::Released,
                &stale_samples,
                now_us,
                Some(&can_frame),
                &requested,
            )
            .expect_err("amostra expirada (TOCTOU) deve ser rejeitada");
        assert!(matches!(
            err_stale,
            SafetyMcuBusError::McuRejected(McuCommandError::DualChannelTorqueRejected(
                SafetyLayerViolation::ToctouStaleSample {
                    joint_index: 18,
                    ..
                }
            ))
        ));
        assert!(!bridge.mcu().is_contactor_energized());
    }
}
