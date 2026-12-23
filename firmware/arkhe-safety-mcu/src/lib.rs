#![no_std]
#![forbid(unsafe_code)]
//! Allocation-free `#![no_std]` safety MCU firmware (STM32H7 Cortex-M7F target).
//!
//! Operates independently of the cognitive host SoC and Linux kernel:
//! - Driven by a 1 kHz hardware timer interrupt (`TIM2` on STM32H7) enforcing
//!   `10 ms` (`ActiveStop`), `500 ms` (`GuidedFalling`), and `2000 ms` (`DeEnergized`)
//!   watchdog stages (`CG-4`).
//! - Samples physical E-stop relay inputs via `EXTI` and controls the physical safety
//!   contactor coil so hardware E-stop overrides any host `Proceed` token (`CG-5`).
//! - Clamps torque, velocity, and position across all 33 DOFs pre-PWM before EtherCAT
//!   PDO transmission (`CG-2`).
//! - Rejects any host CAN FD / EtherCAT attempt to disable or relax `SafetyLimits`
//!   with `REJECTED_AUTHORITY_VIOLATION` (`CG-3`).
//! - Signs every containment event with the MCU's Ed25519 key and buffers frames in a
//!   fail-closed non-volatile audit ring that forces `ActiveStop` and preserves the
//!   oldest unacknowledged fault records in flash if the host stops draining (`CG-6`).

pub mod controller;
pub mod hal;
pub mod protocol;
#[cfg(any(test, feature = "sim-test-only"))]
pub mod stm32h7;

pub use arkhe_safety_core::{
    ActuatorTopology, BrakeDriverError, BrakeState, ClampedJointCommand, ContainmentEventFrame,
    ContainmentEventKind, DualChannelAdmitReceipt, DualChannelJointSample, DualChannelTorqueSample,
    FsoeAck, FsoeBridgeError, FsoeCommand, FsoePlcBridge, FsoeSafetyFrame, HardwareEStopState,
    JointActuationCommand, SafetyAdmitDecision, SafetyAdmitReceipt, SafetyCommand, SafetyDecision,
    SafetyLayer, SafetyLayerDecision, SafetyLayerViolation, SafetyLimits, SafetyPlane,
    SafetyPlane33Dof, SafetyRejection, SafetyVerifyError, SbcBrakeDriver, SbcBrakeState,
    TorqueChannelKind, TorqueChannelReading, TorqueChannelSample, WatchdogStage,
    CONTAINMENT_EVENT_FRAME_BYTES, DEFAULT_MAX_TORQUE_DIVERGENCE_NM,
    DEFAULT_TORQUE_CROSS_CHECK_TOLERANCE_NM, DOF_COUNT, LOWER_DOF_COUNT, MAX_SAMPLE_AGE_US,
    REJECTED_AUTHORITY_VIOLATION, REJECTED_BRAKE_OR_ESTOP_BLOCKED, REJECTED_HARDWARE_ESTOP,
    REJECTED_INVALID_JOINT_INDEX, REJECTED_PRIMARY_TORQUE_CHANNEL,
    REJECTED_SECONDARY_TORQUE_CHANNEL, REJECTED_TOCTOU_STALE_SAMPLE, REJECTED_TORQUE_CROSS_CHECK,
    REJECTED_TORQUE_LIMIT_EXCEEDED, SAFETY_RECEIPT_DOMAIN, UPPER_DOF_COUNT,
    WATCHDOG_ACTIVE_STOP_MS, WATCHDOG_DE_ENERGIZED_MS, WATCHDOG_GUIDED_FALLING_MS,
};
pub use arkhe_safety_mcu_stm32h7_hal::{
    Stm32h7MmioContactorGpio, Stm32h7MmioFlashSector, Stm32h7MmioTim2,
    Stm32h7MmioTim2 as Stm32h7MmioTim2Timer,
};
pub use controller::{
    compute_mcu_session_handshake_digest, compute_mcu_session_receipt_digest,
    compute_mcu_session_receipt_mac, compute_mcu_session_request_mac, derive_mcu_session_keys,
    x25519_public_key_from_secret, x25519_shared_secret, CycleOutcome, FastSessionSnapshot,
    McuCommandError, McuEstablishedSession, McuSessionKeys, McuSessionMacState,
    McuSessionProtocolVersion, SafetyMcuController, DEFAULT_AUDIT_RING_CAPACITY,
    MCU_SESSION_CLIENT_HANDSHAKE_DOMAIN, MCU_SESSION_CLIENT_HANDSHAKE_DOMAIN_V3,
    MCU_SESSION_ESTABLISH_RECEIPT_DOMAIN, MCU_SESSION_ESTABLISH_RECEIPT_DOMAIN_V3,
    MCU_SESSION_MAX_TTL_MS, MCU_SESSION_PROTOCOL_VERSION, MCU_SESSION_RCPT_KEY_DOMAIN,
    MCU_SESSION_RCPT_KEY_DOMAIN_V3, MCU_SESSION_REQ_KEY_DOMAIN, MCU_SESSION_REQ_KEY_DOMAIN_V3,
    REJECTED_WATCHDOG_DE_ENERGIZED,
};
pub use hal::{EStopContactorRelay, HardwareTimer, NonVolatileFlash};
pub use protocol::{
    CanFdCommandKind, CanFdIntentFrame, EtherCatMailboxReceipt, ProceedToken,
    SignedContainmentEventFrame, CAN_FD_MAX_BYTES, MCU_EVENT_SIGNING_DOMAIN, PROCEED_TOKEN_DOMAIN,
    RECEIPT_SIGNING_DOMAIN,
};
#[cfg(any(test, feature = "sim-test-only"))]
pub use stm32h7::{Stm32h7ContactorGpio, Stm32h7FlashSector, Stm32h7Tim2Timer};

#[cfg(test)]
mod contract_tests {
    use super::*;

    struct MockSbcBrake {
        state: BrakeState,
        estop: HardwareEStopState,
    }

    impl SbcBrakeDriver for MockSbcBrake {
        fn engage_brakes(&mut self) -> Result<(), BrakeDriverError> {
            self.state = BrakeState::Engaged;
            Ok(())
        }

        fn release_brakes(&mut self) -> Result<(), BrakeDriverError> {
            if self.estop == HardwareEStopState::Tripped {
                self.state = BrakeState::Engaged;
                return Err(BrakeDriverError::EStopInterlockActive);
            }
            self.state = BrakeState::Released;
            Ok(())
        }

        fn brake_state(&self) -> BrakeState {
            self.state
        }
    }

    #[test]
    fn mcu_contract_enforces_adr001_toctou_and_sbc_brake_interlock() {
        let mut brake = MockSbcBrake {
            state: BrakeState::Engaged,
            estop: HardwareEStopState::Released,
        };
        let layer = SafetyLayer::with_default_thresholds([SafetyLimits::default(); DOF_COUNT]);
        let now_us = 15_000;
        let mut samples = core::array::from_fn(|i| {
            DualChannelTorqueSample::new_qdd(i as u8, 10.0, 1000, 10.2, 1020, now_us - 100)
        });

        // Freio engajado bloqueia ADMIT.
        assert!(matches!(
            layer.verify_dual_channel(brake.brake_state(), brake.estop, &samples, now_us),
            Err(SafetyLayerViolation::BrakeOrEStopBlocked { .. })
        ));

        // Liberação do freio permite ADMIT com receipt_hash determinístico.
        brake.release_brakes().expect("release");
        let admit = layer
            .verify_dual_channel(brake.brake_state(), brake.estop, &samples, now_us)
            .expect("ADMIT");
        assert_eq!(admit.decision, SafetyLayerDecision::Admit);

        // Violação TOCTOU bloqueia ADMIT.
        samples[12].sampled_at_us = now_us - MAX_SAMPLE_AGE_US - 50;
        assert!(matches!(
            layer.verify_dual_channel(brake.brake_state(), brake.estop, &samples, now_us),
            Err(SafetyLayerViolation::ToctouStaleSample {
                joint_index: 12,
                ..
            })
        ));
    }
}
