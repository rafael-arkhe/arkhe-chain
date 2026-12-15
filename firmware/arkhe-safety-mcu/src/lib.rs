#![no_std]
#![deny(unsafe_code)]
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

#[cfg(not(any(feature = "stm32h7-mmio", feature = "sim-test-only", test)))]
compile_error!(
    "arkhe-safety-mcu requires either `stm32h7-mmio` (production hardware) or `sim-test-only` (test harness)"
);

pub mod controller;
pub mod hal;
pub mod protocol;
#[cfg(any(test, feature = "sim-test-only"))]
pub mod stm32h7;
#[cfg(feature = "stm32h7-mmio")]
pub mod stm32h7_mmio;

pub use arkhe_safety_core::{
    ClampedJointCommand, ContainmentEventFrame, ContainmentEventKind, HardwareEStopState,
    JointActuationCommand, SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane,
    SafetyPlane33Dof, SafetyRejection, WatchdogStage, CONTAINMENT_EVENT_FRAME_BYTES, DOF_COUNT,
    LOWER_DOF_COUNT, REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP, UPPER_DOF_COUNT,
    WATCHDOG_ACTIVE_STOP_MS, WATCHDOG_DE_ENERGIZED_MS, WATCHDOG_GUIDED_FALLING_MS,
};
pub use controller::{
    CycleOutcome, McuCommandError, SafetyMcuController, DEFAULT_AUDIT_RING_CAPACITY,
    REJECTED_WATCHDOG_DE_ENERGIZED,
};
pub use hal::{EStopContactorRelay, HardwareTimer, NonVolatileFlash};
pub use protocol::{
    CanFdCommandKind, CanFdIntentFrame, EtherCatMailboxReceipt, ProceedToken,
    SignedContainmentEventFrame, CAN_FD_MAX_BYTES, MCU_EVENT_SIGNING_DOMAIN,
    PROCEED_TOKEN_DOMAIN, RECEIPT_SIGNING_DOMAIN,
};
#[cfg(any(test, feature = "sim-test-only"))]
pub use stm32h7::{Stm32h7ContactorGpio, Stm32h7FlashSector, Stm32h7Tim2Timer};
#[cfg(feature = "stm32h7-mmio")]
pub use stm32h7_mmio::{
    Stm32h7MmioContactorGpio, Stm32h7MmioFlashSector, Stm32h7MmioTim2Timer,
};
