//! Hardware Abstraction Layer traits for the external safety MCU (`#![no_std]`).
//!
//! Re-exports the canonical traits from `arkhe-safety-core` so dedicated MMIO HAL crates
//! (such as `arkhe-safety-mcu-stm32h7-hal`) implement them without cyclic dependencies.

pub use arkhe_safety_core::{
    BrakeDriverError, BrakeState, EStopContactorRelay, HardwareTimer, NonVolatileFlash,
    SbcBrakeDriver,
};
