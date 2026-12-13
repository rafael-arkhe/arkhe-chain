//! Hardware Abstraction Layer traits for the external safety MCU (`#![no_std]`).
//!
//! Keeps hardware timer peripherals, physical E-stop contactor relays, and
//! non-volatile flash fault storage strictly decoupled from host OS APIs.

use arkhe_safety_core::HardwareEStopState;

/// Monotonic 1 kHz hardware timer peripheral (e.g., STM32H7 `TIM2` / `SysTick`).
pub trait HardwareTimer {
    /// Current hardware uptime in milliseconds, driven by timer ISR ticks.
    fn uptime_ms(&self) -> u64;

    /// Advance the hardware timer by 1 millisecond (called from the 1 kHz timer ISR).
    fn on_1khz_tick_isr(&mut self) -> u64;
}

/// Physical E-stop input sense and safety contactor relay coil driver (`CG-5`).
pub trait EStopContactorRelay {
    /// Read the physical E-stop sense input line (active-low fail-safe circuit).
    fn read_estop_input(&self) -> HardwareEStopState;

    /// Energize or de-energize the physical safety contactor coil.
    ///
    /// Hardware interlock: energizing MUST be silently refused while E-stop is tripped.
    fn set_contactor_energized(&mut self, energized: bool);

    /// Observe whether the safety contactor coil is currently energized.
    fn is_contactor_energized(&self) -> bool;

    /// Trigger a hardware E-stop latch (EXTI interrupt or physical mushroom switch).
    fn latch_hardware_estop(&mut self);

    /// Physical key-switch reset (never reachable from CAN FD / EtherCAT host bus).
    fn physical_key_reset(&mut self);
}

/// Non-volatile flash sector used to preserve the oldest unacknowledged fault records
/// if the host stops draining the MCU audit ring (`CG-6`).
pub trait NonVolatileFlash<T: Copy> {
    /// Persist a fault record into flash. Returns `Err(())` if flash is full without
    /// overwriting existing unacknowledged records.
    fn persist_oldest_fault(&mut self, record: T) -> Result<(), ()>;

    /// Number of fault records preserved in non-volatile flash.
    fn preserved_count(&self) -> usize;

    /// Read a preserved record by index.
    fn read_preserved(&self, index: usize) -> Option<T>;
}
