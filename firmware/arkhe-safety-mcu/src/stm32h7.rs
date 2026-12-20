//! STM32H7 Cortex-M7F target peripheral implementations (`#![no_std]`, zero heap).
//!
//! Models the STM32H7 central safety MCU described in
//! `docs/humanoid/architecture-spec-v1.md` (`TIM2` 1 kHz hardware timer, `EXTI`
//! E-stop interlock + contactor GPIO, and dedicated internal flash sector for
//! preserving unacknowledged containment fault records).

use crate::hal::{EStopContactorRelay, HardwareTimer, NonVolatileFlash};
use arkhe_safety_core::HardwareEStopState;

/// STM32H7 `TIM2` hardware timer configured for 1 kHz (1 ms period) interrupts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stm32h7Tim2Timer {
    uptime_ms: u64,
    prescaler_hz: u32,
    auto_reload_ticks: u32,
}

impl Stm32h7Tim2Timer {
    /// Configure `TIM2` for 1 kHz interrupt rate from a 240 MHz APB1 timer clock.
    pub const fn new_1khz() -> Self {
        Self {
            uptime_ms: 0,
            prescaler_hz: 1_000_000,  // 1 MHz tick
            auto_reload_ticks: 1_000, // 1000 ticks = 1 ms (1 kHz)
        }
    }

    pub const fn prescaler_hz(&self) -> u32 {
        self.prescaler_hz
    }

    pub const fn auto_reload_ticks(&self) -> u32 {
        self.auto_reload_ticks
    }
}

impl Default for Stm32h7Tim2Timer {
    fn default() -> Self {
        Self::new_1khz()
    }
}

impl HardwareTimer for Stm32h7Tim2Timer {
    fn uptime_ms(&self) -> u64 {
        self.uptime_ms
    }

    fn on_1khz_tick_isr(&mut self) -> u64 {
        self.uptime_ms = self.uptime_ms.saturating_add(1);
        self.uptime_ms
    }
}

/// STM32H7 GPIO/EXTI hardware E-stop sense line and dual-channel safety contactor coil.
///
/// Hardware-enforced invariant (`CG-5`): the contactor coil CANNOT be energized while
/// the physical E-stop sense line is `Tripped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stm32h7ContactorGpio {
    estop_input: HardwareEStopState,
    contactor_coil_energized: bool,
    exti_trip_count: u64,
}

impl Stm32h7ContactorGpio {
    pub const fn new() -> Self {
        Self {
            estop_input: HardwareEStopState::Released,
            contactor_coil_energized: false,
            exti_trip_count: 0,
        }
    }

    pub const fn exti_trip_count(&self) -> u64 {
        self.exti_trip_count
    }
}

impl Default for Stm32h7ContactorGpio {
    fn default() -> Self {
        Self::new()
    }
}

impl EStopContactorRelay for Stm32h7ContactorGpio {
    fn read_estop_input(&self) -> HardwareEStopState {
        self.estop_input
    }

    fn set_contactor_energized(&mut self, energized: bool) {
        if self.estop_input == HardwareEStopState::Tripped {
            self.contactor_coil_energized = false;
        } else {
            self.contactor_coil_energized = energized;
        }
    }

    fn is_contactor_energized(&self) -> bool {
        self.contactor_coil_energized && self.estop_input == HardwareEStopState::Released
    }

    fn latch_hardware_estop(&mut self) {
        self.estop_input = HardwareEStopState::Tripped;
        self.contactor_coil_energized = false;
        self.exti_trip_count = self.exti_trip_count.saturating_add(1);
    }

    fn physical_key_reset(&mut self) {
        self.estop_input = HardwareEStopState::Released;
    }
}

/// Fixed-capacity STM32H7 internal flash sector for preserving oldest unacknowledged
/// containment fault frames when the host audit drain stalls (`CG-6`).
#[derive(Debug, Clone)]
pub struct Stm32h7FlashSector<T: Copy, const SLOTS: usize> {
    records: [Option<T>; SLOTS],
    count: usize,
}

impl<T: Copy, const SLOTS: usize> Stm32h7FlashSector<T, SLOTS> {
    pub const fn new() -> Self {
        Self {
            records: [None; SLOTS],
            count: 0,
        }
    }
}

impl<T: Copy, const SLOTS: usize> Default for Stm32h7FlashSector<T, SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const SLOTS: usize> NonVolatileFlash<T> for Stm32h7FlashSector<T, SLOTS> {
    fn persist_oldest_fault(&mut self, record: T) -> Result<(), ()> {
        if self.count >= SLOTS {
            return Err(());
        }
        self.records[self.count] = Some(record);
        self.count += 1;
        Ok(())
    }

    fn preserved_count(&self) -> usize {
        self.count
    }

    fn read_preserved(&self, index: usize) -> Option<T> {
        if index < self.count {
            self.records[index]
        } else {
            None
        }
    }
}
