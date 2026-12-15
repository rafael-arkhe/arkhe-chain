//! STM32H7 Cortex-M7F register-level MMIO peripherals (`#![no_std]`, zero heap).
//!
//! `unsafe` is strictly isolated to volatile MMIO register reads/writes inside this module
//! (gated by the `stm32h7-mmio` Cargo feature) while the crate root enforces `#![deny(unsafe_code)]`.
//!
//! Hardware register base addresses follow STMicroelectronics RM0433 (STM32H743/H753):
//! - `TIM2` (32-bit general-purpose 1 kHz hardware timer): `0x4000_0000`
//! - `EXTI` (External Interrupt/Event controller for E-stop): `0x5800_0000`
//! - `GPIOC` (E-stop sense input PC13 + dual-channel contactor coil PC14): `0x5802_0800`
//! - `FLASH` (Bank 2 Sector 7 non-volatile fault ring): `0x081E_0000` (regs `0x5200_2000`)

#![allow(unsafe_code)]

use crate::hal::{EStopContactorRelay, HardwareTimer, NonVolatileFlash};
use arkhe_safety_core::HardwareEStopState;
use core::marker::PhantomData;
use core::ptr::{read_volatile, write_volatile};

/// RM0433 `TIM2` peripheral register block base address.
pub const STM32H7_TIM2_BASE: usize = 0x4000_0000;
const TIM2_CR1_OFFSET: usize = 0x00;
const TIM2_SR_OFFSET: usize = 0x10;
const TIM2_EGR_OFFSET: usize = 0x14;
const TIM2_PSC_OFFSET: usize = 0x28;
const TIM2_ARR_OFFSET: usize = 0x2C;

/// RM0433 `EXTI` peripheral register block base address.
pub const STM32H7_EXTI_BASE: usize = 0x5800_0000;
const EXTI_PR1_OFFSET: usize = 0x88;

/// RM0433 `GPIOC` peripheral register block base address.
pub const STM32H7_GPIOC_BASE: usize = 0x5802_0800;
const GPIO_IDR_OFFSET: usize = 0x10;
const GPIO_ODR_OFFSET: usize = 0x14;
const GPIO_BSRR_OFFSET: usize = 0x18;
const ESTOP_SENSE_PIN_MASK: u32 = 1 << 13;
const CONTACTOR_COIL_PIN_MASK: u32 = 1 << 14;

/// RM0433 internal Flash Bank 2 Sector 7 base address for non-volatile fault preservation.
pub const STM32H7_FLASH_FAULT_SECTOR_BASE: usize = 0x081E_0000;

/// Hardware-backed STM32H7 `TIM2` 1 kHz timer driver using volatile MMIO registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stm32h7MmioTim2Timer {
    base_addr: usize,
    uptime_ms: u64,
}

impl Stm32h7MmioTim2Timer {
    /// Configure `TIM2` registers for 1 kHz (1 ms period) from a 240 MHz APB1 clock.
    ///
    /// # Safety
    /// Caller must ensure `STM32H7_TIM2_BASE` maps to the STM32H7 `TIM2` peripheral block.
    pub fn new_1khz() -> Self {
        let base_addr = STM32H7_TIM2_BASE;
        unsafe {
            // Prescaler = 239 -> 1 MHz tick; ARR = 999 -> 1 kHz update event (1 ms)
            write_volatile((base_addr + TIM2_PSC_OFFSET) as *mut u32, 239);
            write_volatile((base_addr + TIM2_ARR_OFFSET) as *mut u32, 999);
            // Generate update event to load shadow registers, then enable counter (CEN=1)
            write_volatile((base_addr + TIM2_EGR_OFFSET) as *mut u32, 1);
            write_volatile((base_addr + TIM2_CR1_OFFSET) as *mut u32, 1);
        }
        Self {
            base_addr,
            uptime_ms: 0,
        }
    }
}

impl HardwareTimer for Stm32h7MmioTim2Timer {
    fn uptime_ms(&self) -> u64 {
        self.uptime_ms
    }

    fn on_1khz_tick_isr(&mut self) -> u64 {
        unsafe {
            // Clear TIM2 UIF (bit 0) in status register before advancing monotonic counter.
            let sr = read_volatile((self.base_addr + TIM2_SR_OFFSET) as *const u32);
            write_volatile((self.base_addr + TIM2_SR_OFFSET) as *mut u32, sr & !1u32);
        }
        self.uptime_ms = self.uptime_ms.saturating_add(1);
        self.uptime_ms
    }
}

/// Hardware-backed STM32H7 `EXTI` + `GPIOC` E-stop sense and safety contactor coil driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stm32h7MmioContactorGpio {
    gpio_base: usize,
    exti_base: usize,
    estop_latched: bool,
}

impl Stm32h7MmioContactorGpio {
    /// Initialize the `GPIOC` contactor output in de-energized state (fail-closed).
    pub fn new() -> Self {
        let gpio_base = STM32H7_GPIOC_BASE;
        unsafe {
            // Reset PC14 (contactor coil de-energized) via BSRR upper half.
            write_volatile(
                (gpio_base + GPIO_BSRR_OFFSET) as *mut u32,
                CONTACTOR_COIL_PIN_MASK << 16,
            );
        }
        Self {
            gpio_base,
            exti_base: STM32H7_EXTI_BASE,
            estop_latched: false,
        }
    }
}

impl Default for Stm32h7MmioContactorGpio {
    fn default() -> Self {
        Self::new()
    }
}

impl EStopContactorRelay for Stm32h7MmioContactorGpio {
    fn read_estop_input(&self) -> HardwareEStopState {
        let idr = unsafe { read_volatile((self.gpio_base + GPIO_IDR_OFFSET) as *const u32) };
        // Active-low fail-safe E-stop loop: 0 = circuit open (Tripped), 1 = circuit closed.
        if self.estop_latched || (idr & ESTOP_SENSE_PIN_MASK) == 0 {
            HardwareEStopState::Tripped
        } else {
            HardwareEStopState::Released
        }
    }

    fn set_contactor_energized(&mut self, energized: bool) {
        let allow = energized && self.read_estop_input() == HardwareEStopState::Released;
        let bsrr_val = if allow {
            CONTACTOR_COIL_PIN_MASK
        } else {
            CONTACTOR_COIL_PIN_MASK << 16
        };
        unsafe {
            write_volatile((self.gpio_base + GPIO_BSRR_OFFSET) as *mut u32, bsrr_val);
        }
    }

    fn is_contactor_energized(&self) -> bool {
        if self.read_estop_input() == HardwareEStopState::Tripped {
            return false;
        }
        let odr = unsafe { read_volatile((self.gpio_base + GPIO_ODR_OFFSET) as *const u32) };
        (odr & CONTACTOR_COIL_PIN_MASK) != 0
    }

    fn latch_hardware_estop(&mut self) {
        self.estop_latched = true;
        unsafe {
            // Immediately drop contactor coil via BSRR reset bit and clear EXTI pending bit.
            write_volatile(
                (self.gpio_base + GPIO_BSRR_OFFSET) as *mut u32,
                CONTACTOR_COIL_PIN_MASK << 16,
            );
            write_volatile(
                (self.exti_base + EXTI_PR1_OFFSET) as *mut u32,
                ESTOP_SENSE_PIN_MASK,
            );
        }
    }

    fn physical_key_reset(&mut self) {
        self.estop_latched = false;
    }
}

/// Hardware-backed STM32H7 internal flash sector for preserving oldest unacknowledged fault records.
#[derive(Debug, Clone, Copy)]
pub struct Stm32h7MmioFlashSector<T: Copy, const SLOTS: usize> {
    sector_base: usize,
    count: usize,
    _marker: PhantomData<T>,
}

impl<T: Copy, const SLOTS: usize> Stm32h7MmioFlashSector<T, SLOTS> {
    pub const fn new() -> Self {
        Self {
            sector_base: STM32H7_FLASH_FAULT_SECTOR_BASE,
            count: 0,
            _marker: PhantomData,
        }
    }
}

impl<T: Copy, const SLOTS: usize> Default for Stm32h7MmioFlashSector<T, SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const SLOTS: usize> NonVolatileFlash<T> for Stm32h7MmioFlashSector<T, SLOTS> {
    fn persist_oldest_fault(&mut self, record: T) -> Result<(), ()> {
        if self.count >= SLOTS {
            return Err(());
        }
        let stride = core::mem::size_of::<T>().max(1);
        let addr = self.sector_base + self.count * stride;
        unsafe {
            write_volatile(addr as *mut T, record);
        }
        self.count += 1;
        Ok(())
    }

    fn preserved_count(&self) -> usize {
        self.count
    }

    fn read_preserved(&self, index: usize) -> Option<T> {
        if index >= self.count {
            return None;
        }
        let stride = core::mem::size_of::<T>().max(1);
        let addr = self.sector_base + index * stride;
        Some(unsafe { read_volatile(addr as *const T) })
    }
}
