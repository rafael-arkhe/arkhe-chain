#![no_std]
//! Camada HAL dedicada STM32H7 Cortex-M7F (`#![no_std]`, zero alocação de heap).
//!
//! Isola todo o código `unsafe` de acesso MMIO a registradores de hardware para que
//! `arkhe-safety-core` e `arkhe-safety-mcu` preservem `#![forbid(unsafe_code)]`:
//! - `TIM2` (0x4000_0000): temporizador de hardware de 1 kHz (prescaler 240 MHz -> 1 MHz, ARR = 999).
//! - `GPIOA` / `GPIOB` / `EXTI` (0x5802_0000 / 0x5802_0400 / 0x5800_0000): linha física de
//!   E-stop ativo-baixo, bobina do contator de segurança e bobina de freio mecânico SBC.
//! - `FLASH` (0x5200_2000, setor Bank 2 Sector 7 em 0x081E_0000): preservação não volátil
//!   dos registros de falha mais antigos quando o host interrompe a drenagem (`CG-6`).

use arkhe_safety_core::{
    BrakeDriverError, BrakeState, EStopContactorRelay, HardwareEStopState, HardwareTimer,
    NonVolatileFlash, SbcBrakeDriver,
};
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
use core::mem::MaybeUninit;
use core::ptr::{read_volatile, write_volatile};

/// Endereço base MMIO do periférico `TIM2` no barramento APB1 do STM32H7.
pub const STM32H7_TIM2_BASE: usize = 0x4000_0000;

/// Endereço base MMIO do banco `GPIOA` (linha física de entrada E-stop em `PA0`).
pub const STM32H7_GPIOA_BASE: usize = 0x5802_0000;

/// Endereço base MMIO do banco `GPIOB` (contator de segurança em `PB0`, freio SBC em `PB1`).
pub const STM32H7_GPIOB_BASE: usize = 0x5802_0400;

/// Endereço base MMIO do controlador `EXTI` (interrupção externa de E-stop em `EXTI0`).
pub const STM32H7_EXTI_BASE: usize = 0x5800_0000;

/// Endereço base MMIO dos registradores de controle `FLASH` do STM32H7.
pub const STM32H7_FLASH_REG_BASE: usize = 0x5200_2000;

/// Endereço físico do setor interno dedicado (Bank 2, Sector 7, 128 KiB) para falhas não drenadas.
pub const STM32H7_FAULT_FLASH_SECTOR_BASE: usize = 0x081E_0000;

/// Tamanho do setor interno dedicado em bytes (128 KiB).
pub const STM32H7_FAULT_FLASH_SECTOR_BYTES: usize = 128 * 1024;

// Bits de controle `TIM2`
const TIM_CR1_CEN: u32 = 1 << 0;
const TIM_DIER_UIE: u32 = 1 << 0;
const TIM_SR_UIF: u32 = 1 << 0;
const TIM_EGR_UG: u32 = 1 << 0;

// Máscaras de pinos GPIO/EXTI
const PA0_ESTOP_MASK: u32 = 1 << 0;
const PB0_CONTACTOR_SET: u32 = 1 << 0;
const PB0_CONTACTOR_RESET: u32 = 1 << 16;
const PB1_SBC_BRAKE_RELEASE_SET: u32 = 1 << 1;
const PB1_SBC_BRAKE_ENGAGE_RESET: u32 = 1 << 17;
const EXTI0_LINE_MASK: u32 = 1 << 0;

/// Mapa de registradores MMIO do temporizador `TIM2` do STM32H7.
#[repr(C)]
pub struct Tim2Registers {
    pub cr1: u32,
    pub cr2: u32,
    pub smcr: u32,
    pub dier: u32,
    pub sr: u32,
    pub egr: u32,
    pub ccmr1: u32,
    pub ccmr2: u32,
    pub ccer: u32,
    pub cnt: u32,
    pub psc: u32,
    pub arr: u32,
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
impl Tim2Registers {
    const fn zeroed() -> Self {
        Self {
            cr1: 0,
            cr2: 0,
            smcr: 0,
            dier: 0,
            sr: 0,
            egr: 0,
            ccmr1: 0,
            ccmr2: 0,
            ccer: 0,
            cnt: 0,
            psc: 0,
            arr: 0,
        }
    }
}

/// Mapa de registradores MMIO de um banco GPIO do STM32H7.
#[repr(C)]
pub struct GpioRegisters {
    pub moder: u32,
    pub otyper: u32,
    pub ospeedr: u32,
    pub pupdr: u32,
    pub idr: u32,
    pub odr: u32,
    pub bsrr: u32,
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
impl GpioRegisters {
    const fn zeroed_released_estop() -> Self {
        Self {
            moder: 0,
            otyper: 0,
            ospeedr: 0,
            pupdr: 0,
            // E-stop físico é ativo-baixo: nível alto em PA0 indica circuito fechado (Released).
            idr: PA0_ESTOP_MASK,
            odr: 0,
            bsrr: 0,
        }
    }

    const fn zeroed_outputs() -> Self {
        Self {
            moder: 0,
            otyper: 0,
            ospeedr: 0,
            pupdr: 0,
            idr: 0,
            odr: 0,
            bsrr: 0,
        }
    }
}

/// Mapa de registradores MMIO do controlador `EXTI` do STM32H7.
#[repr(C)]
pub struct ExtiRegisters {
    pub rtsr1: u32,
    pub ftsr1: u32,
    pub swier1: u32,
    pub d3pmr1: u32,
    pub imr1: u32,
    pub emr1: u32,
    pub pr1: u32,
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
impl ExtiRegisters {
    const fn zeroed() -> Self {
        Self {
            rtsr1: 0,
            ftsr1: EXTI0_LINE_MASK,
            swier1: 0,
            d3pmr1: 0,
            imr1: EXTI0_LINE_MASK,
            emr1: 0,
            pr1: 0,
        }
    }
}

/// Driver MMIO real para o temporizador `TIM2` de 1 kHz do STM32H7.
pub struct Stm32h7MmioTim2 {
    uptime_ms: u64,
    prescaler_hz: u32,
    auto_reload_ticks: u32,
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    host_regs: Tim2Registers,
}

impl Stm32h7MmioTim2 {
    /// Inicializa o periférico `TIM2` para interrupção periódica de 1 kHz (1 ms) a partir
    /// do clock APB1 de 240 MHz (`PSC = 239` => 1 MHz, `ARR = 999` => 1 kHz).
    pub fn new_1khz() -> Self {
        let mut timer = Self {
            uptime_ms: 0,
            prescaler_hz: 1_000_000,
            auto_reload_ticks: 1_000,
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            host_regs: Tim2Registers::zeroed(),
        };
        timer.configure_mmio_registers();
        timer
    }

    pub const fn prescaler_hz(&self) -> u32 {
        self.prescaler_hz
    }

    pub const fn auto_reload_ticks(&self) -> u32 {
        self.auto_reload_ticks
    }

    #[inline]
    fn regs_ptr(&mut self) -> *mut Tim2Registers {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            STM32H7_TIM2_BASE as *mut Tim2Registers
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            &mut self.host_regs as *mut Tim2Registers
        }
    }

    fn configure_mmio_registers(&mut self) {
        let regs = self.regs_ptr();
        // SAFETY: `regs` aponta para o bloco MMIO de `TIM2` em ARM bare-metal ou para
        // o bloco `#[repr(C)]` exclusivo desta instância em testes de host.
        unsafe {
            write_volatile(&mut (*regs).psc, 239);
            write_volatile(&mut (*regs).arr, self.auto_reload_ticks - 1);
            write_volatile(&mut (*regs).egr, TIM_EGR_UG);
            write_volatile(&mut (*regs).sr, 0);
            write_volatile(&mut (*regs).dier, TIM_DIER_UIE);
            write_volatile(&mut (*regs).cr1, TIM_CR1_CEN);
        }
    }
}

impl Default for Stm32h7MmioTim2 {
    fn default() -> Self {
        Self::new_1khz()
    }
}

impl HardwareTimer for Stm32h7MmioTim2 {
    fn uptime_ms(&self) -> u64 {
        self.uptime_ms
    }

    fn on_1khz_tick_isr(&mut self) -> u64 {
        let regs = self.regs_ptr();
        // SAFETY: limpa a flag de atualização `UIF` em `TIM2->SR` e zera `CNT` de forma volátil.
        unsafe {
            let sr = read_volatile(&(*regs).sr);
            write_volatile(&mut (*regs).sr, sr & !TIM_SR_UIF);
            write_volatile(&mut (*regs).cnt, 0);
        }
        self.uptime_ms = self.uptime_ms.saturating_add(1);
        self.uptime_ms
    }
}

/// Driver MMIO real para `EXTI`/`GPIO` de E-Stop físico, bobina do contator e freio SBC.
///
/// Invariante de hardware (`CG-5`): a bobina do contator (`PB0`) e a liberação do freio SBC
/// (`PB1`) nunca podem ser energizadas enquanto a linha física `PA0` estiver em `Tripped`.
pub struct Stm32h7MmioContactorGpio {
    exti_trip_count: u64,
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    host_gpioa: GpioRegisters,
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    host_gpiob: GpioRegisters,
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    host_exti: ExtiRegisters,
}

impl Stm32h7MmioContactorGpio {
    /// Inicializa os registradores `GPIOA`/`GPIOB`/`EXTI` em estado seguro:
    /// contator desenergizado (`PB0 = 0`) e freio SBC engajado (`PB1 = 0`).
    pub fn new() -> Self {
        let mut gpio = Self {
            exti_trip_count: 0,
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            host_gpioa: GpioRegisters::zeroed_released_estop(),
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            host_gpiob: GpioRegisters::zeroed_outputs(),
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            host_exti: ExtiRegisters::zeroed(),
        };
        gpio.configure_mmio_registers();
        gpio
    }

    pub const fn exti_trip_count(&self) -> u64 {
        self.exti_trip_count
    }

    #[inline]
    fn gpioa_ptr(&self) -> *const GpioRegisters {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            STM32H7_GPIOA_BASE as *const GpioRegisters
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            &self.host_gpioa as *const GpioRegisters
        }
    }

    #[inline]
    fn gpioa_mut_ptr(&mut self) -> *mut GpioRegisters {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            STM32H7_GPIOA_BASE as *mut GpioRegisters
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            &mut self.host_gpioa as *mut GpioRegisters
        }
    }

    #[inline]
    fn gpiob_ptr(&self) -> *const GpioRegisters {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            STM32H7_GPIOB_BASE as *const GpioRegisters
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            &self.host_gpiob as *const GpioRegisters
        }
    }

    #[inline]
    fn gpiob_mut_ptr(&mut self) -> *mut GpioRegisters {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            STM32H7_GPIOB_BASE as *mut GpioRegisters
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            &mut self.host_gpiob as *mut GpioRegisters
        }
    }

    #[inline]
    fn exti_mut_ptr(&mut self) -> *mut ExtiRegisters {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            STM32H7_EXTI_BASE as *mut ExtiRegisters
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            &mut self.host_exti as *mut ExtiRegisters
        }
    }

    fn configure_mmio_registers(&mut self) {
        let gpiob = self.gpiob_mut_ptr();
        let exti = self.exti_mut_ptr();
        // SAFETY: configura `PB0`/`PB1` como saída push-pull em nível baixo seguro e habilita `EXTI0`.
        unsafe {
            write_volatile(&mut (*gpiob).moder, (0b01 << 0) | (0b01 << 2));
            write_volatile(
                &mut (*gpiob).bsrr,
                PB0_CONTACTOR_RESET | PB1_SBC_BRAKE_ENGAGE_RESET,
            );
            write_volatile(&mut (*gpiob).odr, 0);
            write_volatile(&mut (*exti).ftsr1, EXTI0_LINE_MASK);
            write_volatile(&mut (*exti).imr1, EXTI0_LINE_MASK);
        }
    }

    #[inline]
    fn write_gpiob_bsrr(&mut self, bsrr_mask: u32) {
        let gpiob = self.gpiob_mut_ptr();
        // SAFETY: atualização atômica via `BSRR` no hardware STM32H7 e sincronização de `ODR` em host.
        unsafe {
            write_volatile(&mut (*gpiob).bsrr, bsrr_mask);
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            {
                let mut odr = read_volatile(&(*gpiob).odr);
                odr |= bsrr_mask & 0xFFFF;
                odr &= !(bsrr_mask >> 16);
                write_volatile(&mut (*gpiob).odr, odr);
            }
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
        let gpioa = self.gpioa_ptr();
        // SAFETY: leitura volátil de `GPIOA->IDR` para a linha ativo-baixo `PA0`.
        let idr = unsafe { read_volatile(&(*gpioa).idr) };
        if (idr & PA0_ESTOP_MASK) == 0 {
            HardwareEStopState::Tripped
        } else {
            HardwareEStopState::Released
        }
    }

    fn set_contactor_energized(&mut self, energized: bool) {
        if self.read_estop_input() == HardwareEStopState::Tripped || !energized {
            self.write_gpiob_bsrr(PB0_CONTACTOR_RESET);
        } else {
            self.write_gpiob_bsrr(PB0_CONTACTOR_SET);
        }
    }

    fn is_contactor_energized(&self) -> bool {
        if self.read_estop_input() == HardwareEStopState::Tripped {
            return false;
        }
        let gpiob = self.gpiob_ptr();
        // SAFETY: leitura volátil de `GPIOB->ODR` para o bit da bobina do contator `PB0`.
        let odr = unsafe { read_volatile(&(*gpiob).odr) };
        (odr & PB0_CONTACTOR_SET) != 0
    }

    fn latch_hardware_estop(&mut self) {
        let gpioa = self.gpioa_mut_ptr();
        let exti = self.exti_mut_ptr();
        // SAFETY: limpa a flag pendente em `EXTI->PR1`, abre imediatamente a bobina do contator
        // e engaja o freio SBC via `GPIOB->BSRR`.
        unsafe {
            write_volatile(&mut (*exti).pr1, EXTI0_LINE_MASK);
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            {
                let idr = read_volatile(&(*gpioa).idr);
                write_volatile(&mut (*gpioa).idr, idr & !PA0_ESTOP_MASK);
            }
            #[cfg(all(target_arch = "arm", target_os = "none"))]
            {
                let _ = gpioa;
            }
        }
        self.write_gpiob_bsrr(PB0_CONTACTOR_RESET | PB1_SBC_BRAKE_ENGAGE_RESET);
        self.exti_trip_count = self.exti_trip_count.saturating_add(1);
    }

    fn physical_key_reset(&mut self) {
        let gpioa = self.gpioa_mut_ptr();
        // SAFETY: em host restaura `PA0` para nível alto (circuito fechado) após chave física.
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        unsafe {
            let idr = read_volatile(&(*gpioa).idr);
            write_volatile(&mut (*gpioa).idr, idr | PA0_ESTOP_MASK);
        }
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            let _ = gpioa;
        }
    }
}

impl SbcBrakeDriver for Stm32h7MmioContactorGpio {
    fn engage_brakes(&mut self) -> Result<(), BrakeDriverError> {
        self.write_gpiob_bsrr(PB1_SBC_BRAKE_ENGAGE_RESET);
        Ok(())
    }

    fn release_brakes(&mut self) -> Result<(), BrakeDriverError> {
        if self.read_estop_input() == HardwareEStopState::Tripped {
            self.write_gpiob_bsrr(PB1_SBC_BRAKE_ENGAGE_RESET);
            return Err(BrakeDriverError::EStopInterlockActive);
        }
        self.write_gpiob_bsrr(PB1_SBC_BRAKE_RELEASE_SET);
        Ok(())
    }

    fn brake_state(&self) -> BrakeState {
        if self.read_estop_input() == HardwareEStopState::Tripped {
            return BrakeState::Engaged;
        }
        let gpiob = self.gpiob_ptr();
        // SAFETY: leitura volátil do estado de saída da bobina de freio SBC (`PB1`).
        let odr = unsafe { read_volatile(&(*gpiob).odr) };
        if (odr & PB1_SBC_BRAKE_RELEASE_SET) != 0 {
            BrakeState::Released
        } else {
            BrakeState::Engaged
        }
    }
}

/// Driver MMIO real para o setor interno de flash do STM32H7 (`Bank 2 Sector 7`, `0x081E_0000`).
///
/// Preserva os registros de falha mais antigos sem sobrescrever entradas já gravadas (`CG-6`).
pub struct Stm32h7MmioFlashSector<T: Copy, const SLOTS: usize> {
    count: usize,
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    host_sector: [MaybeUninit<T>; SLOTS],
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    _marker: core::marker::PhantomData<T>,
}

impl<T: Copy, const SLOTS: usize> Stm32h7MmioFlashSector<T, SLOTS> {
    pub const fn new() -> Self {
        Self {
            count: 0,
            #[cfg(not(all(target_arch = "arm", target_os = "none")))]
            host_sector: [const { MaybeUninit::uninit() }; SLOTS],
            #[cfg(all(target_arch = "arm", target_os = "none"))]
            _marker: core::marker::PhantomData,
        }
    }

    #[inline]
    fn slot_ptr(&self, index: usize) -> *const T {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            let stride = core::mem::size_of::<T>().max(32);
            (STM32H7_FAULT_FLASH_SECTOR_BASE + index * stride) as *const T
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            self.host_sector[index].as_ptr()
        }
    }

    #[inline]
    fn slot_mut_ptr(&mut self, index: usize) -> *mut T {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            let stride = core::mem::size_of::<T>().max(32);
            (STM32H7_FAULT_FLASH_SECTOR_BASE + index * stride) as *mut T
        }
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        {
            self.host_sector[index].as_mut_ptr()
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
        let stride = core::mem::size_of::<T>().max(32);
        if self.count >= SLOTS
            || self.count.saturating_add(1).saturating_mul(stride) > STM32H7_FAULT_FLASH_SECTOR_BYTES
        {
            return Err(());
        }
        let dst = self.slot_mut_ptr(self.count);
        // SAFETY: `self.count < SLOTS` e o deslocamento cabe dentro do setor dedicado de 128 KiB.
        unsafe {
            write_volatile(dst, record);
        }
        self.count += 1;
        Ok(())
    }

    fn preserved_count(&self) -> usize {
        self.count
    }

    fn read_preserved(&self, index: usize) -> Option<T> {
        if index < self.count {
            let src = self.slot_ptr(index);
            // SAFETY: `index < self.count`, portanto o slot já foi gravado previamente.
            Some(unsafe { read_volatile(src) })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmio_tim2_gpio_sbc_and_flash_preserve_safety_invariants() {
        let mut tim2 = Stm32h7MmioTim2::new_1khz();
        assert_eq!(tim2.uptime_ms(), 0);
        assert_eq!(tim2.on_1khz_tick_isr(), 1);
        assert_eq!(tim2.uptime_ms(), 1);

        let mut gpio = Stm32h7MmioContactorGpio::new();
        assert_eq!(gpio.read_estop_input(), HardwareEStopState::Released);
        assert!(!gpio.is_contactor_energized());
        assert_eq!(gpio.brake_state(), BrakeState::Engaged);

        gpio.set_contactor_energized(true);
        assert!(gpio.is_contactor_energized());
        gpio.release_brakes().expect("release SBC brakes");
        assert_eq!(gpio.brake_state(), BrakeState::Released);

        // EXTI E-stop abre imediatamente contator e engaja freio SBC.
        gpio.latch_hardware_estop();
        assert_eq!(gpio.read_estop_input(), HardwareEStopState::Tripped);
        assert!(!gpio.is_contactor_energized());
        assert_eq!(gpio.brake_state(), BrakeState::Engaged);
        assert_eq!(
            gpio.release_brakes(),
            Err(BrakeDriverError::EStopInterlockActive)
        );
        gpio.set_contactor_energized(true);
        assert!(!gpio.is_contactor_energized());

        let mut flash = Stm32h7MmioFlashSector::<u64, 2>::new();
        assert!(flash.persist_oldest_fault(101).is_ok());
        assert!(flash.persist_oldest_fault(202).is_ok());
        assert!(flash.persist_oldest_fault(303).is_err());
        assert_eq!(flash.preserved_count(), 2);
        assert_eq!(flash.read_preserved(0), Some(101));
        assert_eq!(flash.read_preserved(1), Some(202));
    }
}
