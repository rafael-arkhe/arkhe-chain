//! Máquina de estados CiA 402 (IEC 61800-7-201) e layouts PDO compactos
//! compatíveis com `ethercrab-wire` para transmissão sem alocação no laço de tempo real.

use ethercrab_wire::{EtherCrabWireRead, EtherCrabWireSized, EtherCrabWireWrite, WireError};
use serde::{Deserialize, Serialize};

/// Tamanho fixo em bytes de um quadro `RxPdo` (mestre -> escravo).
pub const RX_PDO_BYTES: usize = 15;
/// Tamanho fixo em bytes de um quadro `TxPdo` (escravo -> mestre).
pub const TX_PDO_BYTES: usize = 20;

/// Bits do registrador Controlword (objeto CoE `0x6040`).
pub mod control_bits {
    /// Habilitar tensão de alimentação lógica (`Switch On`).
    pub const SWITCH_ON: u16 = 1 << 0;
    /// Habilitar tensão de potência (`Enable Voltage`); zerar aciona STO/corte de potência.
    pub const ENABLE_VOLTAGE: u16 = 1 << 1;
    /// Comando de parada rápida (`Quick Stop`, ativo em nível baixo).
    pub const QUICK_STOP_N: u16 = 1 << 2;
    /// Habilitar operação do inversor (`Enable Operation`).
    pub const ENABLE_OPERATION: u16 = 1 << 3;
    /// Reset de falha (`Fault Reset`, borda de subida).
    pub const FAULT_RESET: u16 = 1 << 7;
    /// Parada controlada (`Halt`).
    pub const HALT: u16 = 1 << 8;

    /// Comando CiA 402 `Shutdown` (transição para `ReadyToSwitchOn`).
    pub const CMD_SHUTDOWN: u16 = ENABLE_VOLTAGE | QUICK_STOP_N;
    /// Comando CiA 402 `Switch On` (transição para `SwitchedOn`).
    pub const CMD_SWITCH_ON: u16 = SWITCH_ON | ENABLE_VOLTAGE | QUICK_STOP_N;
    /// Comando CiA 402 `Enable Operation` (transição para `OperationEnabled`).
    pub const CMD_ENABLE_OPERATION: u16 =
        SWITCH_ON | ENABLE_VOLTAGE | QUICK_STOP_N | ENABLE_OPERATION;
    /// Comando CiA 402 `Quick Stop` (transição imediata para `QuickStopActive`).
    pub const CMD_QUICK_STOP: u16 = ENABLE_VOLTAGE;
    /// Comando CiA 402 `Disable Voltage` / STO (corte de potência imediato).
    pub const CMD_DISABLE_VOLTAGE_STO: u16 = 0x0000;
    /// Comando CiA 402 `Fault Reset`.
    pub const CMD_FAULT_RESET: u16 = FAULT_RESET;
}

/// Bits do registrador Statusword (objeto CoE `0x6041`).
pub mod status_bits {
    pub const READY_TO_SWITCH_ON: u16 = 1 << 0;
    pub const SWITCHED_ON: u16 = 1 << 1;
    pub const OPERATION_ENABLED: u16 = 1 << 2;
    pub const FAULT: u16 = 1 << 3;
    pub const VOLTAGE_ENABLED: u16 = 1 << 4;
    pub const QUICK_STOP_N: u16 = 1 << 5;
    pub const SWITCH_ON_DISABLED: u16 = 1 << 6;
    pub const WARNING: u16 = 1 << 7;
    pub const TARGET_REACHED: u16 = 1 << 10;
}

/// Modos de operação CiA 402 (objeto CoE `0x6060`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i8)]
pub enum OperationMode {
    /// Sem modo selecionado.
    None = 0,
    /// Posição cíclica síncrona (CSP).
    CyclicSynchronousPosition = 8,
    /// Velocidade cíclica síncrona (CSV).
    CyclicSynchronousVelocity = 9,
    /// Torque cíclico síncrono (CST).
    CyclicSynchronousTorque = 10,
}

impl OperationMode {
    /// Converte valor bruto de `0x6060` para `OperationMode`.
    pub const fn from_i8(raw: i8) -> Self {
        match raw {
            8 => Self::CyclicSynchronousPosition,
            9 => Self::CyclicSynchronousVelocity,
            10 => Self::CyclicSynchronousTorque,
            _ => Self::None,
        }
    }
}

/// Estados padronizados da máquina de estados CiA 402.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cia402State {
    NotReadyToSwitchOn,
    SwitchOnDisabled,
    ReadyToSwitchOn,
    SwitchedOn,
    OperationEnabled,
    QuickStopActive,
    FaultReactionActive,
    Fault,
}

impl Cia402State {
    /// Decodifica o estado CiA 402 a partir do registrador Statusword (`0x6041`).
    pub const fn from_statusword(sw: u16) -> Self {
        let masked_low = sw & 0x004F;
        let masked_full = sw & 0x006F;
        match masked_low {
            0x0000 => Self::NotReadyToSwitchOn,
            0x0040 => Self::SwitchOnDisabled,
            0x000F => Self::FaultReactionActive,
            0x0008 => Self::Fault,
            _ => match masked_full {
                0x0021 => Self::ReadyToSwitchOn,
                0x0023 => Self::SwitchedOn,
                0x0027 => Self::OperationEnabled,
                0x0007 => Self::QuickStopActive,
                _ => Self::NotReadyToSwitchOn,
            },
        }
    }

    /// Codifica o estado CiA 402 em um Statusword canônico (`0x6041`).
    pub const fn to_statusword(self) -> u16 {
        use status_bits::*;
        match self {
            Self::NotReadyToSwitchOn => 0x0000,
            Self::SwitchOnDisabled => SWITCH_ON_DISABLED,
            Self::ReadyToSwitchOn => READY_TO_SWITCH_ON | QUICK_STOP_N,
            Self::SwitchedOn => READY_TO_SWITCH_ON | SWITCHED_ON | QUICK_STOP_N | VOLTAGE_ENABLED,
            Self::OperationEnabled => {
                READY_TO_SWITCH_ON
                    | SWITCHED_ON
                    | OPERATION_ENABLED
                    | QUICK_STOP_N
                    | VOLTAGE_ENABLED
            }
            Self::QuickStopActive => {
                READY_TO_SWITCH_ON | SWITCHED_ON | OPERATION_ENABLED | VOLTAGE_ENABLED
            }
            Self::FaultReactionActive => {
                READY_TO_SWITCH_ON | SWITCHED_ON | OPERATION_ENABLED | FAULT
            }
            Self::Fault => FAULT,
        }
    }

    /// Aplica uma palavra de controle (`0x6040`) e retorna o próximo estado válido CiA 402.
    pub const fn transition(self, controlword: u16) -> Self {
        let switch_on = (controlword & control_bits::SWITCH_ON) != 0;
        let enable_voltage = (controlword & control_bits::ENABLE_VOLTAGE) != 0;
        let quick_stop_n = (controlword & control_bits::QUICK_STOP_N) != 0;
        let enable_op = (controlword & control_bits::ENABLE_OPERATION) != 0;
        let fault_reset = (controlword & control_bits::FAULT_RESET) != 0;

        match self {
            Self::NotReadyToSwitchOn => Self::SwitchOnDisabled,
            Self::SwitchOnDisabled => {
                if !fault_reset && enable_voltage && quick_stop_n && !switch_on {
                    Self::ReadyToSwitchOn
                } else {
                    Self::SwitchOnDisabled
                }
            }
            Self::ReadyToSwitchOn => {
                if !enable_voltage || !quick_stop_n {
                    Self::SwitchOnDisabled
                } else if switch_on {
                    Self::SwitchedOn
                } else {
                    Self::ReadyToSwitchOn
                }
            }
            Self::SwitchedOn => {
                if !enable_voltage || !quick_stop_n {
                    Self::SwitchOnDisabled
                } else if !switch_on {
                    Self::ReadyToSwitchOn
                } else if enable_op {
                    Self::OperationEnabled
                } else {
                    Self::SwitchedOn
                }
            }
            Self::OperationEnabled => {
                if !enable_voltage {
                    // STO / Disable Voltage
                    Self::SwitchOnDisabled
                } else if !quick_stop_n {
                    // Quick Stop
                    Self::QuickStopActive
                } else if !switch_on {
                    Self::ReadyToSwitchOn
                } else if !enable_op {
                    Self::SwitchedOn
                } else {
                    Self::OperationEnabled
                }
            }
            Self::QuickStopActive => {
                if !enable_voltage {
                    Self::SwitchOnDisabled
                } else if switch_on && enable_voltage && quick_stop_n && enable_op {
                    Self::OperationEnabled
                } else {
                    Self::QuickStopActive
                }
            }
            Self::FaultReactionActive => Self::Fault,
            Self::Fault => {
                if fault_reset {
                    Self::SwitchOnDisabled
                } else {
                    Self::Fault
                }
            }
        }
    }

    /// Indica se o drive está em estado seguro (sem torque ativo no motor).
    pub const fn is_safe_state(self) -> bool {
        matches!(
            self,
            Self::NotReadyToSwitchOn
                | Self::SwitchOnDisabled
                | Self::ReadyToSwitchOn
                | Self::QuickStopActive
                | Self::Fault
        )
    }

    /// Retorna o próximo Controlword necessário para avançar um passo até `OperationEnabled`.
    pub const fn next_controlword_toward_operational(self) -> u16 {
        match self {
            Self::NotReadyToSwitchOn | Self::SwitchOnDisabled => control_bits::CMD_SHUTDOWN,
            Self::ReadyToSwitchOn => control_bits::CMD_SWITCH_ON,
            Self::SwitchedOn | Self::OperationEnabled | Self::QuickStopActive => {
                control_bits::CMD_ENABLE_OPERATION
            }
            Self::FaultReactionActive | Self::Fault => control_bits::CMD_FAULT_RESET,
        }
    }
}

/// Quadro PDO de comando enviado pelo mestre ao servo-drive (`RxPDO`, 15 bytes fixos).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RxPdo {
    pub controlword: u16,
    pub target_position_rad: f32,
    pub target_velocity_rad_s: f32,
    pub target_torque_nm: f32,
    pub mode_of_operation: i8,
}

impl Default for RxPdo {
    fn default() -> Self {
        Self {
            controlword: control_bits::CMD_DISABLE_VOLTAGE_STO,
            target_position_rad: 0.0,
            target_velocity_rad_s: 0.0,
            target_torque_nm: 0.0,
            mode_of_operation: OperationMode::CyclicSynchronousPosition as i8,
        }
    }
}

impl EtherCrabWireSized for RxPdo {
    const PACKED_LEN: usize = RX_PDO_BYTES;
    type Buffer = [u8; RX_PDO_BYTES];

    fn buffer() -> Self::Buffer {
        [0u8; RX_PDO_BYTES]
    }
}

impl EtherCrabWireWrite for RxPdo {
    fn pack_to_slice_unchecked<'buf>(&self, buf: &'buf mut [u8]) -> &'buf [u8] {
        buf[0..2].copy_from_slice(&self.controlword.to_le_bytes());
        buf[2..6].copy_from_slice(&self.target_position_rad.to_le_bytes());
        buf[6..10].copy_from_slice(&self.target_velocity_rad_s.to_le_bytes());
        buf[10..14].copy_from_slice(&self.target_torque_nm.to_le_bytes());
        buf[14] = self.mode_of_operation as u8;
        &buf[..RX_PDO_BYTES]
    }

    fn packed_len(&self) -> usize {
        RX_PDO_BYTES
    }
}

impl EtherCrabWireRead for RxPdo {
    fn unpack_from_slice(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < RX_PDO_BYTES {
            return Err(WireError::ReadBufferTooShort);
        }
        Ok(Self {
            controlword: u16::from_le_bytes([buf[0], buf[1]]),
            target_position_rad: f32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
            target_velocity_rad_s: f32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]),
            target_torque_nm: f32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]),
            mode_of_operation: buf[14] as i8,
        })
    }
}

/// Quadro PDO de telemetria retornado pelo servo-drive ao mestre (`TxPDO`, 20 bytes fixos).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TxPdo {
    pub statusword: u16,
    pub error_code: u16,
    pub actual_position_rad: f32,
    pub actual_velocity_rad_s: f32,
    pub actual_torque_nm: f32,
    pub temperature_c: f32,
}

impl Default for TxPdo {
    fn default() -> Self {
        Self {
            statusword: Cia402State::SwitchOnDisabled.to_statusword(),
            error_code: 0,
            actual_position_rad: 0.0,
            actual_velocity_rad_s: 0.0,
            actual_torque_nm: 0.0,
            temperature_c: 28.0,
        }
    }
}

impl TxPdo {
    /// Decodifica o estado CiA 402 atual a partir do Statusword recebido.
    pub const fn state(&self) -> Cia402State {
        Cia402State::from_statusword(self.statusword)
    }
}

impl EtherCrabWireSized for TxPdo {
    const PACKED_LEN: usize = TX_PDO_BYTES;
    type Buffer = [u8; TX_PDO_BYTES];

    fn buffer() -> Self::Buffer {
        [0u8; TX_PDO_BYTES]
    }
}

impl EtherCrabWireWrite for TxPdo {
    fn pack_to_slice_unchecked<'buf>(&self, buf: &'buf mut [u8]) -> &'buf [u8] {
        buf[0..2].copy_from_slice(&self.statusword.to_le_bytes());
        buf[2..4].copy_from_slice(&self.error_code.to_le_bytes());
        buf[4..8].copy_from_slice(&self.actual_position_rad.to_le_bytes());
        buf[8..12].copy_from_slice(&self.actual_velocity_rad_s.to_le_bytes());
        buf[12..16].copy_from_slice(&self.actual_torque_nm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.temperature_c.to_le_bytes());
        &buf[..TX_PDO_BYTES]
    }

    fn packed_len(&self) -> usize {
        TX_PDO_BYTES
    }
}

impl EtherCrabWireRead for TxPdo {
    fn unpack_from_slice(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < TX_PDO_BYTES {
            return Err(WireError::ReadBufferTooShort);
        }
        Ok(Self {
            statusword: u16::from_le_bytes([buf[0], buf[1]]),
            error_code: u16::from_le_bytes([buf[2], buf[3]]),
            actual_position_rad: f32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            actual_velocity_rad_s: f32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            actual_torque_nm: f32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            temperature_c: f32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cia402_nominal_startup_and_quick_stop_transitions() {
        let mut state = Cia402State::NotReadyToSwitchOn;
        state = state.transition(0);
        assert_eq!(state, Cia402State::SwitchOnDisabled);

        state = state.transition(control_bits::CMD_SHUTDOWN);
        assert_eq!(state, Cia402State::ReadyToSwitchOn);

        state = state.transition(control_bits::CMD_SWITCH_ON);
        assert_eq!(state, Cia402State::SwitchedOn);

        state = state.transition(control_bits::CMD_ENABLE_OPERATION);
        assert_eq!(state, Cia402State::OperationEnabled);
        assert!(!state.is_safe_state());

        let quick_stopped = state.transition(control_bits::CMD_QUICK_STOP);
        assert_eq!(quick_stopped, Cia402State::QuickStopActive);
        assert!(quick_stopped.is_safe_state());

        let sto = state.transition(control_bits::CMD_DISABLE_VOLTAGE_STO);
        assert_eq!(sto, Cia402State::SwitchOnDisabled);
        assert!(sto.is_safe_state());
    }

    #[test]
    fn statusword_roundtrip_all_states() {
        let states = [
            Cia402State::NotReadyToSwitchOn,
            Cia402State::SwitchOnDisabled,
            Cia402State::ReadyToSwitchOn,
            Cia402State::SwitchedOn,
            Cia402State::OperationEnabled,
            Cia402State::QuickStopActive,
            Cia402State::FaultReactionActive,
            Cia402State::Fault,
        ];
        for state in states {
            assert_eq!(Cia402State::from_statusword(state.to_statusword()), state);
        }
    }

    #[test]
    fn rx_and_tx_pdo_wire_roundtrip() {
        let rx = RxPdo {
            controlword: control_bits::CMD_ENABLE_OPERATION,
            target_position_rad: 0.42,
            target_velocity_rad_s: -1.25,
            target_torque_nm: 18.5,
            mode_of_operation: OperationMode::CyclicSynchronousPosition as i8,
        };
        let mut rx_buf = RxPdo::buffer();
        rx.pack_to_slice_unchecked(&mut rx_buf);
        let rx_decoded = RxPdo::unpack_from_slice(&rx_buf).unwrap();
        assert_eq!(rx_decoded, rx);

        let tx = TxPdo {
            statusword: Cia402State::OperationEnabled.to_statusword(),
            error_code: 0,
            actual_position_rad: 0.41,
            actual_velocity_rad_s: -1.20,
            actual_torque_nm: 17.8,
            temperature_c: 44.5,
        };
        let mut tx_buf = TxPdo::buffer();
        tx.pack_to_slice_unchecked(&mut tx_buf);
        let tx_decoded = TxPdo::unpack_from_slice(&tx_buf).unwrap();
        assert_eq!(tx_decoded, tx);
        assert_eq!(tx_decoded.state(), Cia402State::OperationEnabled);
    }
}
