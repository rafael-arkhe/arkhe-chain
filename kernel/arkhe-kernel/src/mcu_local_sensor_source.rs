//! Fonte sensorial dual-channel local do processo servidor da MCU (ADR-001).
//!
//! Garante que a leitura física de `BrakeState` e `[DualChannelTorqueSample; 33]`
//! permaneça restrita ao processo servidor da MCU (barramento EtherCAT local ou
//! memória compartilhada isolada do daemon), nunca aceitando telemetria sensorial
//! enviada pelo cliente via UDS.

use arkhe_safety_mcu::{BrakeState, DualChannelTorqueSample, DOF_COUNT as MCU_DOF_COUNT};
use std::fmt;

/// Erro fail-closed retornado por uma fonte sensorial dual-channel local da MCU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalSensorError {
    /// Barramento local ou página compartilhada indisponível/ilegível.
    Unavailable(String),
    /// Cabeçalho, magic, versão, enumeração ou checksum CRC32C corrompidos.
    Corrupted(String),
    /// Snapshot sensorial obsoleto acima de `MAX_SAMPLE_AGE_US`.
    StaleBusSnapshot { age_us: u64, max_age_us: u64 },
}

impl fmt::Display for LocalSensorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => {
                write!(f, "fonte sensorial local dual-channel indisponível: {msg}")
            }
            Self::Corrupted(msg) => {
                write!(f, "fonte sensorial local dual-channel corrompida: {msg}")
            }
            Self::StaleBusSnapshot { age_us, max_age_us } => write!(
                f,
                "snapshot sensorial local obsoleto: {age_us} us > limite {max_age_us} us"
            ),
        }
    }
}

impl std::error::Error for LocalSensorError {}

/// Contrato de aquisição local dos dois canais físicos de torque e do freio SBC
/// no processo servidor da MCU (`UnixSocketMcuServer`).
///
/// Qualquer implementação deve falhar fechado (`Err(LocalSensorError::*)`) caso o
/// barramento local EtherCAT ou a memória compartilhada esteja ausente, corrompida
/// ou obsoleta acima de `MAX_SAMPLE_AGE_US`.
pub trait LocalDualChannelSensorSource: Send + Sync {
    /// Lê o snapshot mais recente `(BrakeState, [DualChannelTorqueSample; 33], sample_now_us)`
    /// diretamente do barramento físico local da MCU.
    fn read_dual_channel_snapshot(
        &self,
    ) -> Result<(BrakeState, [DualChannelTorqueSample; MCU_DOF_COUNT], u64), LocalSensorError>;
}

/// Fonte fail-closed padrão quando nenhum barramento físico local foi conectado.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconfiguredLocalSensorSource;

impl LocalDualChannelSensorSource for UnconfiguredLocalSensorSource {
    fn read_dual_channel_snapshot(
        &self,
    ) -> Result<(BrakeState, [DualChannelTorqueSample; MCU_DOF_COUNT], u64), LocalSensorError> {
        Err(LocalSensorError::Unavailable(
            "barramento sensorial dual-channel local não configurado".into(),
        ))
    }
}
