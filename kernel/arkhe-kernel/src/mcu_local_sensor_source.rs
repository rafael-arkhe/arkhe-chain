//! Fonte sensorial dual-channel local do processo servidor da MCU (ADR-001).
//!
//! Garante que a leitura física de `BrakeState` e `[DualChannelTorqueSample; 33]`
//! permaneça restrita ao processo servidor da MCU (barramento EtherCAT local ou
//! memória compartilhada isolada do daemon), nunca aceitando telemetria sensorial
//! enviada pelo cliente via UDS.
//!
//! Mantém `#![deny(unsafe_code)]` usando `FileExt::read_exact_at` / `write_all_at`
//! sobre página binária fixa (`DUAL_CHANNEL_SHM_PAGE_BYTES`) protegida por
//! `MAGIC + versão + CRC32C` e validação estrita de frescor `MAX_SAMPLE_AGE_US`.

use crate::authorized_action_executor::crc32c;
use arkhe_safety_mcu::{
    ActuatorTopology, BrakeState, DualChannelTorqueSample, TorqueChannelKind, TorqueChannelReading,
    DOF_COUNT as MCU_DOF_COUNT, MAX_SAMPLE_AGE_US,
};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Magic de 8 bytes da página compartilhada sensorial dual-channel da MCU.
const DC_SHM_MAGIC: &[u8; 8] = b"ARKHDC01";
/// Versão canônica do layout binário da página sensorial dual-channel.
const DC_SHM_VERSION: u32 = 1;
/// Tamanho do cabeçalho binário em bytes.
const DC_SHM_HEADER_BYTES: usize = 32;
/// Tamanho de cada registro de junta (`DualChannelTorqueSample`) em bytes.
const DC_SHM_JOINT_BYTES: usize = 40;
/// Tamanho do trailer CRC32C em bytes.
const DC_SHM_CRC_BYTES: usize = 4;
/// Tamanho total fixo da página compartilhada dual-channel (`32 + 33 * 40 + 4 = 1356` bytes).
pub const DUAL_CHANNEL_SHM_PAGE_BYTES: usize =
    DC_SHM_HEADER_BYTES + MCU_DOF_COUNT * DC_SHM_JOINT_BYTES + DC_SHM_CRC_BYTES;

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

/// Adaptador local em memória para acoplamento direto ao barramento EtherCAT da MCU
/// (ex.: `arkhe-ethercat-bus` no mesmo processo daemon).
///
/// Inicia sem snapshot e falha fechado (`LocalSensorError::Unavailable`) até receber
/// uma leitura válida do ciclo PDO de 1 kHz.
#[derive(Debug, Default)]
pub struct EtherCatBusSensorBridge {
    latest: RwLock<Option<(BrakeState, [DualChannelTorqueSample; MCU_DOF_COUNT], u64)>>,
}

impl EtherCatBusSensorBridge {
    /// Cria uma ponte sensorial inicialmente vazia (fail-closed).
    pub fn new() -> Self {
        Self {
            latest: RwLock::new(None),
        }
    }

    /// Publica o snapshot mais recente lido do anel EtherCAT de 33 DOF.
    pub fn publish_pdo_snapshot(
        &self,
        brake_state: BrakeState,
        torque_samples: [DualChannelTorqueSample; MCU_DOF_COUNT],
        sample_now_us: u64,
    ) -> Result<(), LocalSensorError> {
        let mut guard = self.latest.write().map_err(|_| {
            LocalSensorError::Unavailable("lock da ponte EtherCAT sensorial envenenado".into())
        })?;
        *guard = Some((brake_state, torque_samples, sample_now_us));
        Ok(())
    }

    /// Invalida o snapshot atual (ex.: perda de link no anel EtherCAT).
    pub fn clear_snapshot(&self) {
        if let Ok(mut guard) = self.latest.write() {
            *guard = None;
        }
    }
}

impl LocalDualChannelSensorSource for EtherCatBusSensorBridge {
    fn read_dual_channel_snapshot(
        &self,
    ) -> Result<(BrakeState, [DualChannelTorqueSample; MCU_DOF_COUNT], u64), LocalSensorError> {
        let guard = self.latest.read().map_err(|_| {
            LocalSensorError::Unavailable("lock da ponte EtherCAT sensorial envenenado".into())
        })?;
        guard.ok_or_else(|| {
            LocalSensorError::Unavailable(
                "nenhum snapshot PDO dual-channel publicado pelo barramento EtherCAT".into(),
            )
        })
    }
}

/// Retorna o instante atual do relógio do processo servidor em microssegundos UNIX.
pub fn current_unix_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn write_shm_page(file: &File, buf: &[u8; DUAL_CHANNEL_SHM_PAGE_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, 0)
}

#[cfg(unix)]
fn read_shm_page(file: &File, buf: &mut [u8; DUAL_CHANNEL_SHM_PAGE_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, 0)
}

#[cfg(not(unix))]
fn write_shm_page(mut file: &File, buf: &[u8; DUAL_CHANNEL_SHM_PAGE_BYTES]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(0))?;
    file.write_all(buf)
}

#[cfg(not(unix))]
fn read_shm_page(
    mut file: &File,
    buf: &mut [u8; DUAL_CHANNEL_SHM_PAGE_BYTES],
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(buf)
}

fn decode_brake_state(raw: u8) -> Result<BrakeState, LocalSensorError> {
    match raw {
        0 => Ok(BrakeState::Released),
        1 => Ok(BrakeState::Engaged),
        2 => Ok(BrakeState::Faulted),
        other => Err(LocalSensorError::Corrupted(format!(
            "BrakeState inválido na SHM dual-channel: {other}"
        ))),
    }
}

fn decode_topology(raw: u8) -> Result<ActuatorTopology, LocalSensorError> {
    match raw {
        0 => Ok(ActuatorTopology::Qdd),
        1 => Ok(ActuatorTopology::Sea),
        other => Err(LocalSensorError::Corrupted(format!(
            "ActuatorTopology inválido na SHM dual-channel: {other}"
        ))),
    }
}

fn decode_channel_kind(raw: u8) -> Result<TorqueChannelKind, LocalSensorError> {
    match raw {
        0 => Ok(TorqueChannelKind::MotorCurrent),
        1 => Ok(TorqueChannelKind::JointTorqueStrainGauge),
        2 => Ok(TorqueChannelKind::SpringDeflection),
        3 => Ok(TorqueChannelKind::PositionEncoder),
        4 => Ok(TorqueChannelKind::JointStrainGauge),
        5 => Ok(TorqueChannelKind::PositionEncoderOnly),
        other => Err(LocalSensorError::Corrupted(format!(
            "TorqueChannelKind inválido na SHM dual-channel: {other}"
        ))),
    }
}

fn decode_bool(raw: u8, field: &str) -> Result<bool, LocalSensorError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(LocalSensorError::Corrupted(format!(
            "sinalizador booleano inválido em {field}: {other}"
        ))),
    }
}

fn encode_dual_channel_page(
    brake_state: BrakeState,
    samples: &[DualChannelTorqueSample; MCU_DOF_COUNT],
    bus_now_us: u64,
    written_at_us: u64,
) -> [u8; DUAL_CHANNEL_SHM_PAGE_BYTES] {
    let mut buf = [0u8; DUAL_CHANNEL_SHM_PAGE_BYTES];
    buf[0..8].copy_from_slice(DC_SHM_MAGIC);
    buf[8..12].copy_from_slice(&DC_SHM_VERSION.to_le_bytes());
    buf[12] = brake_state as u8;
    buf[16..24].copy_from_slice(&bus_now_us.to_le_bytes());
    buf[24..32].copy_from_slice(&written_at_us.to_le_bytes());

    for (idx, sample) in samples.iter().enumerate() {
        let base = DC_SHM_HEADER_BYTES + idx * DC_SHM_JOINT_BYTES;
        buf[base] = sample.joint_index;
        buf[base + 1] = sample.topology as u8;
        buf[base + 2] = sample.primary.kind as u8;
        buf[base + 3] = u8::from(sample.primary.valid);
        buf[base + 4..base + 8].copy_from_slice(&sample.primary.raw_adc_counts.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&sample.primary.torque_nm.to_le_bytes());
        buf[base + 16] = sample.secondary.kind as u8;
        buf[base + 17] = u8::from(sample.secondary.valid);
        buf[base + 20..base + 24].copy_from_slice(&sample.secondary.raw_adc_counts.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&sample.secondary.torque_nm.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&sample.sampled_at_us.to_le_bytes());
    }

    let crc_offset = DUAL_CHANNEL_SHM_PAGE_BYTES - DC_SHM_CRC_BYTES;
    let checksum = crc32c(&buf[0..crc_offset]);
    buf[crc_offset..].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn decode_dual_channel_page(
    buf: &[u8; DUAL_CHANNEL_SHM_PAGE_BYTES],
) -> Result<
    (
        BrakeState,
        [DualChannelTorqueSample; MCU_DOF_COUNT],
        u64,
        u64,
    ),
    LocalSensorError,
> {
    if &buf[0..8] != DC_SHM_MAGIC {
        return Err(LocalSensorError::Corrupted(
            "magic inválido na página SHM dual-channel".into(),
        ));
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != DC_SHM_VERSION {
        return Err(LocalSensorError::Corrupted(format!(
            "versão não suportada na página SHM dual-channel: {version}"
        )));
    }
    let crc_offset = DUAL_CHANNEL_SHM_PAGE_BYTES - DC_SHM_CRC_BYTES;
    let stored_crc = u32::from_le_bytes(buf[crc_offset..].try_into().unwrap());
    let computed_crc = crc32c(&buf[0..crc_offset]);
    if stored_crc != computed_crc {
        return Err(LocalSensorError::Corrupted(
            "checksum CRC32C inválido na página SHM dual-channel".into(),
        ));
    }

    let brake_state = decode_brake_state(buf[12])?;
    let bus_now_us = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let written_at_us = u64::from_le_bytes(buf[24..32].try_into().unwrap());

    let mut samples = [DualChannelTorqueSample::new_qdd(0, 0.0, 0, 0.0, 0, 0); MCU_DOF_COUNT];
    for (idx, slot) in samples.iter_mut().enumerate() {
        let base = DC_SHM_HEADER_BYTES + idx * DC_SHM_JOINT_BYTES;
        let joint_index = buf[base];
        let topology = decode_topology(buf[base + 1])?;
        let primary = TorqueChannelReading {
            kind: decode_channel_kind(buf[base + 2])?,
            valid: decode_bool(buf[base + 3], "primary.valid")?,
            raw_adc_counts: i32::from_le_bytes(buf[base + 4..base + 8].try_into().unwrap()),
            torque_nm: f64::from_le_bytes(buf[base + 8..base + 16].try_into().unwrap()),
        };
        let secondary = TorqueChannelReading {
            kind: decode_channel_kind(buf[base + 16])?,
            valid: decode_bool(buf[base + 17], "secondary.valid")?,
            raw_adc_counts: i32::from_le_bytes(buf[base + 20..base + 24].try_into().unwrap()),
            torque_nm: f64::from_le_bytes(buf[base + 24..base + 32].try_into().unwrap()),
        };
        let sampled_at_us = u64::from_le_bytes(buf[base + 32..base + 40].try_into().unwrap());
        *slot = DualChannelTorqueSample {
            joint_index,
            topology,
            primary,
            secondary,
            sampled_at_us,
        };
    }

    Ok((brake_state, samples, bus_now_us, written_at_us))
}

/// Grava um snapshot dual-channel assinado com `CRC32C` na página compartilhada local da MCU.
pub fn write_dual_channel_sensor_shm(
    path: &Path,
    brake_state: BrakeState,
    samples: &[DualChannelTorqueSample; MCU_DOF_COUNT],
    bus_now_us: u64,
) -> Result<(), LocalSensorError> {
    write_dual_channel_sensor_shm_with_written_at(
        path,
        brake_state,
        samples,
        bus_now_us,
        current_unix_micros(),
    )
}

/// Grava um snapshot dual-channel especificando `written_at_us` (útil para testes de TOCTOU).
pub fn write_dual_channel_sensor_shm_with_written_at(
    path: &Path,
    brake_state: BrakeState,
    samples: &[DualChannelTorqueSample; MCU_DOF_COUNT],
    bus_now_us: u64,
    written_at_us: u64,
) -> Result<(), LocalSensorError> {
    if path.as_os_str().is_empty() {
        return Err(LocalSensorError::Unavailable(
            "caminho da página SHM dual-channel vazio".into(),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| {
            LocalSensorError::Unavailable(format!(
                "falha ao abrir SHM dual-channel em {}: {e}",
                path.display()
            ))
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    file.set_len(DUAL_CHANNEL_SHM_PAGE_BYTES as u64)
        .map_err(|e| {
            LocalSensorError::Unavailable(format!(
                "falha ao dimensionar SHM dual-channel em {}: {e}",
                path.display()
            ))
        })?;
    let encoded = encode_dual_channel_page(brake_state, samples, bus_now_us, written_at_us);
    write_shm_page(&file, &encoded).map_err(|e| {
        LocalSensorError::Unavailable(format!(
            "falha ao gravar SHM dual-channel em {}: {e}",
            path.display()
        ))
    })?;
    file.sync_data().map_err(|e| {
        LocalSensorError::Unavailable(format!(
            "falha ao sincronizar SHM dual-channel em {}: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Leitor fail-closed de memória compartilhada isolada do daemon MCU (`0o600`, `CRC32C`).
///
/// Rejeita qualquer leitura caso o arquivo SHM esteja ausente, truncado, corrompido ou
/// com idade superior a `max_wall_staleness_us` (padrão: `MAX_SAMPLE_AGE_US`).
pub struct SharedMemoryDualChannelSensorSource {
    path: PathBuf,
    max_wall_staleness_us: u64,
}

impl SharedMemoryDualChannelSensorSource {
    /// Abre a fonte SHM dual-channel com frescor estrito `MAX_SAMPLE_AGE_US` (`1_000 us`).
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self::open_with_max_staleness(path, MAX_SAMPLE_AGE_US)
    }

    /// Abre a fonte SHM dual-channel configurando a janela máxima de publicação em disco.
    ///
    /// A validação por junta contra `MAX_SAMPLE_AGE_US` permanece sempre obrigatória dentro
    /// de `SafetyLayer::verify_dual_channel`.
    pub fn open_with_max_staleness(path: impl Into<PathBuf>, max_wall_staleness_us: u64) -> Self {
        Self {
            path: path.into(),
            max_wall_staleness_us,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl LocalDualChannelSensorSource for SharedMemoryDualChannelSensorSource {
    fn read_dual_channel_snapshot(
        &self,
    ) -> Result<(BrakeState, [DualChannelTorqueSample; MCU_DOF_COUNT], u64), LocalSensorError> {
        let file = File::open(&self.path).map_err(|e| {
            LocalSensorError::Unavailable(format!(
                "SHM dual-channel inacessível em {}: {e}",
                self.path.display()
            ))
        })?;
        let meta = file.metadata().map_err(|e| {
            LocalSensorError::Unavailable(format!(
                "falha ao ler metadados da SHM dual-channel em {}: {e}",
                self.path.display()
            ))
        })?;
        if meta.len() != DUAL_CHANNEL_SHM_PAGE_BYTES as u64 {
            return Err(LocalSensorError::Corrupted(format!(
                "tamanho inválido da SHM dual-channel: esperado {DUAL_CHANNEL_SHM_PAGE_BYTES}, obtido {}",
                meta.len()
            )));
        }

        let mut buf = [0u8; DUAL_CHANNEL_SHM_PAGE_BYTES];
        read_shm_page(&file, &mut buf).map_err(|e| {
            LocalSensorError::Unavailable(format!(
                "falha ao ler página SHM dual-channel em {}: {e}",
                self.path.display()
            ))
        })?;

        let (brake_state, samples, bus_now_us, written_at_us) = decode_dual_channel_page(&buf)?;
        let now_us = current_unix_micros();
        if written_at_us > now_us.saturating_add(self.max_wall_staleness_us) {
            return Err(LocalSensorError::StaleBusSnapshot {
                age_us: u64::MAX,
                max_age_us: self.max_wall_staleness_us,
            });
        }
        let age_us = now_us.saturating_sub(written_at_us);
        if age_us > self.max_wall_staleness_us {
            return Err(LocalSensorError::StaleBusSnapshot {
                age_us,
                max_age_us: self.max_wall_staleness_us,
            });
        }

        Ok((brake_state, samples, bus_now_us))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nominal_samples(bus_now_us: u64) -> [DualChannelTorqueSample; MCU_DOF_COUNT] {
        std::array::from_fn(|i| {
            DualChannelTorqueSample::new_qdd(i as u8, 5.0, 500, 5.1, 510, bus_now_us - 100)
        })
    }

    #[test]
    fn shm_round_trip_and_corruption_detection_are_fail_closed() {
        let path =
            std::env::temp_dir().join(format!("arkhe-dc-shm-test-{}.bin", uuid::Uuid::new_v4()));
        let bus_now_us = 25_000;
        let samples = nominal_samples(bus_now_us);
        write_dual_channel_sensor_shm(&path, BrakeState::Released, &samples, bus_now_us)
            .expect("gravação SHM dual-channel");

        let source = SharedMemoryDualChannelSensorSource::open_with_max_staleness(&path, 5_000_000);
        let (brake, read_samples, read_bus_now_us) = source
            .read_dual_channel_snapshot()
            .expect("leitura SHM dual-channel");
        assert_eq!(brake, BrakeState::Released);
        assert_eq!(read_bus_now_us, bus_now_us);
        assert_eq!(read_samples[0], samples[0]);
        assert_eq!(read_samples[32], samples[32]);

        // Corrompe 1 byte no payload -> CRC32C deve falhar fechado.
        let mut bytes = std::fs::read(&path).expect("ler arquivo SHM");
        bytes[40] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("regravar SHM corrompida");
        assert!(matches!(
            source.read_dual_channel_snapshot(),
            Err(LocalSensorError::Corrupted(_))
        ));

        let _ = std::fs::remove_file(&path);
        assert!(matches!(
            source.read_dual_channel_snapshot(),
            Err(LocalSensorError::Unavailable(_))
        ));
    }

    #[test]
    fn shm_strict_mode_rejects_snapshot_older_than_max_sample_age_us() {
        let path =
            std::env::temp_dir().join(format!("arkhe-dc-shm-stale-{}.bin", uuid::Uuid::new_v4()));
        let bus_now_us = 50_000;
        let samples = nominal_samples(bus_now_us);
        let stale_written_at = current_unix_micros().saturating_sub(MAX_SAMPLE_AGE_US + 500);
        write_dual_channel_sensor_shm_with_written_at(
            &path,
            BrakeState::Released,
            &samples,
            bus_now_us,
            stale_written_at,
        )
        .expect("gravação SHM obsoleta");

        let strict_source = SharedMemoryDualChannelSensorSource::open(&path);
        assert!(matches!(
            strict_source.read_dual_channel_snapshot(),
            Err(LocalSensorError::StaleBusSnapshot {
                max_age_us: MAX_SAMPLE_AGE_US,
                ..
            })
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ethercat_bus_bridge_fails_closed_until_snapshot_is_published() {
        let bridge = EtherCatBusSensorBridge::new();
        assert!(matches!(
            bridge.read_dual_channel_snapshot(),
            Err(LocalSensorError::Unavailable(_))
        ));

        let bus_now_us = 10_000;
        let samples = nominal_samples(bus_now_us);
        bridge
            .publish_pdo_snapshot(BrakeState::Released, samples, bus_now_us)
            .expect("publicar snapshot PDO");
        let (brake, out, ts) = bridge
            .read_dual_channel_snapshot()
            .expect("ler snapshot publicado");
        assert_eq!(brake, BrakeState::Released);
        assert_eq!(ts, bus_now_us);
        assert_eq!(out[32].joint_index, 32);

        bridge.clear_snapshot();
        assert!(matches!(
            bridge.read_dual_channel_snapshot(),
            Err(LocalSensorError::Unavailable(_))
        ));
    }
}
