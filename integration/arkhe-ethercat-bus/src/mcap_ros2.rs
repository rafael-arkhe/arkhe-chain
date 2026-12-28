//! Gravador/reprodutor determinístico MCAP v0 (compatível com Foxglove Studio)
//! e ponte opcional ROS 2 DDS estritamente somente-leitura isolada do laço RT de 1 kHz.
//!
//! Garantias estruturais:
//! - Container MCAP v0 válido (`\x89MCAP0\r\n`, `Header`, `Schema`, `Channel`, `Message`,
//!   `DataEnd` com CRC32 IEEE-802.3, `Statistics`, `Footer` com CRC32 do sumário e magic final).
//! - Timestamps e `cycle_seq` estritamente monotônicos + digests BLAKE3 determinísticos
//!   verificáveis offline sem dependências externas pesadas.
//! - Ponte ROS 2 (`BoundedReadOnlyRos2Bridge`) isolada via fila bounded não-bloqueante:
//!   sob saturação ou contenção descarta quadros contabilizando `dropped_frames` sem jamais
//!   bloquear o produtor de 1 kHz, e rejeita fail-closed qualquer tentativa de comando/escrita.

use crate::actuators::DOF_COUNT;
use arkhe_ethercat_types::telemetry::{
    BusTelemetrySnapshot, McapChannelSchema, McapReplayError, McapReplaySummary,
    ReadOnlyRos2Bridge, RoboticsTelemetryFrame, Ros2BridgeError, Ros2BridgeMetrics,
    Ros2PublishedMessage, Ros2ReadOnlySink, TelemetrySeqlock, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
    MCAP_MAGIC, MCAP_PROFILE_ROBOTICS,
};
pub use arkhe_ethercat_types::telemetry::{
    DeterministicMcapReader, DeterministicMcapWriter, McapReadPolicy, MAX_MCAP_FILE_BYTES,
};
use arkhe_safety_core::{HardwareEStopState, SafetyPlane33Dof};
use serde::{
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MCAP_OP_HEADER: u8 = 0x01;
const MCAP_OP_FOOTER: u8 = 0x02;
const MCAP_OP_SCHEMA: u8 = 0x03;
const MCAP_OP_CHANNEL: u8 = 0x04;
const MCAP_OP_MESSAGE: u8 = 0x05;
const MCAP_OP_STATISTICS: u8 = 0x0B;
const MCAP_OP_DATA_END: u8 = 0x0F;

/// Cabeçalho fixo de qualquer registro MCAP v0: `opcode (1 B) + body_len (8 B)`.
const MCAP_RECORD_HEADER_BYTES: u64 = 1 + 8;
/// Cabeçalho fixo de payload em `MCAP_OP_MESSAGE`: `channel_id (2) + sequence (4) + log_time (8) + publish_time (8)`.
const MCAP_MESSAGE_HEADER_BYTES: u64 = 2 + 4 + 8 + 8;

const MCAP_LIBRARY_ID: &str = "arkhe-ethercat-bus/0.1.0";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Escreve `bytes` atomicamente em `path` usando arquivo temporário no mesmo diretório
/// (`<nome>.tmp.<pid>.<seq>`), `sync_all`, `fs::rename` e `fsync` do diretório pai,
/// removendo o temporário em caso de erro.
fn write_bytes_atomically(path: &Path, bytes: &[u8]) -> Result<(), McapReplayError> {
    let file_name = path.file_name().ok_or_else(|| {
        McapReplayError::Io("caminho MCAP inválido: nome de arquivo ausente".to_string())
    })?;
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        seq
    );
    let tmp_path = parent_dir.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(McapReplayError::Io(err.to_string()));
    }

    #[cfg(unix)]
    {
        let dir = File::open(parent_dir).map_err(|e| McapReplayError::Io(e.to_string()))?;
        dir.sync_all()
            .map_err(|e| McapReplayError::Io(e.to_string()))?;
    }

    Ok(())
}

/// Guardião AACA F0.1 que percorre o valor JSON inteiro validando ausência de chaves
/// duplicadas em qualquer nível de aninhamento (`HashSet<String>` escopado por objeto).
struct DuplicateKeyGuard<'a>(&'a mut Option<String>);

impl<'de> DeserializeSeed<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element_seed(DuplicateKeyGuard(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.contains(&key) {
                *self.0 = Some(key);
                return Err(de::Error::custom("chave JSON duplicada"));
            }
            seen.insert(key);
            map.next_value_seed(DuplicateKeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Decodifica um payload JSON de mensagem MCAP em modo estrito AACA F0.1,
/// rejeitando fail-closed UTF-8 inválido, chaves duplicadas em qualquer nível de objeto e bytes residuais.
fn decode_mcap_json_strict<T: DeserializeOwned>(payload: &[u8]) -> Result<T, McapReplayError> {
    let text = std::str::from_utf8(payload).map_err(|e| {
        McapReplayError::Serialization(format!("payload JSON com UTF-8 inválido (F0.1): {e}"))
    })?;
    let mut duplicate_key = None;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let scan = DuplicateKeyGuard(&mut duplicate_key).deserialize(&mut deserializer);
    if let Some(key) = duplicate_key {
        return Err(McapReplayError::DuplicateJsonKey(key));
    }
    scan.map_err(|e| McapReplayError::Serialization(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| McapReplayError::Serialization(e.to_string()))?;
    serde_json::from_str(text).map_err(|e| McapReplayError::Serialization(e.to_string()))
}

/// Constrói em tempo de compilação a tabela de consulta CRC-32 IEEE-802.3 (`[u32; 256]`).
const fn build_crc32_ieee_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Tabela de consulta estática `[u32; 256]` para CRC-32 IEEE-802.3 (`O(n)` tempo, `O(1)` espaço auxiliar).
const CRC32_IEEE_TABLE: [u32; 256] = build_crc32_ieee_table();

#[inline]
fn crc32_ieee_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[idx];
    }
    crc
}

/// Calcula CRC-32 IEEE-802.3 (polinômio refletido `0xEDB88320`) conforme especificação MCAP v0,
/// usando tabela estática `[u32; 256]` sem alocações por frame.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    !crc32_ieee_update(0xFFFF_FFFFu32, bytes)
}

/// Retorna os 3 schemas Foxglove/Arkhe canônicos (`/joint_states`, `/imu`, `/arkhe/safety_state`).
pub fn canonical_foxglove_schemas() -> [McapChannelSchema; 3] {
    McapChannelSchema::canonical_foxglove_schemas()
}

fn push_string(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_record(out: &mut Vec<u8>, opcode: u8, body: &[u8]) {
    out.push(opcode);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(body);
}

fn read_u16_le(slice: &[u8], cursor: &mut usize) -> Result<u16, McapReplayError> {
    let end = cursor
        .checked_add(2)
        .ok_or(McapReplayError::TruncatedRecord)?;
    let bytes: [u8; 2] = slice
        .get(*cursor..end)
        .ok_or(McapReplayError::TruncatedRecord)?
        .try_into()
        .map_err(|_| McapReplayError::TruncatedRecord)?;
    *cursor = end;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(slice: &[u8], cursor: &mut usize) -> Result<u32, McapReplayError> {
    let end = cursor
        .checked_add(4)
        .ok_or(McapReplayError::TruncatedRecord)?;
    let bytes: [u8; 4] = slice
        .get(*cursor..end)
        .ok_or(McapReplayError::TruncatedRecord)?
        .try_into()
        .map_err(|_| McapReplayError::TruncatedRecord)?;
    *cursor = end;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(slice: &[u8], cursor: &mut usize) -> Result<u64, McapReplayError> {
    let end = cursor
        .checked_add(8)
        .ok_or(McapReplayError::TruncatedRecord)?;
    let bytes: [u8; 8] = slice
        .get(*cursor..end)
        .ok_or(McapReplayError::TruncatedRecord)?
        .try_into()
        .map_err(|_| McapReplayError::TruncatedRecord)?;
    *cursor = end;
    Ok(u64::from_le_bytes(bytes))
}

fn read_string(slice: &[u8], cursor: &mut usize) -> Result<String, McapReplayError> {
    let len = read_u32_le(slice, cursor)? as usize;
    let end = cursor
        .checked_add(len)
        .ok_or(McapReplayError::TruncatedRecord)?;
    let raw = slice
        .get(*cursor..end)
        .ok_or(McapReplayError::TruncatedRecord)?;
    *cursor = end;
    String::from_utf8(raw.to_vec())
        .map_err(|e| McapReplayError::Serialization(format!("string UTF-8 inválida no MCAP: {e}")))
}

fn update_frames_hasher(
    hasher: &mut blake3::Hasher,
    channel_id: u16,
    sequence: u32,
    log_time_ns: u64,
    publish_time_ns: u64,
    payload: &[u8],
) {
    hasher.update(&channel_id.to_le_bytes());
    hasher.update(&sequence.to_le_bytes());
    hasher.update(&log_time_ns.to_le_bytes());
    hasher.update(&publish_time_ns.to_le_bytes());
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
}

/// Gravador determinístico de episódios robóticos em formato MCAP v0 / Foxglove.
pub struct McapEpisodeWriter {
    episode_id: String,
    schema: McapChannelSchema,
    max_file_bytes: u64,
    buffer: Vec<u8>,
    frames_hasher: blake3::Hasher,
    frame_count: u64,
    first_timestamp_ns: Option<u64>,
    last_log_time_ns: Option<u64>,
    last_publish_time_ns: Option<u64>,
    first_cycle_seq: Option<u64>,
    last_cycle_seq: Option<u64>,
}

impl McapEpisodeWriter {
    /// Overhead fixo em bytes gravado na finalização do container MCAP v0:
    /// `DataEnd` (13 B) + `Statistics` (65 B) + `Footer` (29 B) + `MCAP_MAGIC` final (8 B) = 115 B.
    pub const FIXED_TRAILER_BYTES: u64 = 13 + 65 + 29 + (MCAP_MAGIC.len() as u64);

    /// Cria um gravador determinístico usando o esquema canônico [`McapChannelSchema::canonical_robotics_telemetry`]
    /// e o teto padrão [`MAX_MCAP_FILE_BYTES`].
    pub fn new_canonical(episode_id: impl Into<String>) -> Result<Self, McapReplayError> {
        Self::with_schema_and_max_bytes(
            episode_id,
            McapChannelSchema::canonical_robotics_telemetry(),
            MAX_MCAP_FILE_BYTES,
        )
    }

    /// Cria um gravador determinístico usando o esquema canônico e teto explícito de bytes
    /// (limitado fail-closed a [`MAX_MCAP_FILE_BYTES`]).
    pub fn with_max_bytes(
        episode_id: impl Into<String>,
        max_file_bytes: u64,
    ) -> Result<Self, McapReplayError> {
        Self::with_schema_and_max_bytes(
            episode_id,
            McapChannelSchema::canonical_robotics_telemetry(),
            max_file_bytes,
        )
    }

    /// Cria um gravador determinístico com esquema/tópico MCAP explícito e teto padrão [`MAX_MCAP_FILE_BYTES`].
    pub fn with_schema(
        episode_id: impl Into<String>,
        schema: McapChannelSchema,
    ) -> Result<Self, McapReplayError> {
        Self::with_schema_and_max_bytes(episode_id, schema, MAX_MCAP_FILE_BYTES)
    }

    /// Cria um gravador determinístico com esquema/tópico MCAP e teto de bytes explícitos
    /// (limitado fail-closed a [`MAX_MCAP_FILE_BYTES`]).
    pub fn with_schema_and_max_bytes(
        episode_id: impl Into<String>,
        schema: McapChannelSchema,
        max_file_bytes: u64,
    ) -> Result<Self, McapReplayError> {
        let max_file_bytes = max_file_bytes.min(MAX_MCAP_FILE_BYTES);
        let episode_id = episode_id.into();
        if episode_id.trim().is_empty() {
            return Err(McapReplayError::InvalidSchema(
                "episode_id não pode ser vazio".into(),
            ));
        }
        if schema.schema_id == 0 || schema.channel_id == 0 {
            return Err(McapReplayError::InvalidSchema(
                "schema_id e channel_id devem ser >= 1".into(),
            ));
        }
        if !schema.topic.starts_with('/') || schema.topic.len() < 2 {
            return Err(McapReplayError::InvalidSchema(format!(
                "tópico MCAP deve iniciar com '/': {}",
                schema.topic
            )));
        }

        let mut buffer = Vec::with_capacity(4096);
        // 1. Magic inicial MCAP0
        buffer.extend_from_slice(&MCAP_MAGIC);

        // 2. Registro Header (0x01)
        let mut header_body = Vec::new();
        push_string(&mut header_body, MCAP_PROFILE_ROBOTICS);
        push_string(&mut header_body, MCAP_LIBRARY_ID);
        push_record(&mut buffer, MCAP_OP_HEADER, &header_body);

        // 3. Registro Schema (0x03)
        let mut schema_body = Vec::new();
        schema_body.extend_from_slice(&schema.schema_id.to_le_bytes());
        push_string(&mut schema_body, &schema.schema_name);
        push_string(&mut schema_body, &schema.schema_encoding);
        push_bytes(&mut schema_body, schema.schema_data.as_bytes());
        push_record(&mut buffer, MCAP_OP_SCHEMA, &schema_body);

        // 4. Registro Channel (0x04) com metadados ordenados deterministicamente
        let mut metadata = BTreeMap::new();
        metadata.insert("episode_id", episode_id.as_str());
        metadata.insert("isolation", "readonly-observability");
        let mut meta_bytes = Vec::new();
        for (k, v) in metadata {
            push_string(&mut meta_bytes, k);
            push_string(&mut meta_bytes, v);
        }
        let mut channel_body = Vec::new();
        channel_body.extend_from_slice(&schema.channel_id.to_le_bytes());
        channel_body.extend_from_slice(&schema.schema_id.to_le_bytes());
        push_string(&mut channel_body, &schema.topic);
        push_string(&mut channel_body, &schema.message_encoding);
        channel_body.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
        channel_body.extend_from_slice(&meta_bytes);
        push_record(&mut buffer, MCAP_OP_CHANNEL, &channel_body);

        let min_required_bytes = (buffer.len() as u64)
            .checked_add(Self::FIXED_TRAILER_BYTES)
            .ok_or(McapReplayError::FileTooLarge {
                actual: u64::MAX,
                max: max_file_bytes,
            })?;
        if min_required_bytes > max_file_bytes {
            return Err(McapReplayError::FileTooLarge {
                actual: min_required_bytes,
                max: max_file_bytes,
            });
        }

        let mut frames_hasher = blake3::Hasher::new();
        frames_hasher.update(b"arkhe-mcap-frames-v1:");
        frames_hasher.update(episode_id.as_bytes());
        frames_hasher.update(b":");
        frames_hasher.update(schema.topic.as_bytes());

        Ok(Self {
            episode_id,
            schema,
            max_file_bytes,
            buffer,
            frames_hasher,
            frame_count: 0,
            first_timestamp_ns: None,
            last_log_time_ns: None,
            last_publish_time_ns: None,
            first_cycle_seq: None,
            last_cycle_seq: None,
        })
    }

    /// Retorna o teto máximo efetivo de bytes configurado para o container MCAP final.
    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }

    /// Valida e grava um [`TelemetrySampleBundle`] (33 juntas finitas e IMU opcional finita)
    /// como um [`RoboticsTelemetryFrame`] no contêiner MCAP v0 unificado.
    pub fn record_sample_bundle(
        &mut self,
        sample: &TelemetrySampleBundle,
    ) -> Result<(), McapReplayError> {
        validate_bus_snapshot_for_export(&sample.bus)?;
        if let Some(imu) = sample.imu.as_ref() {
            if !imu.is_finite() {
                return Err(McapReplayError::Serialization(
                    "telemetria contém valor não finito (NaN/Inf) em imu".to_string(),
                ));
            }
        }
        let frame = RoboticsTelemetryFrame::from_snapshot(
            self.episode_id.clone(),
            sample.log_time_ns,
            sample.publish_time_ns,
            sample.bus.clone(),
        );
        self.record_frame(&frame)
    }

    /// Finaliza o episódio e grava os bytes MCAP v0 atomicamente no caminho de arquivo informado
    /// (arquivo temporário no mesmo diretório + `sync_all` + `rename` atômico + `fsync` do diretório pai).
    pub fn finish_to_path(self, path: &Path) -> Result<McapReplaySummary, McapReplayError> {
        let (bytes, summary) = self.finish()?;
        write_bytes_atomically(path, &bytes)?;
        Ok(summary)
    }
}

impl DeterministicMcapWriter for McapEpisodeWriter {
    fn channel_schema(&self) -> &McapChannelSchema {
        &self.schema
    }

    fn record_frame(&mut self, frame: &RoboticsTelemetryFrame) -> Result<(), McapReplayError> {
        if frame.episode_id != self.episode_id {
            return Err(McapReplayError::Serialization(format!(
                "episode_id divergente: esperado '{}', recebido '{}'",
                self.episode_id, frame.episode_id
            )));
        }
        frame.snapshot.validate_finite()?;
        if let Some(prev_log) = self.last_log_time_ns {
            if frame.log_time_ns < prev_log {
                return Err(McapReplayError::NonMonotonicTimestamp {
                    previous_ns: prev_log,
                    current_ns: frame.log_time_ns,
                });
            }
        }
        if let Some(prev_pub) = self.last_publish_time_ns {
            if frame.publish_time_ns < prev_pub {
                return Err(McapReplayError::NonMonotonicTimestamp {
                    previous_ns: prev_pub,
                    current_ns: frame.publish_time_ns,
                });
            }
        }
        if let Some(prev_seq) = self.last_cycle_seq {
            if frame.cycle_seq < prev_seq {
                return Err(McapReplayError::NonMonotonicCycleSeq {
                    previous_seq: prev_seq,
                    current_seq: frame.cycle_seq,
                });
            }
        }

        let payload =
            serde_json::to_vec(frame).map_err(|e| McapReplayError::Serialization(e.to_string()))?;
        let sequence = u32::try_from(self.frame_count).map_err(|_| {
            McapReplayError::Serialization("limite u32 de sequência MCAP excedido".into())
        })?;

        let msg_record_bytes = MCAP_RECORD_HEADER_BYTES
            .checked_add(MCAP_MESSAGE_HEADER_BYTES)
            .and_then(|n| n.checked_add(payload.len() as u64))
            .ok_or(McapReplayError::FileTooLarge {
                actual: u64::MAX,
                max: self.max_file_bytes,
            })?;
        let projected_total = (self.buffer.len() as u64)
            .checked_add(msg_record_bytes)
            .and_then(|n| n.checked_add(Self::FIXED_TRAILER_BYTES))
            .ok_or(McapReplayError::FileTooLarge {
                actual: u64::MAX,
                max: self.max_file_bytes,
            })?;
        if projected_total > self.max_file_bytes {
            return Err(McapReplayError::FileTooLarge {
                actual: projected_total,
                max: self.max_file_bytes,
            });
        }

        let mut msg_body = Vec::with_capacity(22 + payload.len());
        msg_body.extend_from_slice(&self.schema.channel_id.to_le_bytes());
        msg_body.extend_from_slice(&sequence.to_le_bytes());
        msg_body.extend_from_slice(&frame.log_time_ns.to_le_bytes());
        msg_body.extend_from_slice(&frame.publish_time_ns.to_le_bytes());
        msg_body.extend_from_slice(&payload);
        push_record(&mut self.buffer, MCAP_OP_MESSAGE, &msg_body);

        update_frames_hasher(
            &mut self.frames_hasher,
            self.schema.channel_id,
            sequence,
            frame.log_time_ns,
            frame.publish_time_ns,
            &payload,
        );

        self.frame_count = self.frame_count.saturating_add(1);
        if self.first_timestamp_ns.is_none() {
            self.first_timestamp_ns = Some(frame.log_time_ns);
        }
        if self.first_cycle_seq.is_none() {
            self.first_cycle_seq = Some(frame.cycle_seq);
        }
        self.last_log_time_ns = Some(frame.log_time_ns);
        self.last_publish_time_ns = Some(frame.publish_time_ns);
        self.last_cycle_seq = Some(frame.cycle_seq);
        Ok(())
    }

    fn finish(mut self) -> Result<(Vec<u8>, McapReplaySummary), McapReplayError> {
        if self.frame_count == 0 {
            return Err(McapReplayError::EmptyEpisode);
        }
        let projected_final = (self.buffer.len() as u64)
            .checked_add(Self::FIXED_TRAILER_BYTES)
            .ok_or(McapReplayError::FileTooLarge {
                actual: u64::MAX,
                max: self.max_file_bytes,
            })?;
        if projected_final > self.max_file_bytes {
            return Err(McapReplayError::FileTooLarge {
                actual: projected_final,
                max: self.max_file_bytes,
            });
        }
        let first_timestamp_ns = self.first_timestamp_ns.unwrap_or(0);
        let last_timestamp_ns = self.last_log_time_ns.unwrap_or(0);
        let first_cycle_seq = self.first_cycle_seq.unwrap_or(0);
        let last_cycle_seq = self.last_cycle_seq.unwrap_or(0);

        // 5. Registro DataEnd (0x0F) com CRC32 IEEE-802.3 de toda a seção de dados até aqui
        let data_crc = crc32_ieee(&self.buffer);
        push_record(&mut self.buffer, MCAP_OP_DATA_END, &data_crc.to_le_bytes());

        // 6. Seção Summary: registro Statistics (0x0B)
        let summary_start = self.buffer.len() as u64;
        let mut stats_body = Vec::with_capacity(64);
        stats_body.extend_from_slice(&self.frame_count.to_le_bytes()); // message_count
        stats_body.extend_from_slice(&1u16.to_le_bytes()); // schema_count
        stats_body.extend_from_slice(&1u32.to_le_bytes()); // channel_count
        stats_body.extend_from_slice(&0u32.to_le_bytes()); // attachment_count
        stats_body.extend_from_slice(&0u32.to_le_bytes()); // metadata_count
        stats_body.extend_from_slice(&0u32.to_le_bytes()); // chunk_count
        stats_body.extend_from_slice(&first_timestamp_ns.to_le_bytes()); // message_start_time
        stats_body.extend_from_slice(&last_timestamp_ns.to_le_bytes()); // message_end_time
                                                                        // channel_message_counts: Map<u16, u64> (1 entrada = 10 bytes)
        stats_body.extend_from_slice(&10u32.to_le_bytes());
        stats_body.extend_from_slice(&self.schema.channel_id.to_le_bytes());
        stats_body.extend_from_slice(&self.frame_count.to_le_bytes());
        push_record(&mut self.buffer, MCAP_OP_STATISTICS, &stats_body);

        // 7. Registro Footer (0x02): summary_start + summary_offset_start + summary_crc
        let summary_offset_start: u64 = 0;
        let mut footer_prefix = [0u8; 25];
        footer_prefix[0] = MCAP_OP_FOOTER;
        footer_prefix[1..9].copy_from_slice(&20u64.to_le_bytes());
        footer_prefix[9..17].copy_from_slice(&summary_start.to_le_bytes());
        footer_prefix[17..25].copy_from_slice(&summary_offset_start.to_le_bytes());

        let summary_crc = {
            let crc = crc32_ieee_update(0xFFFF_FFFFu32, &self.buffer[(summary_start as usize)..]);
            !crc32_ieee_update(crc, &footer_prefix)
        };

        self.buffer.extend_from_slice(&footer_prefix);
        self.buffer.extend_from_slice(&summary_crc.to_le_bytes());

        // 8. Magic final MCAP0
        self.buffer.extend_from_slice(&MCAP_MAGIC);

        if (self.buffer.len() as u64) > self.max_file_bytes {
            return Err(McapReplayError::FileTooLarge {
                actual: self.buffer.len() as u64,
                max: self.max_file_bytes,
            });
        }

        let frames_digest_blake3 = *self.frames_hasher.finalize().as_bytes();
        let container_digest_blake3 = *blake3::hash(&self.buffer).as_bytes();

        let summary = McapReplaySummary {
            episode_id: self.episode_id,
            topic: self.schema.topic,
            frame_count: self.frame_count,
            first_timestamp_ns,
            last_timestamp_ns,
            first_cycle_seq,
            last_cycle_seq,
            frames_digest_blake3,
            container_digest_blake3,
            unverified_crc: false,
        };

        Ok((self.buffer, summary))
    }
}

/// Estado da máquina de estados de seções MCAP v0 no leitor (`O(1)` por registro).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McapSectionState {
    /// Aguarda obrigatoriamente o registro inicial `Header` (0x01).
    ExpectHeader,
    /// Seção de dados ativa: aceita `Schema`, `Channel`, `Message`, registros opcionais
    /// desconhecidos e encerra em `DataEnd` (0x0F).
    InData,
    /// Seção de sumário ativa (após `DataEnd`): aceita um único `Statistics`, registros
    /// opcionais desconhecidos de sumário e encerra em `Footer` (0x02).
    InSummary,
    /// Após `Footer` (0x02): nenhum registro adicional é permitido antes do magic final.
    Done,
}

/// Leitor/reprodutor determinístico offline de episódios em formato MCAP v0 / Foxglove.
///
/// Invariantes fail-closed:
/// - Impõe máquina de estados estrita de seções (`Header` -> `Data` -> `DataEnd` -> `Summary` -> `Footer` -> `EOF`),
///   rejeitando com [`McapReplayError::OutOfOrderRecord`] injeção de `Message`/dados após `DataEnd` e registros duplicados ou fora de ordem.
/// - Exige CRC-32 IEEE-802.3 não-zero e estritamente válido em `DataEnd` e `Footer` (`summary_end`).
/// - Rejeita payloads JSON com chaves duplicadas em qualquer nível de aninhamento (AACA F0.1).
/// - Exige arquivo regular (`metadata().is_file()`) e aplica teto estrito de bytes na leitura
///   para evitar TOCTOU e exaustão de memória (OOM).
pub struct McapEpisodeReader {
    bytes: Vec<u8>,
    policy: McapReadPolicy,
}

impl McapEpisodeReader {
    /// Cria um leitor a partir de bytes MCAP v0 em memória usando a política padrão [`McapReadPolicy::Strict`].
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
            policy: McapReadPolicy::Strict,
        }
    }

    /// Cria um leitor em memória explicitamente autorizado a auditar gravações legadas com CRC=0
    /// (`McapReadPolicy::LegacyOptionalCrc`), mantendo F0.1 e limite `MAX_MCAP_FILE_BYTES`.
    pub fn from_bytes_allow_unverified_crc(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
            policy: McapReadPolicy::LegacyOptionalCrc,
        }
    }

    /// Carrega um container MCAP v0 diretamente do sistema de arquivos para replay offline,
    /// aplicando o limite padrão [`MAX_MCAP_FILE_BYTES`] (64 MiB) e política [`McapReadPolicy::Strict`].
    pub fn from_path(path: &Path) -> Result<Self, McapReplayError> {
        Self::from_path_with_limit_and_policy(path, MAX_MCAP_FILE_BYTES, McapReadPolicy::Strict)
    }

    /// Carrega um container MCAP v0 do sistema de arquivos impondo invariantes fail-closed:
    /// apenas arquivos regulares (`NonRegularFile`) cujo tamanho não exceda `max_bytes`
    /// (`FileTooLarge`), com leitura limitada para prevenir TOCTOU/OOM e política [`McapReadPolicy::Strict`].
    pub fn from_path_with_limit(path: &Path, max_bytes: u64) -> Result<Self, McapReplayError> {
        Self::from_path_with_limit_and_policy(path, max_bytes, McapReadPolicy::Strict)
    }

    /// Carrega um container MCAP v0 do sistema de arquivos aplicando a política de leitura informada,
    /// exigindo arquivo regular (`NonRegularFile`) e respeitando o limite [`MAX_MCAP_FILE_BYTES`].
    pub fn from_path_with_policy(
        path: &Path,
        policy: McapReadPolicy,
    ) -> Result<Self, McapReplayError> {
        Self::from_path_with_limit_and_policy(path, MAX_MCAP_FILE_BYTES, policy)
    }

    /// Carrega um container MCAP v0 do sistema de arquivos aplicando limite explícito de bytes e
    /// política de verificação CRC-32, exigindo arquivo regular (`NonRegularFile`) e leitura limitada.
    pub fn from_path_with_limit_and_policy(
        path: &Path,
        max_bytes: u64,
        policy: McapReadPolicy,
    ) -> Result<Self, McapReplayError> {
        let file = File::open(path).map_err(|e| McapReplayError::Io(e.to_string()))?;
        let metadata = file
            .metadata()
            .map_err(|e| McapReplayError::Io(e.to_string()))?;
        if !metadata.is_file() {
            return Err(McapReplayError::NonRegularFile);
        }
        let file_len = metadata.len();
        if file_len > max_bytes {
            return Err(McapReplayError::FileTooLarge {
                actual: file_len,
                max: max_bytes,
            });
        }
        let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| McapReplayError::Io(e.to_string()))?;
        if (bytes.len() as u64) > max_bytes {
            return Err(McapReplayError::FileTooLarge {
                actual: bytes.len() as u64,
                max: max_bytes,
            });
        }
        Ok(Self { bytes, policy })
    }

    /// Carrega um container MCAP v0 explicitamente autorizado a auditar gravações legadas com CRC=0
    /// (`McapReadPolicy::LegacyOptionalCrc`), mantendo F0.1, verificação de arquivo regular e `MAX_MCAP_FILE_BYTES`.
    pub fn from_path_allow_unverified_crc(path: &Path) -> Result<Self, McapReplayError> {
        Self::from_path_with_policy(path, McapReadPolicy::LegacyOptionalCrc)
    }

    /// Habilita explicitamente a política legada [`McapReadPolicy::LegacyOptionalCrc`] nesta instância
    /// para auditoria de gravações externas com CRC=0.
    pub fn allow_unverified_crc(mut self) -> Self {
        self.policy = McapReadPolicy::LegacyOptionalCrc;
        self
    }

    /// Retorna a política de leitura ativa neste leitor MCAP.
    pub fn policy(&self) -> McapReadPolicy {
        self.policy
    }
}

impl DeterministicMcapReader for McapEpisodeReader {
    fn replay_frames(
        &self,
    ) -> Result<(Vec<RoboticsTelemetryFrame>, McapReplaySummary), McapReplayError> {
        if (self.bytes.len() as u64) > MAX_MCAP_FILE_BYTES {
            return Err(McapReplayError::FileTooLarge {
                actual: self.bytes.len() as u64,
                max: MAX_MCAP_FILE_BYTES,
            });
        }
        if self.bytes.len() < MCAP_MAGIC.len() * 2 {
            return Err(McapReplayError::InvalidMagic);
        }
        if self.bytes[..MCAP_MAGIC.len()] != MCAP_MAGIC
            || self.bytes[self.bytes.len() - MCAP_MAGIC.len()..] != MCAP_MAGIC
        {
            return Err(McapReplayError::InvalidMagic);
        }

        let end_without_trailing_magic = self.bytes.len() - MCAP_MAGIC.len();
        let mut cursor = MCAP_MAGIC.len();

        let mut section_state = McapSectionState::ExpectHeader;
        let mut unverified_crc = false;
        let mut stats_message_count: Option<u64> = None;

        let mut registered_schemas: BTreeMap<u16, String> = BTreeMap::new();
        let mut registered_channels: BTreeMap<u16, (u16, String)> = BTreeMap::new();
        let mut frames = Vec::new();
        let mut frames_hasher: Option<blake3::Hasher> = None;
        let mut episode_id: Option<String> = None;
        let mut primary_topic: Option<String> = None;
        let mut last_log_time_ns: Option<u64> = None;
        let mut last_publish_time_ns: Option<u64> = None;
        let mut last_cycle_seq: Option<u64> = None;

        while cursor < end_without_trailing_magic {
            let record_start = cursor;
            let opcode = *self
                .bytes
                .get(cursor)
                .ok_or(McapReplayError::TruncatedRecord)?;
            cursor += 1;
            let body_len = read_u64_le(&self.bytes, &mut cursor)? as usize;
            let body_end = cursor
                .checked_add(body_len)
                .ok_or(McapReplayError::TruncatedRecord)?;
            if body_end > end_without_trailing_magic {
                return Err(McapReplayError::TruncatedRecord);
            }
            let body = &self.bytes[cursor..body_end];
            cursor = body_end;

            match section_state {
                McapSectionState::ExpectHeader => {
                    if opcode != MCAP_OP_HEADER {
                        return Err(McapReplayError::OutOfOrderRecord {
                            opcode,
                            expected_section: "header",
                        });
                    }
                }
                McapSectionState::InData => {
                    if matches!(opcode, MCAP_OP_HEADER | MCAP_OP_STATISTICS | MCAP_OP_FOOTER) {
                        return Err(McapReplayError::OutOfOrderRecord {
                            opcode,
                            expected_section: "data",
                        });
                    }
                }
                McapSectionState::InSummary => {
                    if matches!(
                        opcode,
                        MCAP_OP_HEADER
                            | MCAP_OP_SCHEMA
                            | MCAP_OP_CHANNEL
                            | MCAP_OP_MESSAGE
                            | MCAP_OP_DATA_END
                    ) || (opcode == MCAP_OP_STATISTICS && stats_message_count.is_some())
                    {
                        return Err(McapReplayError::OutOfOrderRecord {
                            opcode,
                            expected_section: "summary",
                        });
                    }
                }
                McapSectionState::Done => {
                    return Err(McapReplayError::OutOfOrderRecord {
                        opcode,
                        expected_section: "eof",
                    });
                }
            }

            match opcode {
                MCAP_OP_HEADER => {
                    let mut c = 0;
                    let _profile = read_string(body, &mut c)?;
                    let _library = read_string(body, &mut c)?;
                    section_state = McapSectionState::InData;
                }
                MCAP_OP_SCHEMA => {
                    let mut c = 0;
                    let schema_id = read_u16_le(body, &mut c)?;
                    let schema_name = read_string(body, &mut c)?;
                    let _encoding = read_string(body, &mut c)?;
                    let data_len = read_u32_le(body, &mut c)? as usize;
                    if c.checked_add(data_len).is_none_or(|e| e > body.len()) {
                        return Err(McapReplayError::TruncatedRecord);
                    }
                    registered_schemas.insert(schema_id, schema_name);
                }
                MCAP_OP_CHANNEL => {
                    let mut c = 0;
                    let channel_id = read_u16_le(body, &mut c)?;
                    let schema_id = read_u16_le(body, &mut c)?;
                    if !registered_schemas.contains_key(&schema_id) {
                        return Err(McapReplayError::InvalidSchema(format!(
                            "canal {channel_id} referencia schema_id desconhecido {schema_id}"
                        )));
                    }
                    let topic = read_string(body, &mut c)?;
                    let _msg_encoding = read_string(body, &mut c)?;
                    let meta_len = read_u32_le(body, &mut c)? as usize;
                    if c.checked_add(meta_len).is_none_or(|e| e > body.len()) {
                        return Err(McapReplayError::TruncatedRecord);
                    }
                    if primary_topic.is_none() {
                        primary_topic = Some(topic.clone());
                    }
                    registered_channels.insert(channel_id, (schema_id, topic));
                }
                MCAP_OP_MESSAGE => {
                    let mut c = 0;
                    let channel_id = read_u16_le(body, &mut c)?;
                    let Some((_, topic)) = registered_channels.get(&channel_id) else {
                        return Err(McapReplayError::UnknownChannel { channel_id });
                    };
                    let sequence = read_u32_le(body, &mut c)?;
                    let log_time_ns = read_u64_le(body, &mut c)?;
                    let publish_time_ns = read_u64_le(body, &mut c)?;
                    let payload = &body[c..];

                    if let Some(prev_log) = last_log_time_ns {
                        if log_time_ns < prev_log {
                            return Err(McapReplayError::NonMonotonicTimestamp {
                                previous_ns: prev_log,
                                current_ns: log_time_ns,
                            });
                        }
                    }
                    if let Some(prev_pub) = last_publish_time_ns {
                        if publish_time_ns < prev_pub {
                            return Err(McapReplayError::NonMonotonicTimestamp {
                                previous_ns: prev_pub,
                                current_ns: publish_time_ns,
                            });
                        }
                    }

                    let frame: RoboticsTelemetryFrame = decode_mcap_json_strict(payload)?;
                    frame.snapshot.validate_finite()?;

                    if let Some(prev_seq) = last_cycle_seq {
                        if frame.cycle_seq < prev_seq {
                            return Err(McapReplayError::NonMonotonicCycleSeq {
                                previous_seq: prev_seq,
                                current_seq: frame.cycle_seq,
                            });
                        }
                    }

                    if episode_id.is_none() {
                        let mut hasher = blake3::Hasher::new();
                        hasher.update(b"arkhe-mcap-frames-v1:");
                        hasher.update(frame.episode_id.as_bytes());
                        hasher.update(b":");
                        hasher.update(topic.as_bytes());
                        frames_hasher = Some(hasher);
                        episode_id = Some(frame.episode_id.clone());
                    } else if episode_id.as_deref() != Some(frame.episode_id.as_str()) {
                        return Err(McapReplayError::Serialization(
                            "múltiplos episode_id no mesmo container MCAP".into(),
                        ));
                    }

                    if let Some(hasher) = frames_hasher.as_mut() {
                        update_frames_hasher(
                            hasher,
                            channel_id,
                            sequence,
                            log_time_ns,
                            publish_time_ns,
                            payload,
                        );
                    }

                    last_log_time_ns = Some(log_time_ns);
                    last_publish_time_ns = Some(publish_time_ns);
                    last_cycle_seq = Some(frame.cycle_seq);
                    frames.push(frame);
                }
                MCAP_OP_DATA_END => {
                    let mut c = 0;
                    let expected_crc = read_u32_le(body, &mut c)?;
                    if expected_crc == 0 {
                        match self.policy {
                            McapReadPolicy::Strict => {
                                return Err(McapReplayError::MissingChecksum {
                                    section: "data_end",
                                });
                            }
                            McapReadPolicy::LegacyOptionalCrc => {
                                unverified_crc = true;
                            }
                        }
                    } else {
                        let actual_crc = crc32_ieee(&self.bytes[..record_start]);
                        if expected_crc != actual_crc {
                            return Err(McapReplayError::ChecksumMismatch {
                                expected: expected_crc,
                                actual: actual_crc,
                            });
                        }
                    }
                    section_state = McapSectionState::InSummary;
                }
                MCAP_OP_STATISTICS => {
                    let mut c = 0;
                    let msg_count = read_u64_le(body, &mut c)?;
                    stats_message_count = Some(msg_count);
                }
                MCAP_OP_FOOTER => {
                    let mut c = 0;
                    let summary_start = read_u64_le(body, &mut c)? as usize;
                    let _summary_offset_start = read_u64_le(body, &mut c)?;
                    let expected_summary_crc = read_u32_le(body, &mut c)?;
                    let crc_end = record_start + 1 + 8 + 16;
                    if summary_start > crc_end || crc_end > self.bytes.len() {
                        return Err(McapReplayError::TruncatedRecord);
                    }
                    if expected_summary_crc == 0 {
                        match self.policy {
                            McapReadPolicy::Strict => {
                                return Err(McapReplayError::MissingChecksum {
                                    section: "summary_end",
                                });
                            }
                            McapReadPolicy::LegacyOptionalCrc => {
                                unverified_crc = true;
                            }
                        }
                    } else {
                        let actual_summary_crc = crc32_ieee(&self.bytes[summary_start..crc_end]);
                        if expected_summary_crc != actual_summary_crc {
                            return Err(McapReplayError::ChecksumMismatch {
                                expected: expected_summary_crc,
                                actual: actual_summary_crc,
                            });
                        }
                    }
                    section_state = McapSectionState::Done;
                }
                _ => {
                    // Ignora registros opcionais desconhecidos mantendo validação estrutural.
                }
            }
        }

        if section_state != McapSectionState::Done {
            return Err(McapReplayError::TruncatedRecord);
        }
        if frames.is_empty() {
            return Err(McapReplayError::EmptyEpisode);
        }
        if let Some(expected) = stats_message_count {
            let actual = frames.len() as u64;
            if expected != actual {
                return Err(McapReplayError::MessageCountMismatch { expected, actual });
            }
        }

        let first = &frames[0];
        let last = frames.last().ok_or(McapReplayError::EmptyEpisode)?;
        let frames_digest_blake3 = *frames_hasher
            .ok_or(McapReplayError::EmptyEpisode)?
            .finalize()
            .as_bytes();
        let container_digest_blake3 = *blake3::hash(&self.bytes).as_bytes();

        let summary = McapReplaySummary {
            episode_id: episode_id.unwrap_or_default(),
            topic: primary_topic.unwrap_or_else(|| DEFAULT_FOXGLOVE_TELEMETRY_TOPIC.to_string()),
            frame_count: frames.len() as u64,
            first_timestamp_ns: first.log_time_ns,
            last_timestamp_ns: last.log_time_ns,
            first_cycle_seq: first.cycle_seq,
            last_cycle_seq: last.cycle_seq,
            frames_digest_blake3,
            container_digest_blake3,
            unverified_crc,
        };

        Ok((frames, summary))
    }
}

/// Coletor em memória para inspeção e testes da ponte ROS 2 somente-leitura.
#[derive(Default)]
pub struct InMemoryRos2ReadOnlySink {
    messages: Mutex<Vec<Ros2PublishedMessage>>,
    simulated_publish_delay: Duration,
}

impl InMemoryRos2ReadOnlySink {
    /// Cria um coletor imediato (sem latência artificial).
    pub fn new() -> Self {
        Self::with_delay(Duration::ZERO)
    }

    /// Cria um coletor com atraso artificial por mensagem (útil para testar saturação da fila bounded).
    pub fn with_delay(delay: Duration) -> Self {
        Self {
            messages: Mutex::new(Vec::new()),
            simulated_publish_delay: delay,
        }
    }

    /// Retorna cópia das mensagens publicadas até o momento.
    pub fn published_messages(&self) -> Vec<Ros2PublishedMessage> {
        self.messages
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl Ros2ReadOnlySink for InMemoryRos2ReadOnlySink {
    fn publish_readonly(&self, message: Ros2PublishedMessage) {
        if !self.simulated_publish_delay.is_zero() {
            thread::sleep(self.simulated_publish_delay);
        }
        if let Ok(mut guard) = self.messages.lock() {
            guard.push(message);
        }
    }
}

struct SharedRos2BridgeState {
    topic: String,
    dds_domain_id: u32,
    capacity: usize,
    queue: Mutex<VecDeque<RoboticsTelemetryFrame>>,
    notify: Condvar,
    closed: AtomicBool,
    enqueued_frames: AtomicU64,
    published_frames: AtomicU64,
    dropped_frames: AtomicU64,
    rejected_write_attempts: AtomicU64,
}

/// Ponte opcional ROS 2 DDS estritamente somente-leitura, isolada do laço determinístico de 1 kHz.
///
/// - Usa fila bounded pré-dimensionada com `try_lock()` no produtor: sob saturação ou contenção
///   descarta o quadro e incrementa `dropped_frames` sem nunca bloquear o produtor de 1 kHz.
/// - Um worker dedicado fora do caminho crítico EtherCAT/MCU drena a fila e publica no
///   [`Ros2ReadOnlySink`].
/// - Qualquer tentativa de comando/escrita via [`ReadOnlyRos2Bridge::reject_actuator_write`] é
///   bloqueada fail-closed e contabilizada em `rejected_write_attempts`.
pub struct BoundedReadOnlyRos2Bridge {
    shared: Arc<SharedRos2BridgeState>,
    worker: Option<JoinHandle<()>>,
}

impl BoundedReadOnlyRos2Bridge {
    /// Cria e inicia a ponte ROS 2 somente-leitura com fila bounded fixa e worker isolado.
    pub fn new(
        topic: impl Into<String>,
        dds_domain_id: u32,
        queue_capacity: usize,
        sink: Arc<dyn Ros2ReadOnlySink>,
    ) -> Result<Self, Ros2BridgeError> {
        let topic = topic.into();
        if !topic.starts_with('/') || topic.len() < 2 {
            return Err(Ros2BridgeError::InvalidTopic { topic });
        }
        if queue_capacity == 0 {
            return Err(Ros2BridgeError::InvalidQueueCapacity);
        }

        let shared = Arc::new(SharedRos2BridgeState {
            topic,
            dds_domain_id,
            capacity: queue_capacity,
            queue: Mutex::new(VecDeque::with_capacity(queue_capacity)),
            notify: Condvar::new(),
            closed: AtomicBool::new(false),
            enqueued_frames: AtomicU64::new(0),
            published_frames: AtomicU64::new(0),
            dropped_frames: AtomicU64::new(0),
            rejected_write_attempts: AtomicU64::new(0),
        });

        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("arkhe-ros2-readonly-bridge".to_string())
            .spawn(move || run_ros2_readonly_worker(worker_shared, sink))
            .map_err(|_| Ros2BridgeError::BridgeClosed)?;

        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    /// Encerra a ponte de forma ordenada, drenando quadros pendentes na fila bounded.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
        self.shared.notify.notify_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BoundedReadOnlyRos2Bridge {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn run_ros2_readonly_worker(shared: Arc<SharedRos2BridgeState>, sink: Arc<dyn Ros2ReadOnlySink>) {
    loop {
        let maybe_frame = {
            let Ok(mut guard) = shared.queue.lock() else {
                break;
            };
            while guard.is_empty() && !shared.closed.load(Ordering::Acquire) {
                guard = match shared.notify.wait(guard) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
            guard.pop_front()
        };

        match maybe_frame {
            Some(frame) => {
                sink.publish_readonly(Ros2PublishedMessage {
                    topic: shared.topic.clone(),
                    dds_domain_id: shared.dds_domain_id,
                    frame,
                });
                shared.published_frames.fetch_add(1, Ordering::Relaxed);
            }
            None if shared.closed.load(Ordering::Acquire) => break,
            None => {}
        }
    }
}

impl ReadOnlyRos2Bridge for BoundedReadOnlyRos2Bridge {
    fn topic(&self) -> &str {
        &self.shared.topic
    }

    fn dds_domain_id(&self) -> u32 {
        self.shared.dds_domain_id
    }

    fn try_enqueue_telemetry(&self, frame: RoboticsTelemetryFrame) -> bool {
        if self.shared.closed.load(Ordering::Acquire) {
            self.shared.dropped_frames.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // `try_lock` garante que o produtor de 1 kHz nunca bloqueia, mesmo sob contenção.
        let Ok(mut guard) = self.shared.queue.try_lock() else {
            self.shared.dropped_frames.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if guard.len() >= self.shared.capacity {
            self.shared.dropped_frames.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        guard.push_back(frame);
        drop(guard);
        self.shared.enqueued_frames.fetch_add(1, Ordering::Relaxed);
        self.shared.notify.notify_one();
        true
    }

    fn metrics(&self) -> Ros2BridgeMetrics {
        Ros2BridgeMetrics {
            enqueued_frames: self.shared.enqueued_frames.load(Ordering::Acquire),
            published_frames: self.shared.published_frames.load(Ordering::Acquire),
            dropped_frames: self.shared.dropped_frames.load(Ordering::Acquire),
            rejected_write_attempts: self.shared.rejected_write_attempts.load(Ordering::Acquire),
            queue_capacity: self.shared.capacity,
        }
    }

    fn reject_actuator_write(&self, topic: &str, _payload: &[u8]) -> Result<(), Ros2BridgeError> {
        self.shared
            .rejected_write_attempts
            .fetch_add(1, Ordering::Relaxed);
        Err(Ros2BridgeError::WritePathForbidden {
            topic: topic.to_string(),
            reason: "ponte ROS 2 opera em modo estritamente somente-leitura, isolada do laço 1 kHz e do caminho crítico EtherCAT/MCU".to_string(),
        })
    }
}

/// Lê um quadro [`RoboticsTelemetryFrame`] diretamente do [`TelemetrySeqlock`] do daemon RT
/// sem bloquear a thread de 1 kHz e sem abrir qualquer caminho de escrita de volta aos atuadores.
pub fn read_telemetry_frame_from_seqlock(
    seqlock: &TelemetrySeqlock,
    episode_id: impl Into<String>,
    log_time_ns: u64,
    publish_time_ns: u64,
) -> RoboticsTelemetryFrame {
    let rt_state = seqlock.read();
    RoboticsTelemetryFrame::from_rt_state(episode_id, log_time_ns, publish_time_ns, rt_state)
}

/// Espelho serializável e sem alocação de `FusedProprioceptiveState` (`arkhe-perception`)
/// para exportação determinística de telemetria IMU fora do laço RT de 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ProprioceptiveImuSnapshot {
    pub sequence: u64,
    pub imu_timestamp_ns: u64,
    pub capture_to_timestamp_ns: u64,
    pub fused_at_ns: u64,
    pub cycle_latency_ns: u64,
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
    pub vz_mps: f64,
    pub accel_norm_mps2: f64,
    pub covariance_trace: f64,
    pub vision_timestamp_ns: u64,
    pub vision_obstacle_count: u32,
    pub nearest_obstacle_distance_m: f64,
    pub flags: u64,
}

impl ProprioceptiveImuSnapshot {
    /// Valida se todos os campos contínuos essenciais da IMU são finitos.
    pub fn is_finite(&self) -> bool {
        self.roll_rad.is_finite()
            && self.pitch_rad.is_finite()
            && self.yaw_rad.is_finite()
            && self.vx_mps.is_finite()
            && self.vy_mps.is_finite()
            && self.vz_mps.is_finite()
            && self.accel_norm_mps2.is_finite()
            && self.covariance_trace.is_finite()
    }
}

/// Snapshot serializável do estado do [`SafetyPlane33Dof`] e erros de WKC do barramento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPlaneTelemetryState {
    pub watchdog_stage: String,
    pub estop_active: bool,
    pub de_energized_latched: bool,
    pub audit_ring_full_latched: bool,
    pub authority_violations: u64,
    pub clamp_activations: u64,
    pub wkc_errors: u64,
}

impl SafetyPlaneTelemetryState {
    /// Captura o estado observável atual de um [`SafetyPlane33Dof`] somado ao contador de erros WKC.
    pub fn from_safety_plane(plane: &SafetyPlane33Dof, wkc_errors: u64) -> Self {
        let core = plane.core();
        Self {
            watchdog_stage: core.stage().as_str().to_string(),
            estop_active: core.estop_state() == HardwareEStopState::Tripped,
            de_energized_latched: core.is_de_energized_latched(),
            audit_ring_full_latched: core.audit_ring_full_latched(),
            authority_violations: core.authority_violations(),
            clamp_activations: core.clamp_activations(),
            wkc_errors,
        }
    }
}

/// Pacote completo de telemetria capturado fora do caminho crítico RT de 1 kHz para gravação MCAP
/// ou publicação somente-leitura na ponte ROS 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySampleBundle {
    pub log_time_ns: u64,
    pub publish_time_ns: u64,
    pub bus: BusTelemetrySnapshot,
    pub imu: Option<ProprioceptiveImuSnapshot>,
    pub safety: SafetyPlaneTelemetryState,
}

impl TelemetrySampleBundle {
    /// Materializa um [`TelemetrySampleBundle`] a partir de um [`TelemetrySeqlock`] lock-free
    /// fora da thread RT de 1 kHz, combinando o snapshot do barramento, IMU e `SafetyPlane33Dof`.
    pub fn from_seqlock(
        seqlock: &TelemetrySeqlock,
        imu: Option<ProprioceptiveImuSnapshot>,
        safety_plane: &SafetyPlane33Dof,
        wkc_errors: u64,
        log_time_ns: u64,
    ) -> Self {
        let bus = seqlock.read().into_snapshot();
        let safety = SafetyPlaneTelemetryState::from_safety_plane(safety_plane, wkc_errors);
        Self {
            log_time_ns,
            publish_time_ns: log_time_ns,
            bus,
            imu,
            safety,
        }
    }
}

/// Carimbo temporal compatível com schemas Foxglove (`sec` + `nsec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoxgloveTimestamp {
    pub sec: u32,
    pub nsec: u32,
}

impl FoxgloveTimestamp {
    /// Converte um timestamp monotônico em nanossegundos para `(sec, nsec)`.
    pub fn from_nanos(timestamp_ns: u64) -> Self {
        Self {
            sec: (timestamp_ns / 1_000_000_000) as u32,
            nsec: (timestamp_ns % 1_000_000_000) as u32,
        }
    }
}

/// Quatérnio unitário compatível com `foxglove.Quaternion`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveQuaternion {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub w: f64,
}

impl FoxgloveQuaternion {
    /// Quatérnio identidade `(0, 0, 0, 1)`.
    pub const IDENTITY: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    /// Converte ângulos de Euler intrínsecos ZYX (`roll`, `pitch`, `yaw`) para quatérnio unitário.
    pub fn from_euler_zyx(roll_rad: f64, pitch_rad: f64, yaw_rad: f64) -> Self {
        let (sr, cr) = (roll_rad * 0.5).sin_cos();
        let (sp, cp) = (pitch_rad * 0.5).sin_cos();
        let (sy, cy) = (yaw_rad * 0.5).sin_cos();
        Self {
            x: sr * cp * cy - cr * sp * sy,
            y: cr * sp * cy + sr * cp * sy,
            z: cr * cp * sy - sr * sp * cy,
            w: cr * cp * cy + sr * sp * sy,
        }
    }
}

/// Vetor tridimensional compatível com `foxglove.Vector3`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveVector3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

/// Mensagem serializada no canal `foxglove.JointStates` (`/joint_states`) para os 33 DOF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveJointStatesMessage {
    pub timestamp: FoxgloveTimestamp,
    pub cycle_seq: u64,
    pub names: Vec<String>,
    pub positions: Vec<f64>,
    pub velocities: Vec<f64>,
    pub efforts: Vec<f64>,
    pub temperatures_c: Vec<f64>,
    pub error_codes: Vec<u16>,
}

/// Mensagem serializada no canal `foxglove.Imu` (`/imu`) a partir do estado proprioceptivo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveImuMessage {
    pub timestamp: FoxgloveTimestamp,
    pub frame_id: String,
    pub sequence: u64,
    pub orientation: FoxgloveQuaternion,
    pub linear_velocity_mps: FoxgloveVector3,
    pub accel_norm_mps2: f64,
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub covariance_trace: f64,
    pub flags: u64,
}

/// Mensagem serializada no canal `/arkhe/safety_state` (`arkhe.SafetyPlaneState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPlaneStateMessage {
    pub timestamp: FoxgloveTimestamp,
    pub cycle_seq: u64,
    pub watchdog_stage: String,
    pub estop_active: bool,
    pub de_energized_latched: bool,
    pub audit_ring_full_latched: bool,
    pub authority_violations: u64,
    pub clamp_activations: u64,
    pub wkc_errors: u64,
    pub reconciled_wkc: u16,
    pub expected_wkc: u16,
    pub energized: bool,
    pub barrier_permitted: bool,
}

/// Valida que o snapshot de barramento possui exatamente `DOF_COUNT` (33) juntas com valores finitos.
pub fn validate_bus_snapshot_for_export(bus: &BusTelemetrySnapshot) -> Result<(), McapReplayError> {
    if bus.joints.len() != DOF_COUNT {
        return Err(McapReplayError::InvalidSchema(format!(
            "esperadas exatamente {DOF_COUNT} juntas no snapshot, recebidas {}",
            bus.joints.len()
        )));
    }
    for joint in &bus.joints {
        if !joint.position_rad.is_finite()
            || !joint.velocity_rad_s.is_finite()
            || !joint.torque_nm.is_finite()
            || !joint.temperature_c.is_finite()
        {
            return Err(McapReplayError::Serialization(format!(
                "telemetria contém valor não finito (NaN/Inf) em {}",
                joint.joint.name()
            )));
        }
    }
    Ok(())
}

/// Constrói a mensagem canônica `foxglove.JointStates` a partir de um [`TelemetrySampleBundle`].
pub fn build_joint_states_message(
    sample: &TelemetrySampleBundle,
) -> Result<FoxgloveJointStatesMessage, McapReplayError> {
    validate_bus_snapshot_for_export(&sample.bus)?;
    let mut names = Vec::with_capacity(DOF_COUNT);
    let mut positions = Vec::with_capacity(DOF_COUNT);
    let mut velocities = Vec::with_capacity(DOF_COUNT);
    let mut efforts = Vec::with_capacity(DOF_COUNT);
    let mut temperatures_c = Vec::with_capacity(DOF_COUNT);
    let mut error_codes = Vec::with_capacity(DOF_COUNT);

    for joint in &sample.bus.joints {
        names.push(joint.joint.name().to_string());
        positions.push(f64::from(joint.position_rad));
        velocities.push(f64::from(joint.velocity_rad_s));
        efforts.push(f64::from(joint.torque_nm));
        temperatures_c.push(f64::from(joint.temperature_c));
        error_codes.push(joint.error_code);
    }

    Ok(FoxgloveJointStatesMessage {
        timestamp: FoxgloveTimestamp::from_nanos(sample.publish_time_ns),
        cycle_seq: sample.bus.cycle_seq,
        names,
        positions,
        velocities,
        efforts,
        temperatures_c,
        error_codes,
    })
}

/// Constrói a mensagem canônica `foxglove.Imu` a partir de um [`ProprioceptiveImuSnapshot`].
pub fn build_imu_message(
    imu: &ProprioceptiveImuSnapshot,
    publish_time_ns: u64,
) -> Result<FoxgloveImuMessage, McapReplayError> {
    if !imu.is_finite() {
        return Err(McapReplayError::Serialization(
            "telemetria contém valor não finito (NaN/Inf) em imu".to_string(),
        ));
    }
    let ts_ns = if imu.imu_timestamp_ns != 0 {
        imu.imu_timestamp_ns
    } else {
        publish_time_ns
    };
    Ok(FoxgloveImuMessage {
        timestamp: FoxgloveTimestamp::from_nanos(ts_ns),
        frame_id: "imu_link".to_string(),
        sequence: imu.sequence,
        orientation: FoxgloveQuaternion::from_euler_zyx(imu.roll_rad, imu.pitch_rad, imu.yaw_rad),
        linear_velocity_mps: FoxgloveVector3 {
            x: imu.vx_mps,
            y: imu.vy_mps,
            z: imu.vz_mps,
        },
        accel_norm_mps2: imu.accel_norm_mps2,
        roll_rad: imu.roll_rad,
        pitch_rad: imu.pitch_rad,
        yaw_rad: imu.yaw_rad,
        covariance_trace: imu.covariance_trace,
        flags: imu.flags,
    })
}

/// Constrói a mensagem canônica `/arkhe/safety_state` a partir de um [`TelemetrySampleBundle`].
pub fn build_safety_state_message(sample: &TelemetrySampleBundle) -> SafetyPlaneStateMessage {
    SafetyPlaneStateMessage {
        timestamp: FoxgloveTimestamp::from_nanos(sample.publish_time_ns),
        cycle_seq: sample.bus.cycle_seq,
        watchdog_stage: sample.safety.watchdog_stage.clone(),
        estop_active: sample.safety.estop_active,
        de_energized_latched: sample.safety.de_energized_latched,
        audit_ring_full_latched: sample.safety.audit_ring_full_latched,
        authority_violations: sample.safety.authority_violations,
        clamp_activations: sample.safety.clamp_activations,
        wkc_errors: sample.safety.wkc_errors,
        reconciled_wkc: sample.bus.ring.reconciled_wkc,
        expected_wkc: sample.bus.ring.expected_wkc,
        energized: sample.bus.energized,
        barrier_permitted: sample.bus.barrier_permitted,
    }
}
