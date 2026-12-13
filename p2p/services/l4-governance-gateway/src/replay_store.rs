use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ReplayError {
    #[error("ataque de repetição detectado: event_id já verificado ({0})")]
    DuplicateEventId(String),
    #[error("ataque de repetição detectado: final_accumulator_hash já registrado ({0})")]
    DuplicateAccumulatorCheckpoint(String),
    #[error(
        "marca d'água temporal não monotônica para publicador {publisher}: created_at ({created_at}) <= watermark ({watermark})"
    )]
    StaleTimestampWatermark {
        publisher: String,
        created_at: u64,
        watermark: u64,
    },
    #[error("falha de persistência do cache de repetição: {0}")]
    Persistence(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedReplayState {
    verified_event_ids: BTreeSet<String>,
    final_accumulator_hashes: BTreeSet<String>,
    publisher_watermarks: BTreeMap<String, u64>,
}

impl PersistedReplayState {
    fn apply_event(
        &mut self,
        event_id: String,
        final_accumulator_hash: String,
        publisher_pubkey: String,
        created_at: u64,
    ) {
        self.verified_event_ids.insert(event_id);
        self.final_accumulator_hashes.insert(final_accumulator_hash);
        self.publisher_watermarks
            .entry(publisher_pubkey)
            .and_modify(|watermark| {
                if created_at > *watermark {
                    *watermark = created_at;
                }
            })
            .or_insert(created_at);
    }

    fn merge_snapshot(&mut self, snapshot: PersistedReplayState) {
        self.verified_event_ids.extend(snapshot.verified_event_ids);
        self.final_accumulator_hashes
            .extend(snapshot.final_accumulator_hashes);
        for (publisher, created_at) in snapshot.publisher_watermarks {
            self.publisher_watermarks
                .entry(publisher)
                .and_modify(|watermark| {
                    if created_at > *watermark {
                        *watermark = created_at;
                    }
                })
                .or_insert(created_at);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ReplayLogEntry {
    Event {
        event_id: String,
        final_accumulator_hash: String,
        publisher_pubkey: String,
        created_at: u64,
    },
    LegacySnapshot(PersistedReplayState),
}

/// Armazenamento persistente de proteção contra repetição respaldado por log NDJSON append-only.
///
/// Rastreia `event_id` NIP-01 verificados, checkpoints `final_accumulator_hash` e marcas d'água
/// estritamente monotônicas `created_at` por publicador entre reinicializações do gateway.
pub struct PersistentReplayStore {
    path: PathBuf,
    file: File,
    state: PersistedReplayState,
}

impl PersistentReplayStore {
    /// Abre um armazenamento de repetição existente em `path`, migrando snapshots JSON legados e
    /// recuperando linhas finais truncadas, ou inicializa um log vazio se ausente.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayError> {
        let path = path.as_ref().to_path_buf();
        ensure_parent_dir(&path)?;

        let state = if path.exists() {
            let raw = fs::read(&path).map_err(|e| ReplayError::Persistence(e.to_string()))?;
            if raw.is_empty() {
                PersistedReplayState::default()
            } else if let Some(legacy_state) = try_parse_legacy_snapshot(&raw) {
                migrate_legacy_snapshot(&path, &legacy_state)?;
                tracing::info!(
                    path = %path.display(),
                    verified_events = legacy_state.verified_event_ids.len(),
                    "snapshot legado de proteção contra repetição migrado para log NDJSON append-only"
                );
                legacy_state
            } else {
                load_ndjson_log(&path, &raw)?
            }
        } else {
            PersistedReplayState::default()
        };

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;

        Ok(Self { path, file, state })
    }

    pub fn verified_event_count(&self) -> usize {
        self.state.verified_event_ids.len()
    }

    pub fn has_event_id(&self, event_id: &str) -> bool {
        self.state.verified_event_ids.contains(event_id)
    }

    pub fn has_accumulator_hash(&self, final_accumulator_hash: &str) -> bool {
        self.state
            .final_accumulator_hashes
            .contains(final_accumulator_hash)
    }

    pub fn publisher_watermark(&self, publisher_pubkey: &str) -> Option<u64> {
        self.state
            .publisher_watermarks
            .get(publisher_pubkey)
            .copied()
    }

    /// Verifica as invariantes de repetição e anexa um único registro NDJSON com `sync_data`
    /// antes de atualizar o estado em memória.
    pub fn check_and_record(
        &mut self,
        event_id: &str,
        final_accumulator_hash: &str,
        publisher_pubkey: &str,
        created_at: u64,
    ) -> Result<(), ReplayError> {
        if self.state.verified_event_ids.contains(event_id) {
            return Err(ReplayError::DuplicateEventId(event_id.to_string()));
        }
        if self
            .state
            .final_accumulator_hashes
            .contains(final_accumulator_hash)
        {
            return Err(ReplayError::DuplicateAccumulatorCheckpoint(
                final_accumulator_hash.to_string(),
            ));
        }
        if let Some(&watermark) = self.state.publisher_watermarks.get(publisher_pubkey) {
            if created_at <= watermark {
                return Err(ReplayError::StaleTimestampWatermark {
                    publisher: publisher_pubkey.to_string(),
                    created_at,
                    watermark,
                });
            }
        }

        let entry = ReplayLogEntry::Event {
            event_id: event_id.to_string(),
            final_accumulator_hash: final_accumulator_hash.to_string(),
            publisher_pubkey: publisher_pubkey.to_string(),
            created_at,
        };
        let mut encoded =
            serde_json::to_vec(&entry).map_err(|e| ReplayError::Persistence(e.to_string()))?;
        encoded.push(b'\n');

        self.file
            .write_all(&encoded)
            .map_err(|e| ReplayError::Persistence(format!("{}: {e}", self.path.display())))?;
        self.file
            .sync_data()
            .map_err(|e| ReplayError::Persistence(format!("{}: {e}", self.path.display())))?;

        if let ReplayLogEntry::Event {
            event_id,
            final_accumulator_hash,
            publisher_pubkey,
            created_at,
        } = entry
        {
            self.state.apply_event(
                event_id,
                final_accumulator_hash,
                publisher_pubkey,
                created_at,
            );
        }

        Ok(())
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), ReplayError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| ReplayError::Persistence(e.to_string()))?;
        }
    }
    Ok(())
}

fn try_parse_legacy_snapshot(raw: &[u8]) -> Option<PersistedReplayState> {
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let obj = value.as_object()?;
    if obj.contains_key("kind") {
        return None;
    }
    serde_json::from_value(value).ok()
}

fn migrate_legacy_snapshot(
    path: &Path,
    legacy_state: &PersistedReplayState,
) -> Result<(), ReplayError> {
    let entry = ReplayLogEntry::LegacySnapshot(legacy_state.clone());
    let mut encoded =
        serde_json::to_vec(&entry).map_err(|e| ReplayError::Persistence(e.to_string()))?;
    encoded.push(b'\n');

    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);

    let mut tmp_file =
        File::create(&tmp_path).map_err(|e| ReplayError::Persistence(e.to_string()))?;
    tmp_file
        .write_all(&encoded)
        .map_err(|e| ReplayError::Persistence(e.to_string()))?;
    tmp_file
        .sync_all()
        .map_err(|e| ReplayError::Persistence(e.to_string()))?;
    fs::rename(&tmp_path, path).map_err(|e| ReplayError::Persistence(e.to_string()))?;
    Ok(())
}

fn load_ndjson_log(path: &Path, raw: &[u8]) -> Result<PersistedReplayState, ReplayError> {
    let mut state = PersistedReplayState::default();
    let mut offset = 0usize;
    let mut valid_len = 0usize;
    let mut line_number = 0usize;
    let mut needs_trailing_newline = false;
    let mut truncated_tail = false;

    while offset < raw.len() {
        line_number += 1;
        let line_start = offset;
        let (line_end, next_offset, has_newline) =
            match raw[line_start..].iter().position(|&b| b == b'\n') {
                Some(rel_pos) => (line_start + rel_pos, line_start + rel_pos + 1, true),
                None => (raw.len(), raw.len(), false),
            };
        offset = next_offset;

        let mut line = &raw[line_start..line_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            valid_len = next_offset;
            continue;
        }

        match serde_json::from_slice::<ReplayLogEntry>(line) {
            Ok(ReplayLogEntry::Event {
                event_id,
                final_accumulator_hash,
                publisher_pubkey,
                created_at,
            }) => {
                state.apply_event(
                    event_id,
                    final_accumulator_hash,
                    publisher_pubkey,
                    created_at,
                );
                valid_len = next_offset;
                if !has_newline {
                    needs_trailing_newline = true;
                }
            }
            Ok(ReplayLogEntry::LegacySnapshot(snapshot)) => {
                state.merge_snapshot(snapshot);
                valid_len = next_offset;
                if !has_newline {
                    needs_trailing_newline = true;
                }
            }
            Err(err) => {
                let has_more_content = !raw[next_offset..].iter().all(|b| b.is_ascii_whitespace());
                if has_more_content {
                    return Err(ReplayError::Persistence(format!(
                        "linha corrompida {line_number} no log de repetição {}: {err}",
                        path.display()
                    )));
                }
                tracing::warn!(
                    path = %path.display(),
                    line_number,
                    valid_len,
                    dropped_bytes = raw.len().saturating_sub(valid_len),
                    error = %err,
                    "linha final incompleta no log de repetição truncada para o último delimitador válido"
                );
                truncated_tail = true;
                break;
            }
        }
    }

    if truncated_tail {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        file.set_len(valid_len as u64)
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        file.sync_data()
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
    } else if needs_trailing_newline {
        let mut file = OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        file.write_all(b"\n")
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        file.sync_data()
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
    }

    Ok(state)
}
