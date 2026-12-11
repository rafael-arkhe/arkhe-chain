//! Append-only WAL journal checkpoint store (`Kind::Journal`).
//!
//! Appends newline-delimited, BLAKE3-checksummed [`JournalEntry`] records with
//! monotonic transaction IDs ([`Tx`]) and per-operation monotonic fencing
//! tokens, calling `sync_all()` on every append. Recovery replays all valid
//! entries and tolerates a single torn trailing line from a crash mid-write
//! while failing closed on mid-file corruption.

use crate::{FencedCheckpoint, StateError};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Tx(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub tx: Tx,
    pub checkpoint: FencedCheckpoint,
    pub entry_checksum: String,
}

impl JournalEntry {
    pub fn new(tx: Tx, checkpoint: FencedCheckpoint) -> Self {
        let entry_checksum = Self::compute_checksum(tx, &checkpoint);
        Self {
            tx,
            checkpoint,
            entry_checksum,
        }
    }

    pub fn compute_checksum(tx: Tx, checkpoint: &FencedCheckpoint) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:STATE:JOURNAL:v1\0");
        hasher.update(&tx.0.to_le_bytes());
        hasher.update(checkpoint.checksum.as_bytes());
        hasher.update(checkpoint.operation_id.as_bytes());
        hasher.update(&checkpoint.fence.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn verify(&self) -> Result<(), StateError> {
        self.checkpoint.verify_checksum()?;
        let expected = Self::compute_checksum(self.tx, &self.checkpoint);
        if self.entry_checksum != expected {
            return Err(StateError::Corrupted(format!(
                "journal entry tx={} checksum mismatch",
                self.tx.0
            )));
        }
        Ok(())
    }
}

/// Durable append-only journal store backed by a WAL file.
#[derive(Debug, Clone)]
pub struct JournalStore {
    path: PathBuf,
}

impl JournalStore {
    /// Open or create a journal store. If `path` is a directory, uses
    /// `<path>/journal.wal`; otherwise treats `path` as the WAL file itself.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        let path = path.as_ref();
        let wal_path = if path.is_dir() {
            path.join("journal.wal")
        } else {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            path.to_path_buf()
        };
        if !wal_path.exists() {
            File::create(&wal_path)?.sync_all()?;
        }
        Ok(Self { path: wal_path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a fenced checkpoint to the WAL, assigning the next monotonic [`Tx`]
    /// and rejecting stale fences.
    pub fn append(&self, checkpoint: &FencedCheckpoint) -> Result<Tx, StateError> {
        checkpoint.verify_checksum()?;
        let (latest_map, last_tx) = self.replay_internal()?;

        if let Some(existing) = latest_map.get(&checkpoint.operation_id) {
            if checkpoint.fence < existing.fence
                || (checkpoint.fence == existing.fence && checkpoint.step < existing.step)
            {
                return Err(StateError::StaleFence {
                    operation_id: checkpoint.operation_id.clone(),
                    existing_fence: existing.fence,
                    attempted_fence: checkpoint.fence,
                });
            }
        }

        let next_tx = Tx(last_tx.map_or(1, |t| t.0 + 1));
        let entry = JournalEntry::new(next_tx, checkpoint.clone());
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        Ok(next_tx)
    }

    /// Replay the journal and return the latest recovered [`FencedCheckpoint`]
    /// for every operation.
    pub fn recover(&self) -> Result<Vec<FencedCheckpoint>, StateError> {
        let (latest_map, _) = self.replay_internal()?;
        Ok(latest_map.into_values().collect())
    }

    fn replay_internal(
        &self,
    ) -> Result<(BTreeMap<String, FencedCheckpoint>, Option<Tx>), StateError> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let lines: Vec<String> = reader.lines().collect::<Result<_, _>>()?;
        let total = lines.len();

        let mut latest: BTreeMap<String, FencedCheckpoint> = BTreeMap::new();
        let mut last_tx: Option<Tx> = None;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: JournalEntry = match serde_json::from_str(trimmed) {
                Ok(e) => e,
                Err(err) => {
                    // Tolerate a single torn trailing line from an unclean crash,
                    // but fail closed on mid-file corruption.
                    if idx + 1 == total {
                        break;
                    }
                    return Err(StateError::Corrupted(format!(
                        "mid-journal corruption at line {}: {err}",
                        idx + 1
                    )));
                }
            };
            entry.verify()?;
            if let Some(prev) = last_tx {
                if entry.tx <= prev {
                    return Err(StateError::Corrupted(format!(
                        "non-monotonic journal tx {} after {}",
                        entry.tx.0, prev.0
                    )));
                }
            }
            if let Some(existing) = latest.get(&entry.checkpoint.operation_id) {
                if entry.checkpoint.fence < existing.fence {
                    return Err(StateError::Corrupted(format!(
                        "regressive fence in journal for {}",
                        entry.checkpoint.operation_id
                    )));
                }
            }
            last_tx = Some(entry.tx);
            latest.insert(entry.checkpoint.operation_id.clone(), entry.checkpoint);
        }

        Ok((latest, last_tx))
    }
}
