//! Crash-safe durable WAL + snapshot compaction for OperationJournal.
use crate::{AdmissionResult, Entry, JournalError, OperationJournal, Status};
use agi_coder_core::{cbor, ContentHash, WorkIntent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WalOp {
    Admit {
        operation_id: ContentHash,
        intent_digest: ContentHash,
    },
    RecordSession {
        operation_id: ContentHash,
        session_name: String,
    },
    Finish {
        operation_id: ContentHash,
        status: Status,
        response: Option<Vec<u8>>,
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WalRecord {
    seq: u64,
    checksum: ContentHash,
    payload: WalOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalSnapshot {
    next_seq: u64,
    checksum: ContentHash,
    entries: BTreeMap<ContentHash, Entry>,
}

fn wal_checksum(seq: u64, op: &WalOp) -> Result<ContentHash, JournalError> {
    let body = serde_json::to_vec(op).map_err(|e| JournalError::CorruptLog(e.to_string()))?;
    Ok(ContentHash::domain(
        "AGI/JOURNAL/WAL/v1",
        &[&seq.to_be_bytes(), &body],
    ))
}

fn snapshot_checksum(
    next_seq: u64,
    entries: &BTreeMap<ContentHash, Entry>,
) -> Result<ContentHash, JournalError> {
    let vec_entries: Vec<(&ContentHash, &Entry)> = entries.iter().collect();
    let encoded =
        cbor::canonical(&vec_entries).map_err(|e| JournalError::CorruptLog(e.to_string()))?;
    Ok(ContentHash::domain(
        "AGI/JOURNAL/SNAPSHOT/v1",
        &[&next_seq.to_be_bytes(), &encoded],
    ))
}

pub struct DurableOperationJournal {
    dir: PathBuf,
    inner: OperationJournal,
    next_seq: u64,
}

impl DurableOperationJournal {
    fn wal_path(dir: &Path) -> PathBuf {
        dir.join("journal.wal.jsonl")
    }

    fn snapshot_path(dir: &Path) -> PathBuf {
        dir.join("journal.snapshot.json")
    }

    /// Open or create a durable journal directory, verifying all snapshot & WAL checksums fail-closed.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, JournalError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| JournalError::Io(e.to_string()))?;

        let mut entries = BTreeMap::new();
        let mut expected_seq = 0u64;

        let snap_path = Self::snapshot_path(&dir);
        if snap_path.exists() {
            let bytes = fs::read(&snap_path).map_err(|e| JournalError::Io(e.to_string()))?;
            let snap: JournalSnapshot = serde_json::from_slice(&bytes)
                .map_err(|e| JournalError::CorruptLog(format!("invalid snapshot: {e}")))?;
            let expected_hash = snapshot_checksum(snap.next_seq, &snap.entries)?;
            if snap.checksum != expected_hash {
                return Err(JournalError::CorruptLog(
                    "snapshot checksum mismatch".into(),
                ));
            }
            entries = snap.entries;
            expected_seq = snap.next_seq;
        }

        let mut inner = OperationJournal { entries };

        let wal_path = Self::wal_path(&dir);
        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(|e| JournalError::Io(e.to_string()))?;
            let reader = BufReader::new(file);
            for (line_no, raw) in reader.lines().enumerate() {
                let line = raw.map_err(|e| JournalError::Io(e.to_string()))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: WalRecord = serde_json::from_str(trimmed).map_err(|e| {
                    JournalError::CorruptLog(format!("wal line {}: {e}", line_no + 1))
                })?;
                if rec.seq != expected_seq {
                    return Err(JournalError::CorruptLog(format!(
                        "wal sequence mismatch at line {}: expected {}, got {}",
                        line_no + 1,
                        expected_seq,
                        rec.seq
                    )));
                }
                let computed = wal_checksum(rec.seq, &rec.payload)?;
                if rec.checksum != computed {
                    return Err(JournalError::CorruptLog(format!(
                        "wal checksum mismatch at seq {}",
                        rec.seq
                    )));
                }
                Self::apply_wal_op(&mut inner, rec.payload)?;
                expected_seq += 1;
            }
        }

        Ok(Self {
            dir,
            inner,
            next_seq: expected_seq,
        })
    }

    fn apply_wal_op(inner: &mut OperationJournal, op: WalOp) -> Result<(), JournalError> {
        match op {
            WalOp::Admit {
                operation_id,
                intent_digest,
            } => {
                if let Some(existing) = inner.entries.get(&operation_id) {
                    if existing.intent_digest != intent_digest {
                        return Err(JournalError::Conflict);
                    }
                    return Err(JournalError::CorruptLog(
                        "duplicate admit record in wal".into(),
                    ));
                }
                inner.entries.insert(
                    operation_id,
                    Entry {
                        session_name: None,
                        intent_digest,
                        status: Status::Pending,
                        response: None,
                        reason: None,
                    },
                );
                Ok(())
            }
            WalOp::RecordSession {
                operation_id,
                session_name,
            } => inner.record_session(operation_id, &session_name),
            WalOp::Finish {
                operation_id,
                status,
                response,
                reason,
            } => inner.finish(operation_id, status, response, reason),
        }
    }

    fn append_wal(&mut self, payload: WalOp) -> Result<(), JournalError> {
        let seq = self.next_seq;
        let checksum = wal_checksum(seq, &payload)?;
        let record = WalRecord {
            seq,
            checksum,
            payload,
        };
        let encoded =
            serde_json::to_string(&record).map_err(|e| JournalError::Io(e.to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(Self::wal_path(&self.dir))
            .map_err(|e| JournalError::Io(e.to_string()))?;
        writeln!(file, "{encoded}").map_err(|e| JournalError::Io(e.to_string()))?;
        file.flush().map_err(|e| JournalError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| JournalError::Io(e.to_string()))?;
        self.next_seq += 1;
        Ok(())
    }

    pub fn admit(&mut self, intent: &WorkIntent) -> Result<AdmissionResult, JournalError> {
        let id = intent.operation_id()?;
        let digest = intent.digest()?;
        if let Some(entry) = self.inner.entries.get(&id) {
            if entry.intent_digest != digest {
                return Err(JournalError::Conflict);
            }
            return Ok(match entry.status {
                Status::Completed => {
                    AdmissionResult::Replay(entry.response.clone().ok_or(JournalError::Transition)?)
                }
                Status::Pending => AdmissionResult::InProgress,
                Status::Failed => AdmissionResult::Failed,
                Status::ManualReconciliationRequired => AdmissionResult::ReconciliationRequired,
            });
        }
        self.append_wal(WalOp::Admit {
            operation_id: id,
            intent_digest: digest,
        })?;
        self.inner.entries.insert(
            id,
            Entry {
                session_name: None,
                intent_digest: digest,
                status: Status::Pending,
                response: None,
                reason: None,
            },
        );
        Ok(AdmissionResult::New(id))
    }

    pub fn record_session(
        &mut self,
        id: ContentHash,
        session_name: &str,
    ) -> Result<(), JournalError> {
        let mut scratch = OperationJournal {
            entries: self.inner.entries.clone(),
        };
        scratch.record_session(id, session_name)?;
        self.append_wal(WalOp::RecordSession {
            operation_id: id,
            session_name: session_name.to_string(),
        })?;
        self.inner = scratch;
        Ok(())
    }

    pub fn finish(
        &mut self,
        id: ContentHash,
        status: Status,
        response: Option<Vec<u8>>,
        reason: Option<String>,
    ) -> Result<(), JournalError> {
        let mut scratch = OperationJournal {
            entries: self.inner.entries.clone(),
        };
        scratch.finish(id, status, response.clone(), reason.clone())?;
        self.append_wal(WalOp::Finish {
            operation_id: id,
            status,
            response,
            reason,
        })?;
        self.inner = scratch;
        Ok(())
    }

    pub fn get(&self, id: &ContentHash) -> Option<&Entry> {
        self.inner.get(id)
    }

    pub fn entries(&self) -> &BTreeMap<ContentHash, Entry> {
        &self.inner.entries
    }

    pub fn len(&self) -> usize {
        self.inner.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.entries.is_empty()
    }

    /// Atomically snapshot entries and truncate WAL safely.
    pub fn compact(&mut self) -> Result<(), JournalError> {
        let checksum = snapshot_checksum(self.next_seq, &self.inner.entries)?;
        let snap = JournalSnapshot {
            next_seq: self.next_seq,
            checksum,
            entries: self.inner.entries.clone(),
        };
        let encoded =
            serde_json::to_vec_pretty(&snap).map_err(|e| JournalError::Io(e.to_string()))?;
        let tmp_path = self.dir.join("journal.snapshot.json.tmp");
        {
            let mut f = File::create(&tmp_path).map_err(|e| JournalError::Io(e.to_string()))?;
            f.write_all(&encoded)
                .map_err(|e| JournalError::Io(e.to_string()))?;
            f.flush().map_err(|e| JournalError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| JournalError::Io(e.to_string()))?;
        }
        fs::rename(&tmp_path, Self::snapshot_path(&self.dir))
            .map_err(|e| JournalError::Io(e.to_string()))?;
        let wal =
            File::create(Self::wal_path(&self.dir)).map_err(|e| JournalError::Io(e.to_string()))?;
        wal.sync_all()
            .map_err(|e| JournalError::Io(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agi_coder_core::{Did, RequestIdentity, Timestamp, WorkIntentType};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_intent(seed: &[u8], tag: &str) -> WorkIntent {
        WorkIntent {
            requested_by: Did("did:example:agent".into()),
            intent_type: WorkIntentType::Verify,
            target: ContentHash::hash(seed),
            parameters: serde_json::json!({ "tag": tag }),
            request_identity: RequestIdentity(ContentHash::hash(b"req-1")),
            created_at: Timestamp(1_700_000_000),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("agi-coder-journal-{name}-{nanos}"))
    }

    #[test]
    fn durable_journal_persists_replays_and_compacts_across_reopen() {
        let dir = temp_dir("persist");
        let intent = sample_intent(b"target-1", "alpha");
        let id = {
            let mut j = DurableOperationJournal::open(&dir).unwrap();
            let AdmissionResult::New(id) = j.admit(&intent).unwrap() else {
                panic!("expected new admission");
            };
            j.record_session(id, "sessions/abc-123").unwrap();
            j.finish(id, Status::Completed, Some(b"ok-payload".to_vec()), None)
                .unwrap();
            id
        };

        // Reopen without compaction
        {
            let mut reopened = DurableOperationJournal::open(&dir).unwrap();
            let replay = reopened.admit(&intent).unwrap();
            assert_eq!(replay, AdmissionResult::Replay(b"ok-payload".to_vec()));
            assert_eq!(
                reopened.get(&id).and_then(|e| e.session_name.as_deref()),
                Some("sessions/abc-123")
            );
            reopened.compact().unwrap();
        }

        // Reopen after compaction + conflict check
        let mut compacted = DurableOperationJournal::open(&dir).unwrap();
        assert_eq!(
            compacted.admit(&intent).unwrap(),
            AdmissionResult::Replay(b"ok-payload".to_vec())
        );
        let conflict = sample_intent(b"target-1", "tampered-param");
        assert!(matches!(
            compacted.admit(&conflict),
            Err(JournalError::Conflict)
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn durable_journal_rejects_corrupted_wal_checksum() {
        let dir = temp_dir("corrupt");
        let intent = sample_intent(b"target-2", "beta");
        {
            let mut j = DurableOperationJournal::open(&dir).unwrap();
            j.admit(&intent).unwrap();
        }
        let wal = dir.join("journal.wal.jsonl");
        let mut content = fs::read_to_string(&wal).unwrap();
        content = content.replace("\"seq\":0", "\"seq\":99");
        fs::write(&wal, content).unwrap();

        assert!(matches!(
            DurableOperationJournal::open(&dir),
            Err(JournalError::CorruptLog(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
