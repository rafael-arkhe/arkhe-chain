//! Resume of work. Distinct from the audit log and from consensus.
//!
//! Supports both [`Kind::Atomic`] (atomic temp-file + fsync + rename) and
//! [`Kind::Journal`] (append-only fsynced WAL) fenced checkpoint stores via
//! [`resume_from`].

pub mod atomic;
pub mod journal;

use atomic::{AtomicStore, Step};
use journal::JournalStore;
use serde::{Deserialize, Serialize};
use std::{env, fmt, path::Path, thread};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Atomic,
    Journal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableReason {
    NotImplemented,
    NotConfigured,
    StorageError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resume {
    Unavailable(UnavailableReason),
    Journal(journal::JournalResumeState),
}

/// Operational status of a fenced checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointStatus {
    Prepared,
    Dispatched,
    Uncertain,
    Completed,
    Failed,
    Preempted,
}

impl CheckpointStatus {
    /// True if this checkpoint represents an in-flight or preempted effect
    /// whose external outcome must be reconciled before any further action.
    pub fn requires_reconciliation(self) -> bool {
        matches!(self, Self::Dispatched | Self::Uncertain | Self::Preempted)
    }
}

/// Fenced step checkpoint persisted by either [`AtomicStore`] or [`JournalStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencedCheckpoint {
    pub operation_id: String,
    pub caller: String,
    pub fence: u64,
    pub step: Step,
    pub status: CheckpointStatus,
    pub payload_digest: String,
    pub receipt: Option<Vec<u8>>,
    pub detail: Option<String>,
    pub updated_at_unix: i64,
    pub checksum: String,
}

impl FencedCheckpoint {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        operation_id: impl Into<String>,
        caller: impl Into<String>,
        fence: u64,
        step: Step,
        status: CheckpointStatus,
        payload_digest: impl Into<String>,
        receipt: Option<Vec<u8>>,
        detail: Option<String>,
        updated_at_unix: i64,
    ) -> Self {
        let mut cp = Self {
            operation_id: operation_id.into(),
            caller: caller.into(),
            fence,
            step,
            status,
            payload_digest: payload_digest.into(),
            receipt,
            detail,
            updated_at_unix,
            checksum: String::new(),
        };
        cp.checksum = cp.compute_checksum();
        cp
    }

    pub fn compute_checksum(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:STATE:CHECKPOINT:v1\0");
        hasher.update(self.operation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.caller.as_bytes());
        hasher.update(b"\0");
        hasher.update(&self.fence.to_le_bytes());
        hasher.update(&self.step.0.to_le_bytes());
        let status_bytes = serde_json::to_vec(&self.status).expect("serializable status");
        hasher.update(&status_bytes);
        hasher.update(self.payload_digest.as_bytes());
        if let Some(receipt) = &self.receipt {
            hasher.update(&[1u8]);
            hasher.update(&(receipt.len() as u64).to_le_bytes());
            hasher.update(receipt);
        } else {
            hasher.update(&[0u8]);
        }
        if let Some(detail) = &self.detail {
            hasher.update(&[1u8]);
            hasher.update(detail.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        hasher.update(&self.updated_at_unix.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn verify_checksum(&self) -> Result<(), StateError> {
        let expected = self.compute_checksum();
        if self.checksum != expected {
            return Err(StateError::Corrupted(format!(
                "checkpoint checksum mismatch for {}",
                self.operation_id
            )));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum StateError {
    Io(std::io::Error),
    Serialization(serde_json::Error),
    InvalidOperationId(String),
    StaleFence {
        operation_id: String,
        existing_fence: u64,
        attempted_fence: u64,
    },
    Corrupted(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "state I/O error: {e}"),
            Self::Serialization(e) => write!(f, "state serialization error: {e}"),
            Self::InvalidOperationId(id) => write!(f, "invalid operation id: {id}"),
            Self::StaleFence {
                operation_id,
                existing_fence,
                attempted_fence,
            } => write!(
                f,
                "stale fence for {operation_id}: existing {existing_fence} > attempted {attempted_fence}"
            ),
            Self::Corrupted(msg) => write!(f, "corrupted state: {msg}"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<std::io::Error> for StateError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for StateError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}

/// Outcome of recovering checkpoints from a durable [`Kind::Atomic`] or
/// [`Kind::Journal`] store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    Empty,
    Recovered(Vec<FencedCheckpoint>),
}

/// Recover active fenced PostgreSQL dispatch journal state for `tenant_id`.
pub async fn resume_journal(pool: &sqlx::PgPool, tenant_id: &str) -> Result<Resume, String> {
    journal::load_fenced_journal_state(pool, tenant_id)
        .await
        .map(Resume::Journal)
}

/// Legacy parameterless stub retained for compatibility when no store path is
/// configured. Use [`resume_from`] for real recovery.
pub fn resume(kind: Kind) -> Resume {
    match kind {
        Kind::Atomic => Resume::Unavailable(UnavailableReason::NotImplemented),
        Kind::Journal => {
            let url = env::var("ARKHE_STATE_DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    env::var("DATABASE_URL")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                });
            let tenant = env::var("ARKHE_TENANT_ID")
                .ok()
                .filter(|v| !v.trim().is_empty());
            let (Some(url), Some(tenant)) = (url, tenant) else {
                return Resume::Unavailable(UnavailableReason::NotConfigured);
            };
            // Run on a dedicated thread so callers inside an existing Tokio runtime
            // never hit "Cannot start a runtime from within a runtime".
            let handle = thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(journal::load_fenced_journal_state_from_url(&url, &tenant))
            });
            match handle.join() {
                Ok(Ok(state)) => Resume::Journal(state),
                Ok(Err(_)) | Err(_) => Resume::Unavailable(UnavailableReason::StorageError),
            }
        }
    }
}

/// Recover all persisted fenced checkpoints from a durable store of the given [`Kind`].
pub fn resume_from(kind: Kind, path: &Path) -> Result<ResumeOutcome, StateError> {
    let checkpoints = match kind {
        Kind::Atomic => AtomicStore::open(path)?.load_all()?,
        Kind::Journal => JournalStore::open(path)?.recover()?,
    };
    if checkpoints.is_empty() {
        Ok(ResumeOutcome::Empty)
    } else {
        Ok(ResumeOutcome::Recovered(checkpoints))
    }
}

/// Recover only checkpoints whose external outcome is uncertain (`Dispatched`,
/// `Uncertain`, or `Preempted`) and require reconciliation on restart.
pub fn resume_uncertain(kind: Kind, path: &Path) -> Result<Vec<FencedCheckpoint>, StateError> {
    match resume_from(kind, path)? {
        ResumeOutcome::Empty => Ok(Vec::new()),
        ResumeOutcome::Recovered(cps) => Ok(cps
            .into_iter()
            .filter(|cp| cp.status.requires_reconciliation())
            .collect()),
    }
}

/// Persist a fenced checkpoint to the configured store [`Kind`].
pub fn persist_checkpoint(
    kind: Kind,
    path: &Path,
    checkpoint: &FencedCheckpoint,
) -> Result<(), StateError> {
    match kind {
        Kind::Atomic => AtomicStore::open(path)?.save(checkpoint),
        Kind::Journal => {
            JournalStore::open(path)?.append(checkpoint)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-state-test-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_stays_unimplemented_and_unconfigured_journal_fails_closed() {
        assert_eq!(
            resume(Kind::Atomic),
            Resume::Unavailable(UnavailableReason::NotImplemented)
        );
        // When no database env is set, Kind::Journal reports NotConfigured.
        if env::var("ARKHE_STATE_DATABASE_URL").is_err() && env::var("DATABASE_URL").is_err() {
            assert_eq!(
                resume(Kind::Journal),
                Resume::Unavailable(UnavailableReason::NotConfigured)
            );
        }
    }

    #[test]
    fn resume_state_skips_committed_and_uncertain_effects() {
        let state = journal::JournalResumeState {
            tenant_id: "t1".into(),
            highest_fence: journal::Tx(3),
            active: vec![journal::FencedDispatchRecord {
                caller: "op".into(),
                operation_id: [1u8; 32],
                binding_digest: [2u8; 32],
                fence: journal::Tx(2),
                status: journal::DispatchStatus::Uncertain,
                has_receipt: false,
            }],
            completed_operations: vec![("op".into(), [9u8; 32])],
        };
        assert!(state.should_skip_execution("op", &[1u8; 32]));
        assert!(state.should_skip_execution("op", &[9u8; 32]));
        assert!(!state.should_skip_execution("op", &[7u8; 32]));
        assert_eq!(state.uncertain_dispatches().count(), 1);
    }

    #[test]
    fn atomic_store_persists_fenced_checkpoints_and_rejects_stale_fences() {
        let dir = temp_dir("atomic");
        let store = AtomicStore::open(&dir).unwrap();

        let cp1 = FencedCheckpoint::new(
            "op-001",
            "agent-a",
            1,
            Step(1),
            CheckpointStatus::Prepared,
            "digest-1",
            None,
            None,
            100,
        );
        store.save(&cp1).unwrap();

        // Stale fence rejected
        let stale = FencedCheckpoint::new(
            "op-001",
            "agent-a",
            0,
            Step(2),
            CheckpointStatus::Completed,
            "digest-1",
            Some(b"bad".to_vec()),
            None,
            101,
        );
        assert!(matches!(
            store.save(&stale),
            Err(StateError::StaleFence { .. })
        ));

        // Higher fence succeeds
        let cp2 = FencedCheckpoint::new(
            "op-001",
            "agent-a",
            2,
            Step(1),
            CheckpointStatus::Uncertain,
            "digest-1",
            None,
            Some("preempted mid-flight".into()),
            102,
        );
        store.save(&cp2).unwrap();

        // Orphan temp file from a crash is ignored on recovery
        fs::write(dir.join(".op-001.fence-3.step-1.pid-999.tmp"), b"{partial").unwrap();

        let recovered = resume_from(Kind::Atomic, &dir).unwrap();
        assert_eq!(recovered, ResumeOutcome::Recovered(vec![cp2.clone()]));

        let uncertain = resume_uncertain(Kind::Atomic, &dir).unwrap();
        assert_eq!(uncertain, vec![cp2]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_store_recovers_after_crash_and_torn_tail() {
        let dir = temp_dir("journal");
        let store = JournalStore::open(&dir).unwrap();

        let cp1 = FencedCheckpoint::new(
            "op-002",
            "agent-b",
            1,
            Step(1),
            CheckpointStatus::Prepared,
            "digest-2",
            None,
            None,
            200,
        );
        let cp2 = FencedCheckpoint::new(
            "op-002",
            "agent-b",
            1,
            Step(2),
            CheckpointStatus::Dispatched,
            "digest-2",
            None,
            Some("sent to upstream".into()),
            201,
        );
        let tx1 = store.append(&cp1).unwrap();
        let tx2 = store.append(&cp2).unwrap();
        assert!(tx2 > tx1);

        // Simulate a torn write at the tail of the WAL
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(store.path())
            .unwrap();
        std::io::Write::write_all(&mut f, b"{\"tx\":3,\"checkpoint\":{truncated").unwrap();

        let uncertain = resume_uncertain(Kind::Journal, &dir).unwrap();
        assert_eq!(uncertain, vec![cp2]);

        // Resolve with higher fence
        let cp3 = FencedCheckpoint::new(
            "op-002",
            "agent-b",
            2,
            Step(1),
            CheckpointStatus::Completed,
            "digest-2",
            Some(b"receipt-ok".to_vec()),
            None,
            205,
        );
        // Clean WAL append after recovery (re-open on fresh file or newline)
        let dir2 = temp_dir("journal-resolve");
        persist_checkpoint(Kind::Journal, &dir2, &cp1).unwrap();
        persist_checkpoint(Kind::Journal, &dir2, &cp3).unwrap();
        assert!(resume_uncertain(Kind::Journal, &dir2).unwrap().is_empty());
        assert_eq!(
            resume_from(Kind::Journal, &dir2).unwrap(),
            ResumeOutcome::Recovered(vec![cp3])
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }
}
