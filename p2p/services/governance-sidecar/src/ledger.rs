use arkhe_core::{hash_blake3, hash_domain, Digest32};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::sync::watch;

const AUDIT_LEDGER_DOMAIN: &str = "ARKHE:GOVERNANCE:AUDIT_LEDGER:v1";

#[derive(Error, Debug)]
pub enum LedgerError {
    #[error("Erro de E/S no ledger de auditoria: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erro de serialização no ledger de auditoria: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Integridade da cadeia de hashes violada na entrada {sequence}: {reason}")]
    ChainIntegrityViolation { sequence: u64, reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    GateDecision,
    PromotionDecision,
    ConstitutionalVerification,
    EvidenceVerification,
    WeightGateDecision,
    Rollback,
    ProposalSubmitted,
    BftVoteCast,
    HumanQuorumSignature,
    HumanQuorumCertified,
    PermitConsumed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    pub sequence: u64,
    pub timestamp_unix: u64,
    pub event_type: AuditEventType,
    pub runtime_id: String,
    pub payload_hash: String,
    pub payload: serde_json::Value,
    pub previous_hash: String,
    pub entry_hash: String,
}

/// Canonical lexicographically-ordered payload hashed for each ledger entry.
#[derive(Serialize)]
struct CanonicalEntryHashPayload<'a> {
    event_type: &'a AuditEventType,
    payload_hash: &'a str,
    previous_hash: &'a str,
    runtime_id: &'a str,
    sequence: u64,
    timestamp_unix: u64,
}

impl AuditLedgerEntry {
    pub fn compute_entry_hash(&self) -> Result<Digest32, LedgerError> {
        let canonical = CanonicalEntryHashPayload {
            event_type: &self.event_type,
            payload_hash: &self.payload_hash,
            previous_hash: &self.previous_hash,
            runtime_id: &self.runtime_id,
            sequence: self.sequence,
            timestamp_unix: self.timestamp_unix,
        };
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(hash_domain(AUDIT_LEDGER_DOMAIN, &bytes))
    }
}

/// Cached verification status of the hash-chained `AuditLedger`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerificationStatus {
    pub chain_valid: bool,
    pub verified_len: usize,
    pub head_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl LedgerVerificationStatus {
    pub fn valid(verified_len: usize, head_hash: String) -> Self {
        Self {
            chain_valid: true,
            verified_len,
            head_hash,
            last_error: None,
        }
    }

    pub fn invalid(verified_len: usize, head_hash: String, error: String) -> Self {
        Self {
            chain_valid: false,
            verified_len,
            head_hash,
            last_error: Some(error),
        }
    }
}

/// Instantâneo verificado em O(1) do estado de saúde do `AuditLedger`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerHealthSnapshot {
    pub len: usize,
    pub head_hash: String,
    pub chain_valid: bool,
    pub last_verified_sequence: u64,
}

impl Default for LedgerHealthSnapshot {
    fn default() -> Self {
        Self {
            len: 0,
            head_hash: Digest32::ZERO.to_hex(),
            chain_valid: true,
            last_verified_sequence: 0,
        }
    }
}

/// Detached snapshot of the audit ledger suitable for off-worker verification.
#[derive(Clone, Debug)]
pub struct LedgerSnapshot {
    pub entries: Vec<AuditLedgerEntry>,
    pub head_hash: Digest32,
    pub path: Option<PathBuf>,
}

/// Persists a single serialized NDJSON ledger entry durably to disk (`O_APPEND` + `sync_data`).
pub fn persist_entry_blocking(path: &Path, serialized: &str) -> Result<(), LedgerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let mut line = String::with_capacity(serialized.len() + 1);
    line.push_str(serialized);
    line.push('\n');
    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(())
}

/// Append-only hash-chained audit ledger with optional durable NDJSON file backing.
pub struct AuditLedger {
    entries: Vec<AuditLedgerEntry>,
    head_hash: Digest32,
    path: Option<PathBuf>,
    health_tx: watch::Sender<LedgerHealthSnapshot>,
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditLedger {
    pub fn in_memory() -> Self {
        let (health_tx, _) = watch::channel(LedgerHealthSnapshot::default());
        Self {
            entries: Vec::new(),
            head_hash: Digest32::ZERO,
            path: None,
            health_tx,
        }
    }

    /// Opens or creates a persistent append-only NDJSON audit ledger file and
    /// verifies the hash chain of any existing entries on startup.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, LedgerError> {
        let path_buf = path.as_ref().to_path_buf();
        let (health_tx, _) = watch::channel(LedgerHealthSnapshot::default());
        let mut ledger = Self {
            entries: Vec::new(),
            head_hash: Digest32::ZERO,
            path: Some(path_buf.clone()),
            health_tx,
        };

        if path_buf.exists() {
            let file = File::open(&path_buf)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditLedgerEntry = serde_json::from_str(&line)?;
                ledger.entries.push(entry);
            }
            ledger.verify_chain()?;
            if let Some(last) = ledger.entries.last() {
                ledger.head_hash = Digest32::from_hex(&last.entry_hash).map_err(|e| {
                    LedgerError::ChainIntegrityViolation {
                        sequence: last.sequence,
                        reason: e.to_string(),
                    }
                })?;
            }
        }

        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let _append_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path_buf)?;
        ledger.publish_health_snapshot();

        Ok(ledger)
    }

    fn publish_health_snapshot(&self) {
        let last_verified_sequence = self.entries.last().map(|e| e.sequence).unwrap_or(0);
        self.health_tx.send_replace(LedgerHealthSnapshot {
            len: self.entries.len(),
            head_hash: self.head_hash.to_hex(),
            chain_valid: true,
            last_verified_sequence,
        });
    }

    pub fn head_hash(&self) -> Digest32 {
        self.head_hash
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[AuditLedgerEntry] {
        &self.entries
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Clones a detached snapshot of the ledger for off-worker verification.
    pub fn snapshot(&self) -> LedgerSnapshot {
        LedgerSnapshot {
            entries: self.entries.clone(),
            head_hash: self.head_hash,
            path: self.path.clone(),
        }
    }

    /// Retorna um receptor `watch` para leituras em O(1) do instantâneo verificado do ledger.
    pub fn health_snapshot_receiver(&self) -> watch::Receiver<LedgerHealthSnapshot> {
        self.health_tx.subscribe()
    }

    /// Retorna uma cópia do instantâneo de saúde mais recente publicado pelo ledger.
    pub fn health_snapshot(&self) -> LedgerHealthSnapshot {
        self.health_tx.borrow().clone()
    }

    /// Computes a new hash-chained entry and its serialized NDJSON line without mutating state.
    pub fn prepare_entry(
        &self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<(AuditLedgerEntry, Digest32, String), LedgerError> {
        let sequence = (self.entries.len() as u64) + 1;
        let runtime_id = runtime_id.into();
        let payload_bytes = serde_json::to_vec(&payload)?;
        let payload_hash = hash_blake3(&payload_bytes).to_hex();
        let previous_hash = self.head_hash.to_hex();

        let mut entry = AuditLedgerEntry {
            sequence,
            timestamp_unix,
            event_type,
            runtime_id,
            payload_hash,
            payload,
            previous_hash,
            entry_hash: String::new(),
        };
        let entry_digest = entry.compute_entry_hash()?;
        entry.entry_hash = entry_digest.to_hex();
        let serialized = serde_json::to_string(&entry)?;
        Ok((entry, entry_digest, serialized))
    }

    /// Commits a previously prepared (and persisted) entry into in-memory state.
    pub fn commit_prepared_entry(&mut self, entry: AuditLedgerEntry, entry_digest: Digest32) {
        self.head_hash = entry_digest;
        self.entries.push(entry);
        self.publish_health_snapshot();
    }

    /// Appends a new event to the hash-chained ledger and flushes to disk if persistent.
    pub fn append(
        &mut self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<AuditLedgerEntry, LedgerError> {
        let (entry, entry_digest, serialized) =
            self.prepare_entry(event_type, runtime_id, payload, timestamp_unix)?;

        if let Some(path) = &self.path {
            persist_entry_blocking(path, &serialized)?;
        }

        self.commit_prepared_entry(entry.clone(), entry_digest);
        Ok(entry)
    }

    /// Appends a new event to the hash-chained ledger, offloading disk persistence to
    /// `tokio::task::spawn_blocking` so async runtime workers stay free for IPC framing.
    pub async fn append_async(
        &mut self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<AuditLedgerEntry, LedgerError> {
        let (entry, entry_digest, serialized) =
            self.prepare_entry(event_type, runtime_id, payload, timestamp_unix)?;

        if let Some(path) = self.path.clone() {
            tokio::task::spawn_blocking(move || persist_entry_blocking(&path, &serialized))
                .await
                .map_err(|err| {
                    LedgerError::Io(std::io::Error::other(format!(
                        "falha na tarefa bloqueante de persistência do ledger: {err}"
                    )))
                })??;
        }

        self.commit_prepared_entry(entry.clone(), entry_digest);
        Ok(entry)
    }

    /// Recomputes and verifies every entry's payload hash, previous_hash link, and entry_hash.
    pub fn verify_entries(
        entries: &[AuditLedgerEntry],
    ) -> Result<LedgerVerificationStatus, LedgerError> {
        let mut expected_prev = Digest32::ZERO.to_hex();
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.sequence != expected_seq {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: format!(
                        "sequência esperada {expected_seq}, obtida {}",
                        entry.sequence
                    ),
                });
            }
            if entry.previous_hash != expected_prev {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: "divergência em previous_hash".to_string(),
                });
            }
            let computed_payload_hash = hash_blake3(&serde_json::to_vec(&entry.payload)?).to_hex();
            if entry.payload_hash != computed_payload_hash {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: "divergência em payload_hash".to_string(),
                });
            }
            let computed_entry_hash = entry.compute_entry_hash()?.to_hex();
            if entry.entry_hash != computed_entry_hash {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: "divergência em entry_hash".to_string(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(LedgerVerificationStatus::valid(
            entries.len(),
            expected_prev,
        ))
    }

    /// Verifies a detached ledger snapshot (and its backing file if persistent), returning
    /// the resulting `LedgerVerificationStatus`.
    pub fn verify_snapshot(snapshot: &LedgerSnapshot) -> LedgerVerificationStatus {
        let head_hex = snapshot.head_hash.to_hex();
        match Self::verify_entries(&snapshot.entries) {
            Ok(status) => {
                if status.head_hash != head_hex {
                    return LedgerVerificationStatus::invalid(
                        snapshot.entries.len(),
                        head_hex,
                        "divergência entre head_hash e última entrada do ledger".to_string(),
                    );
                }
                if let Some(ref path) = snapshot.path {
                    if path.exists() {
                        if let Err(err) = Self::open(path) {
                            return LedgerVerificationStatus::invalid(
                                snapshot.entries.len(),
                                head_hex,
                                format!("corrupção no arquivo persistente do ledger: {err}"),
                            );
                        }
                    }
                }
                status
            }
            Err(err) => {
                LedgerVerificationStatus::invalid(snapshot.entries.len(), head_hex, err.to_string())
            }
        }
    }

    /// Recomputes and verifies every entry's payload hash, previous_hash link, and entry_hash.
    pub fn verify_chain(&self) -> Result<(), LedgerError> {
        Self::verify_entries(&self.entries).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_ledger_append_and_verify_chain() {
        let mut ledger = AuditLedger::in_memory();
        let e1 = ledger
            .append(
                AuditEventType::GateDecision,
                "quadratic-agi",
                json!({"allowed": true}),
                1_770_000_001,
            )
            .unwrap();
        let e2 = ledger
            .append(
                AuditEventType::Rollback,
                "quadratic-agi",
                json!({"checkpoint_id": "cp_0"}),
                1_770_000_002,
            )
            .unwrap();

        assert_eq!(e1.sequence, 1);
        assert_eq!(e1.previous_hash, Digest32::ZERO.to_hex());
        assert_eq!(e2.sequence, 2);
        assert_eq!(e2.previous_hash, e1.entry_hash);
        assert!(ledger.verify_chain().is_ok());

        // Tampering must be detected
        ledger.entries[0].payload = json!({"allowed": false});
        assert!(ledger.verify_chain().is_err());
    }

    #[test]
    fn test_ledger_persistence_roundtrip() {
        let tmp_path = std::env::temp_dir().join(format!(
            "arkhe_governance_ledger_test_{}.ndjson",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_path);

        {
            let mut ledger = AuditLedger::open(&tmp_path).unwrap();
            ledger
                .append(
                    AuditEventType::GateDecision,
                    "hyperspace-node",
                    json!({"action": "continue"}),
                    1_770_000_010,
                )
                .unwrap();
            ledger
                .append(
                    AuditEventType::HumanQuorumSignature,
                    "operator-1",
                    json!({"approved": true}),
                    1_770_000_011,
                )
                .unwrap();
        }

        let reloaded = AuditLedger::open(&tmp_path).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.verify_chain().is_ok());

        let _ = std::fs::remove_file(&tmp_path);
    }
}
