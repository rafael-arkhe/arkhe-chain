use arkhe_core::{hash_blake3, hash_domain, Digest32};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

const AUDIT_LEDGER_DOMAIN: &str = "ARKHE:GOVERNANCE:AUDIT_LEDGER:v1";
const AUDIT_CHECKPOINT_DOMAIN: &str = "ARKHE:GOVERNANCE:AUDIT_LEDGER_CHECKPOINT:v1";

/// Intervalo padrão de entradas entre checkpoints criptográficos do ledger de auditoria.
pub const DEFAULT_CHECKPOINT_INTERVAL: u64 = 64;

#[derive(Error, Debug)]
pub enum LedgerError {
    #[error("Erro de E/S no ledger de auditoria: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erro de serialização no ledger de auditoria: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Integridade da cadeia de hashes violada na entrada {sequence}: {reason}")]
    ChainIntegrityViolation { sequence: u64, reason: String },
    #[error("Erro de armazenamento no ledger de auditoria: {0}")]
    Storage(String),
}

/// Resumo criptográfico periódico (checkpoint) ancorado a cada `K` entradas do ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointDigest {
    pub checkpoint_sequence: u64,
    pub entry_count: u64,
    pub entry_hash: String,
    pub previous_checkpoint_digest: String,
    pub checkpoint_digest: String,
    pub created_at_unix: u64,
}

/// Carga canônica ordenada lexicograficamente usada no cálculo do `checkpoint_digest`.
#[derive(Serialize)]
struct CanonicalCheckpointPayload<'a> {
    checkpoint_sequence: u64,
    entry_count: u64,
    entry_hash: &'a str,
    previous_checkpoint_digest: &'a str,
}

impl CheckpointDigest {
    /// Recalcula o digest BLAKE3 com separação de domínio para este checkpoint.
    pub fn compute_digest(&self) -> Result<Digest32, LedgerError> {
        let canonical = CanonicalCheckpointPayload {
            checkpoint_sequence: self.checkpoint_sequence,
            entry_count: self.entry_count,
            entry_hash: &self.entry_hash,
            previous_checkpoint_digest: &self.previous_checkpoint_digest,
        };
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(hash_domain(AUDIT_CHECKPOINT_DOMAIN, &bytes))
    }

    /// Constrói um novo `CheckpointDigest` calculando seu digest canônico.
    pub fn new(
        checkpoint_sequence: u64,
        entry_count: u64,
        entry_hash: String,
        previous_checkpoint_digest: String,
        created_at_unix: u64,
    ) -> Result<Self, LedgerError> {
        let mut checkpoint = Self {
            checkpoint_sequence,
            entry_count,
            entry_hash,
            previous_checkpoint_digest,
            checkpoint_digest: String::new(),
            created_at_unix,
        };
        checkpoint.checkpoint_digest = checkpoint.compute_digest()?.to_hex();
        Ok(checkpoint)
    }
}

/// Snapshot O(1) do cabeçalho atual do ledger e do último checkpoint persistido.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerHeadSnapshot {
    pub len: u64,
    pub head_hash: Digest32,
    pub latest_checkpoint: Option<CheckpointDigest>,
}

/// Verifica sequência, encadeamento `previous_hash`, `payload_hash` e `entry_hash` de uma entrada.
pub fn verify_entry_link(
    entry: &AuditLedgerEntry,
    expected_sequence: u64,
    expected_previous_hash: &str,
) -> Result<(), LedgerError> {
    if entry.sequence != expected_sequence {
        return Err(LedgerError::ChainIntegrityViolation {
            sequence: entry.sequence,
            reason: format!(
                "sequência esperada {expected_sequence}, obtida {}",
                entry.sequence
            ),
        });
    }
    if entry.previous_hash != expected_previous_hash {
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
    Ok(())
}

/// Interface de armazenamento persistente ou em memória para o ledger de auditoria.
pub trait AuditLedgerStore: Send {
    /// Retorna metadados O(1) do cabeçalho atual e último checkpoint.
    fn head_snapshot(&self) -> Result<LedgerHeadSnapshot, LedgerError>;

    /// Persiste uma nova entrada já encadeada e retorna o checkpoint gerado, se houver.
    fn append(&mut self, entry: AuditLedgerEntry) -> Result<Option<CheckpointDigest>, LedgerError>;

    /// Verifica o último checkpoint e a janela limitada de entradas posteriores a ele.
    fn verify_tail_since_checkpoint(&self) -> Result<LedgerHeadSnapshot, LedgerError>;

    /// Lista entradas com `sequence > after_sequence.unwrap_or(0)`, opcionalmente limitadas a `limit`.
    fn list_entries(
        &self,
        after_sequence: Option<u64>,
        limit: Option<usize>,
    ) -> Result<Vec<AuditLedgerEntry>, LedgerError>;

    /// Verifica toda a cadeia histórica de forma paginada com memória limitada.
    fn verify_full_chain(&self) -> Result<(), LedgerError> {
        const PAGE_SIZE: usize = 256;
        let mut cursor = 0u64;
        let mut expected_prev = Digest32::ZERO.to_hex();
        let mut expected_seq = 1u64;

        loop {
            let page = self.list_entries(Some(cursor), Some(PAGE_SIZE))?;
            if page.is_empty() {
                break;
            }
            for entry in &page {
                verify_entry_link(entry, expected_seq, &expected_prev)?;
                expected_prev = entry.entry_hash.clone();
                cursor = entry.sequence;
                expected_seq += 1;
            }
            if page.len() < PAGE_SIZE {
                break;
            }
        }
        Ok(())
    }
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

/// Append-only hash-chained audit ledger with optional durable NDJSON file backing.
pub struct AuditLedger {
    entries: Vec<AuditLedgerEntry>,
    head_hash: Digest32,
    path: Option<PathBuf>,
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditLedger {
    pub fn in_memory() -> Self {
        Self {
            entries: Vec::new(),
            head_hash: Digest32::ZERO,
            path: None,
        }
    }

    /// Opens or creates a persistent append-only NDJSON audit ledger file and
    /// verifies the hash chain of any existing entries on startup.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, LedgerError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut ledger = Self {
            entries: Vec::new(),
            head_hash: Digest32::ZERO,
            path: Some(path_buf.clone()),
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

        Ok(ledger)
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

    /// Appends a new event to the hash-chained ledger and flushes to disk if persistent.
    pub fn append(
        &mut self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<AuditLedgerEntry, LedgerError> {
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

        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let serialized = serde_json::to_string(&entry)?;
            writeln!(file, "{serialized}")?;
            file.sync_data()?;
        }

        self.head_hash = entry_digest;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Recomputes and verifies every entry's payload hash, previous_hash link, and entry_hash.
    pub fn verify_chain(&self) -> Result<(), LedgerError> {
        let mut expected_prev = Digest32::ZERO.to_hex();
        for (idx, entry) in self.entries.iter().enumerate() {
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
        Ok(())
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
