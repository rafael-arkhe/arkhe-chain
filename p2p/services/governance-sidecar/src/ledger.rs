use crate::ledger_store::SqliteWalAuditLedgerStore;
use arkhe_core::{hash_blake3, hash_domain, Digest32};
use serde::ser::Error as _;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::sync::watch;
use unicode_normalization::{is_nfc, UnicodeNormalization};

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

impl crate::P2CanonicalError for LedgerError {
    fn p2_canonical_code(&self) -> crate::P2CanonicalErrorCode {
        match self {
            Self::Io(_)
            | Self::Serialization(_)
            | Self::ChainIntegrityViolation { .. }
            | Self::Storage(_) => crate::P2CanonicalErrorCode::LedgerPersistenceFailure,
        }
    }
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

fn normalize_nfc(s: &str) -> Cow<'_, str> {
    if is_nfc(s) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.nfc().collect())
    }
}

fn write_canonical_json_string_nfc(s: &str, out: &mut Vec<u8>) {
    let normalized = normalize_nfc(s);
    out.push(b'"');
    for ch in normalized.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{9}' => out.extend_from_slice(b"\\t"),
            '\u{a}' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\u{d}' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_canonical_json_number(
    n: &serde_json::Number,
    out: &mut Vec<u8>,
) -> Result<(), LedgerError> {
    if let Some(i) = n.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    let f = n.as_f64().ok_or_else(|| {
        LedgerError::Serialization(serde_json::Error::custom(format!(
            "FAIL_CLOSED: número JSON inválido no digest canônico do ledger: {n}"
        )))
    })?;
    if !f.is_finite() {
        return Err(LedgerError::Serialization(serde_json::Error::custom(
            format!("FAIL_CLOSED: número não-finito ({f}) proibido no digest canônico do ledger"),
        )));
    }
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    if f.fract() == 0.0 && f.abs() < 1e21 {
        out.extend_from_slice(format!("{f:.0}").as_bytes());
        return Ok(());
    }
    let formatted = serde_json::to_string(&f)?;
    out.extend_from_slice(formatted.as_bytes());
    Ok(())
}

fn write_canonical_json_value_nfc(
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), LedgerError> {
    match value {
        serde_json::Value::Null => {
            out.extend_from_slice(b"null");
            Ok(())
        }
        serde_json::Value::Bool(true) => {
            out.extend_from_slice(b"true");
            Ok(())
        }
        serde_json::Value::Bool(false) => {
            out.extend_from_slice(b"false");
            Ok(())
        }
        serde_json::Value::Number(n) => write_canonical_json_number(n, out),
        serde_json::Value::String(s) => {
            write_canonical_json_string_nfc(s, out);
            Ok(())
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value_nfc(item, out)?;
            }
            out.push(b']');
            Ok(())
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(Cow<'_, str>, &serde_json::Value)> =
                Vec::with_capacity(map.len());
            for (key, val) in map {
                entries.push((normalize_nfc(key), val));
            }
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(LedgerError::Serialization(serde_json::Error::custom(
                    "FAIL_CLOSED: chaves JSON duplicadas após normalização Unicode NFC",
                )));
            }
            out.push(b'{');
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_string_nfc(key, out);
                out.push(b':');
                write_canonical_json_value_nfc(val, out)?;
            }
            out.push(b'}');
            Ok(())
        }
    }
}

/// Serializa um `serde_json::Value` em bytes canônicos `UTF-8 -> NFC -> RFC 8785 JCS`.
pub(crate) fn canonical_json_bytes_nfc(value: &serde_json::Value) -> Result<Vec<u8>, LedgerError> {
    let mut out = Vec::new();
    write_canonical_json_value_nfc(value, &mut out)?;
    Ok(out)
}

/// Calcula o hash BLAKE3 hexadecimal canônico (UTF-8 -> NFC -> RFC 8785 JCS) de um payload JSON.
pub fn canonical_payload_hash_nfc(payload: &serde_json::Value) -> Result<String, LedgerError> {
    let bytes = canonical_json_bytes_nfc(payload)?;
    Ok(hash_blake3(&bytes).to_hex())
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
    let computed_payload_hash = canonical_payload_hash_nfc(&entry.payload)?;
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
    EpQuorumAuthorization,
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
        let value = serde_json::to_value(&canonical)?;
        let bytes = canonical_json_bytes_nfc(&value)?;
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
    pub latest_checkpoint: Option<CheckpointDigest>,
}

impl Default for LedgerHealthSnapshot {
    fn default() -> Self {
        Self {
            len: 0,
            head_hash: Digest32::ZERO.to_hex(),
            chain_valid: true,
            last_verified_sequence: 0,
            latest_checkpoint: None,
        }
    }
}

/// Ledger de auditoria append-only encadeado por hash respaldado por [`AuditLedgerStore`] (SQLite WAL).
pub struct AuditLedger {
    store: Box<dyn AuditLedgerStore>,
    head_hash: Digest32,
    len: u64,
    latest_checkpoint: Option<CheckpointDigest>,
    path: Option<PathBuf>,
    health_tx: watch::Sender<LedgerHealthSnapshot>,
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditLedger {
    /// Cria um ledger SQLite em memória com o intervalo padrão de checkpoints.
    pub fn in_memory() -> Self {
        Self::in_memory_with_checkpoint_interval(DEFAULT_CHECKPOINT_INTERVAL)
            .expect("falha ao inicializar AuditLedger SQLite em memória")
    }

    /// Cria um ledger SQLite em memória com intervalo de checkpoints configurável.
    pub fn in_memory_with_checkpoint_interval(
        checkpoint_interval: u64,
    ) -> Result<Self, LedgerError> {
        let store = SqliteWalAuditLedgerStore::in_memory(checkpoint_interval)?;
        Self::with_store(Box::new(store))
    }

    /// Abre ou cria um ledger persistente em SQLite WAL, importando uma única vez arquivos NDJSON legados.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, LedgerError> {
        Self::open_with_checkpoint_interval(path, DEFAULT_CHECKPOINT_INTERVAL)
    }

    /// Abre ou cria um ledger persistente em SQLite WAL com intervalo de checkpoints configurável.
    pub fn open_with_checkpoint_interval<P: AsRef<Path>>(
        path: P,
        checkpoint_interval: u64,
    ) -> Result<Self, LedgerError> {
        let path_buf = path.as_ref().to_path_buf();
        let store = SqliteWalAuditLedgerStore::open(&path_buf, checkpoint_interval)?;
        let mut ledger = Self::with_store(Box::new(store))?;
        ledger.path = Some(path_buf);
        Ok(ledger)
    }

    /// Constrói um `AuditLedger` a partir de uma implementação customizada de [`AuditLedgerStore`].
    pub fn with_store(store: Box<dyn AuditLedgerStore>) -> Result<Self, LedgerError> {
        let snapshot = store.head_snapshot()?;
        let initial_health = LedgerHealthSnapshot {
            len: snapshot.len as usize,
            head_hash: snapshot.head_hash.to_hex(),
            chain_valid: true,
            last_verified_sequence: snapshot.len,
            latest_checkpoint: snapshot.latest_checkpoint.clone(),
        };
        let (health_tx, _) = watch::channel(initial_health);
        Ok(Self {
            store,
            head_hash: snapshot.head_hash,
            len: snapshot.len,
            latest_checkpoint: snapshot.latest_checkpoint,
            path: None,
            health_tx,
        })
    }

    fn publish_health_snapshot(&self) {
        self.health_tx.send_replace(LedgerHealthSnapshot {
            len: self.len as usize,
            head_hash: self.head_hash.to_hex(),
            chain_valid: true,
            last_verified_sequence: self.len,
            latest_checkpoint: self.latest_checkpoint.clone(),
        });
    }

    pub fn head_hash(&self) -> Digest32 {
        self.head_hash
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn latest_checkpoint(&self) -> Option<&CheckpointDigest> {
        self.latest_checkpoint.as_ref()
    }

    pub fn head_snapshot(&self) -> Result<LedgerHeadSnapshot, LedgerError> {
        self.store.head_snapshot()
    }

    /// Lista entradas paginadas com `sequence > after_sequence.unwrap_or(0)`.
    pub fn list_entries(
        &self,
        after_sequence: Option<u64>,
        limit: Option<usize>,
    ) -> Result<Vec<AuditLedgerEntry>, LedgerError> {
        self.store.list_entries(after_sequence, limit)
    }

    /// Verifica apenas o último checkpoint persistido e a janela limitada de cauda (O(K)).
    pub fn verify_tail_since_checkpoint(&self) -> Result<LedgerHeadSnapshot, LedgerError> {
        self.store.verify_tail_since_checkpoint()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Retorna um receptor `watch` para leituras em O(1) do instantâneo verificado do ledger.
    pub fn health_snapshot_receiver(&self) -> watch::Receiver<LedgerHealthSnapshot> {
        self.health_tx.subscribe()
    }

    /// Retorna uma cópia do instantâneo de saúde mais recente publicado pelo ledger.
    pub fn health_snapshot(&self) -> LedgerHealthSnapshot {
        self.health_tx.borrow().clone()
    }

    /// Anexa um novo evento à cadeia de hashes e persiste de forma atômica no store WAL.
    pub fn append(
        &mut self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<AuditLedgerEntry, LedgerError> {
        let sequence = self.len + 1;
        let runtime_id = runtime_id.into();
        let payload_hash = canonical_payload_hash_nfc(&payload)?;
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

        let maybe_checkpoint = self.store.append(entry.clone())?;
        self.head_hash = entry_digest;
        self.len = sequence;
        if let Some(cp) = maybe_checkpoint {
            self.latest_checkpoint = Some(cp);
        }
        self.publish_health_snapshot();
        Ok(entry)
    }

    /// Recalcula e verifica uma fatia de entradas da cadeia de hashes.
    pub fn verify_entries(
        entries: &[AuditLedgerEntry],
    ) -> Result<LedgerVerificationStatus, LedgerError> {
        let mut expected_prev = Digest32::ZERO.to_hex();
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            verify_entry_link(entry, expected_seq, &expected_prev)?;
            expected_prev = entry.entry_hash.clone();
        }
        Ok(LedgerVerificationStatus::valid(
            entries.len(),
            expected_prev,
        ))
    }

    /// Recalcula e verifica toda a cadeia histórica de forma paginada.
    pub fn verify_chain(&self) -> Result<(), LedgerError> {
        self.store.verify_full_chain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    #[test]
    fn test_ledger_append_and_verify_chain() {
        let mut ledger = AuditLedger::in_memory_with_checkpoint_interval(2).unwrap();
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
        let snapshot = ledger.verify_tail_since_checkpoint().unwrap();
        assert_eq!(snapshot.len, 2);
        assert_eq!(
            snapshot
                .latest_checkpoint
                .as_ref()
                .map(|c| c.checkpoint_sequence),
            Some(2)
        );
    }

    #[test]
    fn test_ledger_persistence_roundtrip_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe_governance_ledger_wal_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ledger.sqlite");

        let expected_head = {
            let mut ledger = AuditLedger::open_with_checkpoint_interval(&db_path, 2).unwrap();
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
            ledger
                .append(
                    AuditEventType::Rollback,
                    "hyperspace-node",
                    json!({"checkpoint_id": "cp_1"}),
                    1_770_000_012,
                )
                .unwrap();
            ledger.head_hash()
        };

        let reloaded = AuditLedger::open_with_checkpoint_interval(&db_path, 2).unwrap();
        assert_eq!(reloaded.len(), 3);
        assert_eq!(reloaded.head_hash(), expected_head);
        assert!(reloaded.verify_chain().is_ok());
        let snap = reloaded.verify_tail_since_checkpoint().unwrap();
        assert_eq!(
            snap.latest_checkpoint
                .as_ref()
                .map(|c| c.checkpoint_sequence),
            Some(2)
        );

        let page1 = reloaded.list_entries(None, Some(2)).unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].sequence, 1);
        assert_eq!(page1[1].sequence, 2);
        let page2 = reloaded.list_entries(Some(2), Some(2)).unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].sequence, 3);

        // Adulteração em entrada da cauda deve falhar na verificação de checkpoint/cauda.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE audit_entries SET payload_json = ?1 WHERE sequence = 3",
            [r#"{"checkpoint_id":"tampered"}"#],
        )
        .unwrap();
        drop(conn);

        assert!(reloaded.verify_tail_since_checkpoint().is_err());
        assert!(AuditLedger::open_with_checkpoint_interval(&db_path, 2).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_ndjson_migration_valid_and_tampered() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe_governance_ledger_ndjson_mig_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let legacy_path = dir.join("legacy_ledger.ndjson");

        // Constrói entradas legadas válidas usando a mesma fórmula canônica BLAKE3.
        let mut temp_mem = AuditLedger::in_memory();
        let e1 = temp_mem
            .append(
                AuditEventType::GateDecision,
                "quadratic-agi",
                json!({"allowed": true, "step": 1}),
                1_770_000_100,
            )
            .unwrap();
        let e2 = temp_mem
            .append(
                AuditEventType::Rollback,
                "quadratic-agi",
                json!({"checkpoint_id": "cp_legacy"}),
                1_770_000_101,
            )
            .unwrap();
        let expected_head = temp_mem.head_hash();

        {
            let mut file = std::fs::File::create(&legacy_path).unwrap();
            writeln!(file, "{}", serde_json::to_string(&e1).unwrap()).unwrap();
            writeln!(file, "{}", serde_json::to_string(&e2).unwrap()).unwrap();
        }

        // 1. Migração válida preserva exatamente o head_hash e todas as entradas.
        let migrated = AuditLedger::open_with_checkpoint_interval(&legacy_path, 2).unwrap();
        assert_eq!(migrated.len(), 2);
        assert_eq!(migrated.head_hash(), expected_head);
        assert!(migrated.verify_chain().is_ok());
        assert!(migrated.verify_tail_since_checkpoint().is_ok());
        assert_eq!(
            migrated
                .latest_checkpoint()
                .map(|cp| cp.checkpoint_sequence),
            Some(2)
        );
        drop(migrated);

        // Reabertura subsequente usa o banco SQLite WAL diretamente (importação única).
        let reopened = AuditLedger::open_with_checkpoint_interval(&legacy_path, 2).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened.head_hash(), expected_head);

        // 2. NDJSON adulterado deve ser rejeitado (fail-closed) na migração.
        let tampered_path = dir.join("tampered_ledger.ndjson");
        let mut bad_e2 = e2.clone();
        bad_e2.payload = json!({"checkpoint_id": "forged"});
        {
            let mut file = std::fs::File::create(&tampered_path).unwrap();
            writeln!(file, "{}", serde_json::to_string(&e1).unwrap()).unwrap();
            writeln!(file, "{}", serde_json::to_string(&bad_e2).unwrap()).unwrap();
        }
        let err = AuditLedger::open(&tampered_path)
            .err()
            .expect("NDJSON adulterado deve falhar na importação");
        assert!(matches!(
            err,
            LedgerError::ChainIntegrityViolation { sequence: 2, .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_ledger_payload_hash_invariant_under_nfc_nfd_and_key_order() {
        // Chaves com equivalência NFC/NFD ("café") e ordem de chaves distinta,
        // incluindo BMP (\u{E000}) e plano suplementar (\u{1F600}) para exercitar ordenação UTF-16 JCS.
        let payload_nfd: serde_json::Value = serde_json::from_str(
            "{\"z_emoji\":\"\u{1F600}\",\"\u{E000}\":1,\"\u{1F600}\":2,\"cafe\u{0301}\":{\"nota\":\"ac\u{0327}a\u{0303}o\",\"b\":2,\"a\":1}}",
        )
        .unwrap();
        let payload_nfc: serde_json::Value = serde_json::from_str(
            "{\"caf\u{00e9}\":{\"a\":1,\"b\":2,\"nota\":\"a\u{00e7}\u{00e3}o\"},\"\u{1F600}\":2,\"\u{E000}\":1,\"z_emoji\":\"\u{1F600}\"}",
        )
        .unwrap();

        let hash_nfd = canonical_payload_hash_nfc(&payload_nfd).unwrap();
        let hash_nfc = canonical_payload_hash_nfc(&payload_nfc).unwrap();
        assert_eq!(
            hash_nfd, hash_nfc,
            "payload_hash deve ser invariante sob normalização NFC/NFD e ordenação de chaves"
        );

        // Verifica também a invariância em AuditLedger::append, verify_entry_link e verify_tail_since_checkpoint.
        let mut ledger_nfd = AuditLedger::in_memory_with_checkpoint_interval(1).unwrap();
        let mut ledger_nfc = AuditLedger::in_memory_with_checkpoint_interval(1).unwrap();

        let e_nfd = ledger_nfd
            .append(
                AuditEventType::GateDecision,
                "runtime-cafe\u{0301}",
                payload_nfd,
                1_770_000_500,
            )
            .unwrap();
        let e_nfc = ledger_nfc
            .append(
                AuditEventType::GateDecision,
                "runtime-caf\u{00e9}",
                payload_nfc.clone(),
                1_770_000_500,
            )
            .unwrap();

        assert_eq!(e_nfd.payload_hash, e_nfc.payload_hash);
        assert_eq!(e_nfd.entry_hash, e_nfc.entry_hash);

        let mut swapped = e_nfd.clone();
        swapped.payload = payload_nfc;
        assert!(verify_entry_link(&swapped, 1, &Digest32::ZERO.to_hex()).is_ok());
        assert!(ledger_nfd.verify_tail_since_checkpoint().is_ok());
        assert!(ledger_nfc.verify_tail_since_checkpoint().is_ok());

        // Colisão de chaves após normalização NFC deve ser rejeitada fail-closed.
        let colliding: serde_json::Value =
            serde_json::from_str("{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}").unwrap();
        assert!(
            canonical_payload_hash_nfc(&colliding).is_err(),
            "chaves JSON colidentes após normalização NFC devem ser rejeitadas"
        );
    }
}
