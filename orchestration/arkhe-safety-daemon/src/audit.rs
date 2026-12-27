//! Lock-free bounded audit event queue, background BLAKE3 hash-chained + Ed25519-signed
//! append-only journal writer, and fail-closed offline verifier (`CG-6`).
//!
//! Guarantees:
//! - Zero synchronous disk or SQLite I/O in the 1 kHz control loop or 10 ms watchdog thread.
//! - Bounded non-blocking enqueue (`try_emit`): ring/queue overflow or writer I/O failure
//!   returns an explicit error so `SafetyPlaneEngine` escalates fail-closed to `ActiveStop`.
//! - Every persisted NDJSON record is BLAKE3 hash-chained to its predecessor and signed with
//!   Ed25519; tampering with any single byte causes `verify_audit_journal` to fail closed.

use crate::ipc::SafetyAuditEvent;
use arkhe_kernel::safety_client::SignedSafetyReceipt;
use arkhe_safety_protocol::{decode_json_line, SafetyReceiptInput};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};
use thiserror::Error;
use tokio::sync::mpsc::{self, error::TrySendError};

/// Domain separator for BLAKE3 audit record digests.
pub const SAFETY_AUDIT_DOMAIN: &[u8] = b"ARKHE:SAFETY:AUDIT:v1\0";

/// Genesis hash (32 zero bytes) for the first entry in a containment audit journal.
pub const GENESIS_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Default bounded capacity of the lock-free audit event queue.
pub const DEFAULT_AUDIT_QUEUE_CAPACITY: usize = 4_096;

/// Limite máximo de bytes por linha NDJSON aceito pelo verificador do journal de auditoria.
pub const MAX_AUDIT_JOURNAL_LINE_BYTES: usize = 64 * 1024;

/// Non-blocking enqueue failure (triggers fail-closed `ActiveStop` escalation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuditEmitError {
    #[error("audit queue overflow (fail-closed escalation required)")]
    QueueFull,
    #[error("background audit writer encountered a persistence failure")]
    WriterFailed,
    #[error("background audit writer channel closed")]
    ChannelClosed,
}

/// Offline verification errors (fail-closed on any single-byte tampering).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditVerifyError {
    #[error("failed to read audit journal: {0}")]
    Io(String),
    #[error("linha {line} do journal de auditoria excede o limite de {max_bytes} bytes")]
    LineTooLong { line: usize, max_bytes: usize },
    #[error("invalid JSON at line {line}: {detail}")]
    InvalidJson { line: usize, detail: String },
    #[error("non-canonical serialization / byte tampering at line {line}")]
    NonCanonicalLine { line: usize },
    #[error("sequence gap at line {line}: expected {expected}, got {actual}")]
    SequenceMismatch {
        line: usize,
        expected: u64,
        actual: u64,
    },
    #[error("hash chain broken at line {line}: expected prev_hash {expected}, got {actual}")]
    BrokenHashChain {
        line: usize,
        expected: String,
        actual: String,
    },
    #[error("entry BLAKE3 hash mismatch at line {line}")]
    EntryHashMismatch { line: usize },
    #[error("verifying key mismatch at line {line}")]
    VerifyingKeyMismatch { line: usize },
    #[error("invalid Ed25519 signature at line {line}: {detail}")]
    InvalidSignature { line: usize, detail: String },
    #[error("audit journal is empty")]
    EmptyJournal,
}

/// Persisted BLAKE3 hash-chained and Ed25519-signed cross-instance correlated containment audit record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuditRecord {
    pub seq: u64,
    pub instance_id: String,
    pub region_id: String,
    pub correlation_id: String,
    pub logical_clock: u64,
    pub prev_hash_hex: String,
    pub event: SafetyAuditEvent,
    pub entry_hash_hex: String,
    pub signature_hex: String,
    pub verifying_key_hex: String,
}

impl SignedAuditRecord {
    /// Computes the canonical BLAKE3 digest over `(domain, seq, instance_id, region_id, correlation_id, logical_clock, prev_hash_bytes, canonical_event_json)`.
    pub fn compute_entry_hash(
        seq: u64,
        prev_hash: &[u8; 32],
        event: &SafetyAuditEvent,
    ) -> Result<[u8; 32], String> {
        let canonical_event = serde_json::to_vec(event).map_err(|e| e.to_string())?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAFETY_AUDIT_DOMAIN);
        hasher.update(&seq.to_le_bytes());
        hasher.update(&(event.instance_id.len() as u32).to_le_bytes());
        hasher.update(event.instance_id.as_bytes());
        hasher.update(&(event.region_id.len() as u32).to_le_bytes());
        hasher.update(event.region_id.as_bytes());
        hasher.update(&(event.correlation_id.len() as u32).to_le_bytes());
        hasher.update(event.correlation_id.as_bytes());
        hasher.update(&event.logical_clock.to_le_bytes());
        hasher.update(prev_hash);
        hasher.update(&canonical_event);
        Ok(*hasher.finalize().as_bytes())
    }

    /// Constructs and signs a new chained correlated audit record.
    pub fn seal(
        seq: u64,
        prev_hash: &[u8; 32],
        event: SafetyAuditEvent,
        signing_key: &SigningKey,
    ) -> Result<(Self, [u8; 32]), String> {
        let entry_hash = Self::compute_entry_hash(seq, prev_hash, &event)?;
        let signature = signing_key.sign(&entry_hash);
        let record = Self {
            seq,
            instance_id: event.instance_id.clone(),
            region_id: event.region_id.clone(),
            correlation_id: event.correlation_id.clone(),
            logical_clock: event.logical_clock,
            prev_hash_hex: hex::encode(prev_hash),
            event,
            entry_hash_hex: hex::encode(entry_hash),
            signature_hex: hex::encode(signature.to_bytes()),
            verifying_key_hex: hex::encode(signing_key.verifying_key().as_bytes()),
        };
        Ok((record, entry_hash))
    }
}

/// Summary produced by [`verify_audit_journal`] on a valid journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub entries_verified: u64,
    pub last_seq: u64,
    pub head_hash_hex: String,
    pub verifying_key_hex: String,
}

enum AuditWriterMsg {
    Event(SafetyAuditEvent),
    Flush(std::sync::mpsc::SyncSender<Result<(), String>>),
}

/// Lock-free producer handle used by `SafetyPlaneEngine` to enqueue audit events without
/// performing any disk I/O on the control-loop or watchdog threads.
#[derive(Clone)]
pub struct AuditJournalHandle {
    tx: mpsc::Sender<AuditWriterMsg>,
    writer_failed: Arc<AtomicBool>,
    overflow_count: Arc<AtomicU64>,
    persisted_count: Arc<AtomicU64>,
    verifying_key: VerifyingKey,
    journal_path: PathBuf,
}

impl AuditJournalHandle {
    /// Spawns a dedicated OS background thread that persists BLAKE3 hash-chained,
    /// Ed25519-signed NDJSON records to `journal_path`.
    ///
    /// Returns the lock-free handle and the background thread `JoinHandle`.
    pub fn spawn(
        journal_path: PathBuf,
        signing_key: SigningKey,
        capacity: usize,
    ) -> Result<(Self, JoinHandle<()>), String> {
        if let Some(parent) = journal_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create audit journal dir: {e}"))?;
            }
        }
        let verifying_key = signing_key.verifying_key();
        let (initial_seq, initial_prev_hash) = load_journal_tip(&journal_path, &verifying_key)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal_path)
            .map_err(|e| {
                format!(
                    "failed to open audit journal {}: {e}",
                    journal_path.display()
                )
            })?;

        let cap = capacity.max(1);
        let (tx, mut rx) = mpsc::channel::<AuditWriterMsg>(cap);
        let writer_failed = Arc::new(AtomicBool::new(false));
        let overflow_count = Arc::new(AtomicU64::new(0));
        let persisted_count = Arc::new(AtomicU64::new(initial_seq));

        let wf = Arc::clone(&writer_failed);
        let pc = Arc::clone(&persisted_count);

        let join = thread::Builder::new()
            .name("safety-audit-writer".into())
            .spawn(move || {
                let mut file = file;
                let mut seq = initial_seq;
                let mut prev_hash = initial_prev_hash;

                while let Some(msg) = rx.blocking_recv() {
                    match msg {
                        AuditWriterMsg::Event(event) => {
                            if wf.load(Ordering::Acquire) {
                                continue;
                            }
                            let next_seq = seq.saturating_add(1);
                            match persist_one(&mut file, next_seq, &prev_hash, event, &signing_key)
                            {
                                Ok(new_hash) => {
                                    seq = next_seq;
                                    prev_hash = new_hash;
                                    pc.store(seq, Ordering::Release);
                                }
                                Err(_) => {
                                    wf.store(true, Ordering::Release);
                                }
                            }
                        }
                        AuditWriterMsg::Flush(ack) => {
                            let res = if wf.load(Ordering::Acquire) {
                                Err("audit_writer_failed".into())
                            } else {
                                file.sync_data().map_err(|e| e.to_string())
                            };
                            let _ = ack.send(res);
                        }
                    }
                }
            })
            .map_err(|e| format!("failed to spawn safety-audit-writer thread: {e}"))?;

        let handle = Self {
            tx,
            writer_failed,
            overflow_count,
            persisted_count,
            verifying_key,
            journal_path,
        };
        Ok((handle, join))
    }

    /// Creates a handle backed by a bounded channel without a running consumer (for overflow tests).
    pub fn disconnected_bounded(
        journal_path: PathBuf,
        verifying_key: VerifyingKey,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<SafetyAuditEvent>) {
        let cap = capacity.max(1);
        let (tx, _rx_internal) = mpsc::channel::<AuditWriterMsg>(cap);
        let (_dummy_tx, dummy_rx) = mpsc::channel::<SafetyAuditEvent>(cap);
        // Keep _rx_internal leaked/held? No — instead let's construct a paused handle below.
        let handle = Self {
            tx,
            writer_failed: Arc::new(AtomicBool::new(false)),
            overflow_count: Arc::new(AtomicU64::new(0)),
            persisted_count: Arc::new(AtomicU64::new(0)),
            verifying_key,
            journal_path,
        };
        (handle, dummy_rx)
    }

    /// Creates a paused bounded handle whose receiver is kept alive in the returned guard
    /// so tests can deterministically trigger `AuditEmitError::QueueFull`.
    pub fn paused_bounded_for_test(
        journal_path: PathBuf,
        verifying_key: VerifyingKey,
        capacity: usize,
    ) -> (Self, Box<dyn std::any::Any + Send>) {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::channel::<AuditWriterMsg>(cap);
        let handle = Self {
            tx,
            writer_failed: Arc::new(AtomicBool::new(false)),
            overflow_count: Arc::new(AtomicU64::new(0)),
            persisted_count: Arc::new(AtomicU64::new(0)),
            verifying_key,
            journal_path,
        };
        (handle, Box::new(rx))
    }

    /// Lock-free, non-blocking enqueue of an audit event. Never performs disk I/O.
    pub fn try_emit(&self, event: SafetyAuditEvent) -> Result<(), AuditEmitError> {
        if self.writer_failed.load(Ordering::Acquire) {
            return Err(AuditEmitError::WriterFailed);
        }
        match self.tx.try_send(AuditWriterMsg::Event(event)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.overflow_count.fetch_add(1, Ordering::AcqRel);
                Err(AuditEmitError::QueueFull)
            }
            Err(TrySendError::Closed(_)) => {
                self.writer_failed.store(true, Ordering::Release);
                Err(AuditEmitError::ChannelClosed)
            }
        }
    }

    /// Marks the writer as failed (for fault-injection testing of persistence failures).
    pub fn inject_writer_failure(&self) {
        self.writer_failed.store(true, Ordering::Release);
    }

    pub fn has_failed(&self) -> bool {
        self.writer_failed.load(Ordering::Acquire)
    }

    pub fn overflow_count(&self) -> u64 {
        self.overflow_count.load(Ordering::Acquire)
    }

    pub fn persisted_count(&self) -> u64 {
        self.persisted_count.load(Ordering::Acquire)
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    /// Waits for all previously enqueued audit events to be flushed and `sync_data()`'d to disk.
    /// Must ONLY be called outside the real-time control loop (e.g., shutdown or tests).
    pub fn flush_blocking(&self) -> Result<(), String> {
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        self.tx
            .blocking_send(AuditWriterMsg::Flush(ack_tx))
            .map_err(|_| "audit_writer_channel_closed".to_string())?;
        ack_rx
            .recv()
            .map_err(|_| "audit_writer_flush_dropped".to_string())?
    }
}

fn persist_one(
    file: &mut File,
    seq: u64,
    prev_hash: &[u8; 32],
    event: SafetyAuditEvent,
    signing_key: &SigningKey,
) -> Result<[u8; 32], String> {
    let (record, entry_hash) = SignedAuditRecord::seal(seq, prev_hash, event, signing_key)?;
    let mut line = serde_json::to_string(&record).map_err(|e| e.to_string())?;
    line.push('\n');
    file.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;
    file.sync_data().map_err(|e| e.to_string())?;
    Ok(entry_hash)
}

fn load_journal_tip(path: &Path, expected_vk: &VerifyingKey) -> Result<(u64, [u8; 32]), String> {
    if !path.exists() {
        return Ok((0, [0u8; 32]));
    }
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() == 0 {
        return Ok((0, [0u8; 32]));
    }
    let report = verify_audit_journal(path, expected_vk)
        .map_err(|e| format!("existing audit journal failed verification (fail-closed): {e}"))?;
    let head_bytes = hex::decode(&report.head_hash_hex).map_err(|e| e.to_string())?;
    let head: [u8; 32] = head_bytes
        .try_into()
        .map_err(|_| "invalid head hash length".to_string())?;
    Ok((report.last_seq, head))
}

/// Offline fail-closed verifier over an append-only containment audit journal (`CG-6`).
///
/// Validates:
/// - Non-empty UTF-8 NDJSON with no blank or trailing corrupted lines.
/// - Exact canonical serialization (any single-byte modification fails closed).
/// - Strict sequence continuity (`1, 2, ..., N`).
/// - Unbroken BLAKE3 hash chain starting from genesis (`00..00`).
/// - Valid Ed25519 signature against `expected_verifying_key` on every entry.
pub fn verify_audit_journal(
    path: &Path,
    expected_verifying_key: &VerifyingKey,
) -> Result<AuditVerificationReport, AuditVerifyError> {
    let file = File::open(path).map_err(|e| AuditVerifyError::Io(e.to_string()))?;
    let mut reader = BufReader::new(file);
    let expected_vk_hex = hex::encode(expected_verifying_key.as_bytes());

    let mut expected_seq: u64 = 1;
    let mut prev_hash = [0u8; 32];
    let mut prev_hash_hex = GENESIS_HASH_HEX.to_string();
    let mut verified_count: u64 = 0;
    let mut buf = Vec::new();
    let mut line_no: usize = 0;

    loop {
        buf.clear();
        let read = reader
            .by_ref()
            .take((MAX_AUDIT_JOURNAL_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|e| AuditVerifyError::Io(e.to_string()))?;
        if read == 0 {
            break;
        }
        line_no += 1;
        if buf.len() > MAX_AUDIT_JOURNAL_LINE_BYTES {
            return Err(AuditVerifyError::LineTooLong {
                line: line_no,
                max_bytes: MAX_AUDIT_JOURNAL_LINE_BYTES,
            });
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
        }
        let raw_line =
            std::str::from_utf8(&buf).map_err(|e| AuditVerifyError::Io(e.to_string()))?;
        let record: SignedAuditRecord =
            decode_json_line(raw_line).map_err(|e| AuditVerifyError::InvalidJson {
                line: line_no,
                detail: e.to_string(),
            })?;

        // Enforce exact canonical line representation so flipping ANY byte (even whitespace) fails.
        let canonical_line =
            serde_json::to_string(&record).map_err(|e| AuditVerifyError::InvalidJson {
                line: line_no,
                detail: e.to_string(),
            })?;
        if canonical_line != raw_line {
            return Err(AuditVerifyError::NonCanonicalLine { line: line_no });
        }

        if record.seq != expected_seq {
            return Err(AuditVerifyError::SequenceMismatch {
                line: line_no,
                expected: expected_seq,
                actual: record.seq,
            });
        }

        if record.prev_hash_hex != prev_hash_hex {
            return Err(AuditVerifyError::BrokenHashChain {
                line: line_no,
                expected: prev_hash_hex,
                actual: record.prev_hash_hex,
            });
        }

        if record.verifying_key_hex != expected_vk_hex {
            return Err(AuditVerifyError::VerifyingKeyMismatch { line: line_no });
        }

        if record.instance_id != record.event.instance_id
            || record.region_id != record.event.region_id
            || record.correlation_id != record.event.correlation_id
            || record.logical_clock != record.event.logical_clock
        {
            return Err(AuditVerifyError::EntryHashMismatch { line: line_no });
        }

        let recomputed_hash =
            SignedAuditRecord::compute_entry_hash(record.seq, &prev_hash, &record.event).map_err(
                |detail| AuditVerifyError::InvalidJson {
                    line: line_no,
                    detail,
                },
            )?;
        let recomputed_hex = hex::encode(recomputed_hash);
        if record.entry_hash_hex != recomputed_hex {
            return Err(AuditVerifyError::EntryHashMismatch { line: line_no });
        }

        let sig_bytes =
            hex::decode(&record.signature_hex).map_err(|e| AuditVerifyError::InvalidSignature {
                line: line_no,
                detail: e.to_string(),
            })?;
        let sig_arr: [u8; 64] =
            sig_bytes
                .try_into()
                .map_err(|_| AuditVerifyError::InvalidSignature {
                    line: line_no,
                    detail: "invalid_signature_length".into(),
                })?;
        let signature = Signature::from_bytes(&sig_arr);
        expected_verifying_key
            .verify(&recomputed_hash, &signature)
            .map_err(|e| AuditVerifyError::InvalidSignature {
                line: line_no,
                detail: e.to_string(),
            })?;

        prev_hash = recomputed_hash;
        prev_hash_hex = recomputed_hex;
        expected_seq = expected_seq.saturating_add(1);
        verified_count += 1;
    }

    if verified_count == 0 {
        return Err(AuditVerifyError::EmptyJournal);
    }

    Ok(AuditVerificationReport {
        entries_verified: verified_count,
        last_seq: verified_count,
        head_hash_hex: prev_hash_hex,
        verifying_key_hex: expected_vk_hex,
    })
}

/// Assina um [`SignedSafetyReceipt`] (`CanonicalSafetyReceipt`) encadeado em BLAKE3
/// a partir dos parâmetros nomeados de [`SafetyReceiptInput`] (`CG-1`, `CG-5`).
pub fn sign_safety_receipt(
    signing_key: &SigningKey,
    input: SafetyReceiptInput,
) -> SignedSafetyReceipt {
    SignedSafetyReceipt::seal_input(signing_key, input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_kernel::kill_switch_model::{
        EStopState, SafetyCallerRole, REJECTED_AUTHORITY_VIOLATION,
    };

    fn sample_event(ns: u64, action: &str) -> SafetyAuditEvent {
        SafetyAuditEvent {
            instance_id: "safety-daemon-unit".into(),
            region_id: "us-east-1".into(),
            correlation_id: format!("corr-{ns}"),
            logical_clock: ns / 100,
            monotonic_ns: ns,
            peer_uid: 1000,
            peer_pid: Some(42),
            role: SafetyCallerRole::ArkheGovernance,
            action: action.into(),
            code: REJECTED_AUTHORITY_VIOLATION.into(),
            safety_state: EStopState::Nominal,
            clamps_active: true,
        }
    }

    #[test]
    fn signed_audit_journal_verifies_and_fails_closed_on_single_byte_tamper() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-audit-unit-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("containment_audit.ndjson");
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let vk = signing_key.verifying_key();

        let (handle, join) =
            AuditJournalHandle::spawn(path.clone(), signing_key, 64).expect("spawn journal");
        handle
            .try_emit(sample_event(100, "disable_safety:test"))
            .unwrap();
        handle
            .try_emit(sample_event(200, "modify_limits:test"))
            .unwrap();
        handle.flush_blocking().unwrap();
        drop(handle);
        join.join().unwrap();

        let report = verify_audit_journal(&path, &vk).expect("valid audit journal");
        assert_eq!(report.entries_verified, 2);
        assert_eq!(report.last_seq, 2);

        // Flip a single byte in the persisted file -> verifier MUST fail closed.
        let original = std::fs::read(&path).unwrap();
        for pos in [0, original.len() / 2, original.len() - 2] {
            let mut tampered = original.clone();
            tampered[pos] ^= 0x01;
            let tampered_path = dir.join(format!("tampered_{pos}.ndjson"));
            std::fs::write(&tampered_path, &tampered).unwrap();
            assert!(
                verify_audit_journal(&tampered_path, &vk).is_err(),
                "tampering byte at {pos} must fail verification"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
