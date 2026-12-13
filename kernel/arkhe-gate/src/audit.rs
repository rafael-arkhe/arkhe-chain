//! Append-only BLAKE3 hash-chained and Ed25519-signed containment audit log (CG-6).

use crate::WatchdogStage;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const AUDIT_HASH_DOMAIN: &[u8] = b"ARKHE:SAFETY_PLANE:AUDIT:HASH:v1\0";
const AUDIT_SIGN_DOMAIN: &[u8] = b"ARKHE:SAFETY_PLANE:AUDIT:SIGN:v1\0";
pub const GENESIS_PREV_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    DaemonStarted,
    AuthorityViolation,
    ClampActivation,
    WatchdogTransition,
    EStopTriggered,
    PreDispatchCheck,
    PostExecutionReceipt,
}

impl AuditEventKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            AuditEventKind::DaemonStarted => "daemon_started",
            AuditEventKind::AuthorityViolation => "authority_violation",
            AuditEventKind::ClampActivation => "clamp_activation",
            AuditEventKind::WatchdogTransition => "watchdog_transition",
            AuditEventKind::EStopTriggered => "estop_triggered",
            AuditEventKind::PreDispatchCheck => "pre_dispatch_check",
            AuditEventKind::PostExecutionReceipt => "post_execution_receipt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub monotonic_ms: u64,
    pub event: AuditEventKind,
    pub stage: String,
    pub estop_active: bool,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug)]
pub enum AuditError {
    Io(io::Error),
    LockFailed(String),
    CorruptChain(String),
    InvalidSignature(String),
    Serialization(String),
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditError::Io(e) => write!(f, "audit I/O error: {e}"),
            AuditError::LockFailed(msg) => write!(f, "audit file lock failed: {msg}"),
            AuditError::CorruptChain(msg) => write!(f, "audit hash chain corrupt: {msg}"),
            AuditError::InvalidSignature(msg) => write!(f, "audit signature invalid: {msg}"),
            AuditError::Serialization(msg) => write!(f, "audit serialization error: {msg}"),
        }
    }
}

impl std::error::Error for AuditError {}

impl From<io::Error> for AuditError {
    fn from(value: io::Error) -> Self {
        AuditError::Io(value)
    }
}

/// Exclusive-locked, append-only BLAKE3 + Ed25519 audit log writer.
pub struct AuditLog {
    file: File,
    signing_key: SigningKey,
    public_key_hex: String,
    last_hash: [u8; 32],
    next_seq: u64,
    started_at: Instant,
}

impl AuditLog {
    /// Opens (or creates) an append-only audit log file, acquires an exclusive
    /// OS file lock (`try_lock`), and validates any existing chain tail before
    /// accepting new entries. Fails closed if the file cannot be opened, locked,
    /// or verified.
    pub fn open(path: &Path, signing_key: SigningKey) -> Result<Self, AuditError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;

        file.try_lock()
            .map_err(|e| AuditError::LockFailed(e.to_string()))?;

        let (next_seq, last_hash) = verify_existing_reader(BufReader::new(&file))?;
        let public_key_hex = bytes_to_hex(signing_key.verifying_key().as_bytes());

        Ok(Self {
            file,
            signing_key,
            public_key_hex,
            last_hash,
            next_seq,
            started_at: Instant::now(),
        })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Appends a signed, hash-chained record and flushes + syncs it to disk.
    /// Does not advance in-memory chain state if writing or syncing fails.
    pub fn append(
        &mut self,
        event: AuditEventKind,
        stage: WatchdogStage,
        estop_active: bool,
        detail: impl Into<String>,
    ) -> Result<AuditRecord, AuditError> {
        let seq = self.next_seq;
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let monotonic_ms = self.started_at.elapsed().as_millis() as u64;
        let detail = detail.into();
        let stage_str = stage.as_str().to_string();
        let prev_hash_hex = bytes_to_hex(&self.last_hash);

        let entry_hash_bytes = compute_entry_hash(
            seq,
            timestamp_unix_ms,
            monotonic_ms,
            event,
            &stage_str,
            estop_active,
            &detail,
            &prev_hash_hex,
        );
        let entry_hash_hex = bytes_to_hex(&entry_hash_bytes);

        let signing_msg = signing_message(&entry_hash_bytes);
        let signature = self.signing_key.sign(&signing_msg);
        let signature_hex = bytes_to_hex(&signature.to_bytes());

        let record = AuditRecord {
            seq,
            timestamp_unix_ms,
            monotonic_ms,
            event,
            stage: stage_str,
            estop_active,
            detail,
            prev_hash: prev_hash_hex,
            entry_hash: entry_hash_hex,
            public_key: self.public_key_hex.clone(),
            signature: signature_hex,
        };

        let mut line =
            serde_json::to_string(&record).map_err(|e| AuditError::Serialization(e.to_string()))?;
        line.push('\n');

        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.file.sync_data()?;

        self.last_hash = entry_hash_bytes;
        self.next_seq = seq.saturating_add(1);
        Ok(record)
    }
}

/// Generates a fresh Ed25519 signing key from OS entropy (`/dev/urandom` on Unix).
pub fn generate_signing_key() -> io::Result<SigningKey> {
    let mut seed = [0u8; 32];
    #[cfg(unix)]
    {
        let mut urandom = File::open("/dev/urandom")?;
        urandom.read_exact(&mut seed)?;
    }
    #[cfg(not(unix))]
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let hash = blake3::hash(&nanos.to_le_bytes());
        seed.copy_from_slice(hash.as_bytes());
    }
    Ok(SigningKey::from_bytes(&seed))
}

/// Parses a 64-character hex string into an Ed25519 [`SigningKey`].
pub fn signing_key_from_hex(hex_str: &str) -> Result<SigningKey, AuditError> {
    let bytes = hex_to_fixed::<32>(hex_str.trim())
        .map_err(|msg| AuditError::InvalidSignature(format!("invalid signing key hex: {msg}")))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Verifies every record in an audit log file: sequential `seq`, BLAKE3 hash
/// chain links, and Ed25519 signatures.
pub fn verify_audit_log_file(path: &Path) -> Result<Vec<AuditRecord>, AuditError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    let mut expected_prev = [0u8; 32];
    let mut expected_seq = 0u64;

    for (line_no, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(trimmed).map_err(|e| {
            AuditError::CorruptChain(format!("line {}: invalid JSON: {e}", line_no + 1))
        })?;
        verify_record(&record, expected_seq, &expected_prev)?;
        expected_prev = hex_to_fixed::<32>(&record.entry_hash)
            .map_err(|msg| AuditError::CorruptChain(format!("line {}: {msg}", line_no + 1)))?;
        expected_seq += 1;
        records.push(record);
    }

    Ok(records)
}

fn verify_existing_reader<R: BufRead>(reader: R) -> Result<(u64, [u8; 32]), AuditError> {
    let mut expected_prev = [0u8; 32];
    let mut expected_seq = 0u64;
    for (line_no, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(trimmed).map_err(|e| {
            AuditError::CorruptChain(format!("line {}: invalid JSON: {e}", line_no + 1))
        })?;
        verify_record(&record, expected_seq, &expected_prev)?;
        expected_prev = hex_to_fixed::<32>(&record.entry_hash)
            .map_err(|msg| AuditError::CorruptChain(format!("line {}: {msg}", line_no + 1)))?;
        expected_seq += 1;
    }
    Ok((expected_seq, expected_prev))
}

/// Verifies a single [`AuditRecord`] against the expected sequence number and
/// previous 32-byte BLAKE3 hash.
pub fn verify_record(
    record: &AuditRecord,
    expected_seq: u64,
    expected_prev_hash: &[u8; 32],
) -> Result<(), AuditError> {
    if record.seq != expected_seq {
        return Err(AuditError::CorruptChain(format!(
            "expected seq {expected_seq}, found {}",
            record.seq
        )));
    }
    let expected_prev_hex = bytes_to_hex(expected_prev_hash);
    if record.prev_hash != expected_prev_hex {
        return Err(AuditError::CorruptChain(format!(
            "seq {}: prev_hash mismatch (expected {}, found {})",
            record.seq, expected_prev_hex, record.prev_hash
        )));
    }
    let recomputed = compute_entry_hash(
        record.seq,
        record.timestamp_unix_ms,
        record.monotonic_ms,
        record.event,
        &record.stage,
        record.estop_active,
        &record.detail,
        &record.prev_hash,
    );
    let recomputed_hex = bytes_to_hex(&recomputed);
    if record.entry_hash != recomputed_hex {
        return Err(AuditError::CorruptChain(format!(
            "seq {}: entry_hash mismatch (expected {}, found {})",
            record.seq, recomputed_hex, record.entry_hash
        )));
    }
    let pk_bytes = hex_to_fixed::<32>(&record.public_key)
        .map_err(|msg| AuditError::InvalidSignature(format!("seq {}: {msg}", record.seq)))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| AuditError::InvalidSignature(format!("seq {}: {e}", record.seq)))?;
    let sig_bytes = hex_to_fixed::<64>(&record.signature)
        .map_err(|msg| AuditError::InvalidSignature(format!("seq {}: {msg}", record.seq)))?;
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = signing_message(&recomputed);
    verifying_key
        .verify(&msg, &signature)
        .map_err(|e| AuditError::InvalidSignature(format!("seq {}: {e}", record.seq)))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    seq: u64,
    timestamp_unix_ms: u64,
    monotonic_ms: u64,
    event: AuditEventKind,
    stage: &str,
    estop_active: bool,
    detail: &str,
    prev_hash: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AUDIT_HASH_DOMAIN);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&timestamp_unix_ms.to_le_bytes());
    hasher.update(&monotonic_ms.to_le_bytes());
    hasher.update(event.as_str().as_bytes());
    hasher.update(&[0u8]);
    hasher.update(stage.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&[u8::from(estop_active)]);
    hasher.update(detail.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(prev_hash.as_bytes());
    *hasher.finalize().as_bytes()
}

fn signing_message(entry_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUDIT_SIGN_DOMAIN.len() + 32);
    msg.extend_from_slice(AUDIT_SIGN_DOMAIN);
    msg.extend_from_slice(entry_hash);
    msg
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_to_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, s.len()));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for i in 0..N {
        let hi = from_hex_digit(bytes[i * 2])?;
        let lo = from_hex_digit(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_digit(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}
