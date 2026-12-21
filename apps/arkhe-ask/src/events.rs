//! At-least-once outbox transport with a durable idempotent proof projection.
//! No answer, query or claim text is sent to Kafka.
use crate::pipeline::CitationProof;
use crate::rls::RlsPool;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    Digest32,
};
use arkhe_runtime::portable_wer::{
    HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider, TimestampProvider, WerSigner,
};
use arkhe_wormgraph::{
    akg_mmr::{verify_inclusion_proof_checked, InclusionProof, PROFILE_ID},
    anchor::{CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust},
    regenerate::{advance_peaks, CheckpointBinding, MmrSnapshot, PROFILE_DIGEST_HEX},
    WormGraph,
};
use async_trait::async_trait;
use rskafka::{
    client::{
        partition::{Compression, OffsetAt, PartitionClient, UnknownTopicHandling},
        ClientBuilder,
    },
    record::Record,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::Instrument;

/// Default Postgres connection acquire timeout for both HTTP and worker pools.
pub const DEFAULT_PG_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
/// Default maximum connections for the HTTP + `/readyz` Postgres pool.
pub const DEFAULT_HTTP_PG_MAX_CONNECTIONS: u32 = 5;
/// Default maximum connections for the isolated background outbox worker Postgres pool.
pub const DEFAULT_WORKER_PG_MAX_CONNECTIONS: u32 = 3;
/// Default SQLx prepared statement cache capacity (`0` for PgBouncer transaction pooling compatibility).
pub const DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0;
/// Environment variable enabling PgBouncer transaction pooling compatibility (`statement_cache_capacity = 0`).
pub const ENV_PG_TRANSACTION_POOLING: &str = "ARKHE_PG_TRANSACTION_POOLING";
/// Default bounded timeout for external KMS, RFC 3161 TSA, and Rekor HTTP calls.
pub const DEFAULT_EXTERNAL_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default lease duration held by an outbox relay worker while publishing to Kafka.
pub const DEFAULT_OUTBOX_LEASE_DURATION: Duration = Duration::from_secs(30);
/// Default maximum concurrent per-partition Kafka `OffsetAt::Latest` RPCs during lag checks.
pub const DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY: usize = 16;
/// Default per-partition timeout for Kafka `OffsetAt::Latest` RPCs during lag checks.
pub const DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cadence for background Kafka partition lag sampling.
pub const DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
/// Default maximum concurrency for per-partition `OffsetAt::Latest` RPC fan-out.
pub const DEFAULT_LAG_SAMPLE_CONCURRENCY: usize = 8;
/// Default maximum number of contiguous Kafka records batched into one epoch MMR checkpoint per tick.
pub const DEFAULT_OUTBOX_MAX_BATCH_SIZE: usize = 64;

const MAX_ANCHOR_COMMIT_RETRIES: usize = 5;

fn parse_env_u32(name: &str) -> Option<u32> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&n| n > 0)
}

fn parse_env_usize_allow_zero(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
}

fn parse_env_duration_ms(name: &str) -> Option<Duration> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
}

/// Returns `true` when `ARKHE_PG_TRANSACTION_POOLING` is set to `"true"` or `"1"` (case-insensitive).
pub fn pg_transaction_pooling_enabled() -> bool {
    std::env::var(ENV_PG_TRANSACTION_POOLING)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        .unwrap_or(false)
}

/// Returns `0` when `ARKHE_PG_TRANSACTION_POOLING=true` (required for PgBouncer `pool_mode = transaction`),
/// otherwise [`DEFAULT_PG_STATEMENT_CACHE_CAPACITY`].
pub fn default_statement_cache_capacity() -> usize {
    if pg_transaction_pooling_enabled() {
        0
    } else {
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY
    }
}

/// Parses `database_url` into [`sqlx::postgres::PgConnectOptions`] applying the configured
/// `statement_cache_capacity`.
pub fn parse_pg_connect_options(
    database_url: &str,
    statement_cache_capacity: usize,
) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
    let opts: sqlx::postgres::PgConnectOptions = database_url.parse()?;
    Ok(opts.statement_cache_capacity(statement_cache_capacity))
}

/// Resolve a bounded timeout for an external custody/transparency client from environment variables.
pub fn external_client_timeout(specific_env: &str) -> Duration {
    parse_env_duration_ms(specific_env)
        .or_else(|| parse_env_duration_ms("ARKHE_ASK_EXTERNAL_TIMEOUT_MS"))
        .unwrap_or(DEFAULT_EXTERNAL_CLIENT_TIMEOUT)
}

/// Configuration for the isolated HTTP/readiness and background worker Postgres pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PgPoolConfig {
    pub http_max_connections: u32,
    pub http_acquire_timeout: Duration,
    pub worker_max_connections: u32,
    pub worker_acquire_timeout: Duration,
    pub statement_cache_capacity: usize,
}

impl Default for PgPoolConfig {
    fn default() -> Self {
        Self {
            http_max_connections: DEFAULT_HTTP_PG_MAX_CONNECTIONS,
            http_acquire_timeout: DEFAULT_PG_ACQUIRE_TIMEOUT,
            worker_max_connections: DEFAULT_WORKER_PG_MAX_CONNECTIONS,
            worker_acquire_timeout: DEFAULT_PG_ACQUIRE_TIMEOUT,
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        }
    }
}

impl PgPoolConfig {
    pub fn from_env() -> Self {
        let shared_timeout = parse_env_duration_ms("ARKHE_PG_ACQUIRE_TIMEOUT_MS")
            .unwrap_or(DEFAULT_PG_ACQUIRE_TIMEOUT);
        Self {
            http_max_connections: parse_env_u32("ARKHE_HTTP_PG_MAX_CONNECTIONS")
                .unwrap_or(DEFAULT_HTTP_PG_MAX_CONNECTIONS),
            http_acquire_timeout: parse_env_duration_ms("ARKHE_HTTP_PG_ACQUIRE_TIMEOUT_MS")
                .unwrap_or(shared_timeout),
            worker_max_connections: parse_env_u32("ARKHE_WORKER_PG_MAX_CONNECTIONS")
                .unwrap_or(DEFAULT_WORKER_PG_MAX_CONNECTIONS),
            worker_acquire_timeout: parse_env_duration_ms("ARKHE_WORKER_PG_ACQUIRE_TIMEOUT_MS")
                .unwrap_or(shared_timeout),
            statement_cache_capacity: if pg_transaction_pooling_enabled() {
                0
            } else {
                parse_env_usize_allow_zero("ARKHE_PG_STATEMENT_CACHE_CAPACITY")
                    .unwrap_or_else(default_statement_cache_capacity)
            },
        }
    }

    pub fn connect_options(
        &self,
        database_url: &str,
    ) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
        Ok(database_url
            .parse::<sqlx::postgres::PgConnectOptions>()?
            .statement_cache_capacity(self.statement_cache_capacity))
    }

    pub fn http_pool_options(&self) -> sqlx::postgres::PgPoolOptions {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.http_max_connections)
            .acquire_timeout(self.http_acquire_timeout)
    }

    pub fn worker_pool_options(&self) -> sqlx::postgres::PgPoolOptions {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.worker_max_connections)
            .acquire_timeout(self.worker_acquire_timeout)
    }

    pub async fn connect_http(&self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let connect_options = self.connect_options(database_url)?;
        self.http_pool_options().connect_with(connect_options).await
    }

    pub async fn connect_worker(&self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let connect_options = self.connect_options(database_url)?;
        self.worker_pool_options()
            .connect_with(connect_options)
            .await
    }
}

/// Configurable PostgreSQL connection pool sizing, acquire timeout, and
/// prepared statement cache capacity (defaults to `0` for PgBouncer
/// transaction pooling compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbPoolConfig {
    pub max_connections: u32,
    pub acquire_timeout: Duration,
    pub statement_cache_capacity: usize,
}

impl DbPoolConfig {
    pub fn http_default() -> Self {
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(2),
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        }
    }

    pub fn worker_default() -> Self {
        Self {
            max_connections: 4,
            acquire_timeout: Duration::from_secs(5),
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        }
    }

    pub fn http_from_env() -> Self {
        Self::from_env_vars(
            "ARKHE_ASK_HTTP_DB_MAX_CONNECTIONS",
            "ARKHE_ASK_HTTP_DB_ACQUIRE_TIMEOUT_MS",
            Self::http_default(),
        )
    }

    pub fn worker_from_env() -> Self {
        Self::from_env_vars(
            "ARKHE_ASK_WORKER_DB_MAX_CONNECTIONS",
            "ARKHE_ASK_WORKER_DB_ACQUIRE_TIMEOUT_MS",
            Self::worker_default(),
        )
    }

    fn from_env_vars(max_var: &str, timeout_var: &str, default: Self) -> Self {
        let max_connections = std::env::var(max_var)
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default.max_connections);
        let acquire_timeout = std::env::var(timeout_var)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(default.acquire_timeout);
        let statement_cache_capacity = if pg_transaction_pooling_enabled() {
            0
        } else {
            parse_env_usize_allow_zero("ARKHE_ASK_DB_STATEMENT_CACHE_CAPACITY")
                .unwrap_or(default.statement_cache_capacity)
        };
        Self {
            max_connections,
            acquire_timeout,
            statement_cache_capacity,
        }
    }

    pub const fn with_statement_cache_capacity(mut self, statement_cache_capacity: usize) -> Self {
        self.statement_cache_capacity = statement_cache_capacity;
        self
    }

    pub fn connect_options(
        self,
        database_url: &str,
    ) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
        Ok(database_url
            .parse::<sqlx::postgres::PgConnectOptions>()?
            .statement_cache_capacity(self.statement_cache_capacity))
    }

    pub fn options(self) -> sqlx::postgres::PgPoolOptions {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(self.acquire_timeout)
    }

    pub async fn connect(self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let connect_options = self.connect_options(database_url)?;
        self.options().connect_with(connect_options).await
    }
}

/// Low-cardinality classification of permanent Kafka poison-pill errors.
/// Never carries tenant IDs, event IDs, or raw payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoisonPillReason {
    Tombstone,
    InvalidJson,
    KeyMismatch,
    InvalidEvent,
    UnadmittedEvent,
    AnchorCollision,
}

impl PoisonPillReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tombstone => "tombstone",
            Self::InvalidJson => "invalid_json",
            Self::KeyMismatch => "key_mismatch",
            Self::InvalidEvent => "invalid_event",
            Self::UnadmittedEvent => "unadmitted_event",
            Self::AnchorCollision => "anchor_collision",
        }
    }

    /// Diagnostic reason token emitted in `<topic>.dlq` headers and `arkhe_kafka_dlq_published_total`.
    pub const fn dlq_reason(self) -> &'static str {
        match self {
            Self::Tombstone => "tombstone",
            Self::InvalidJson => "malformed_json",
            Self::KeyMismatch => "key_mismatch",
            Self::InvalidEvent => "invalid_event",
            Self::UnadmittedEvent => "unadmitted_outbox",
            Self::AnchorCollision => "anchor_collision",
        }
    }
}

/// Classification of errors produced during outbox consumption and anchoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxCycleError {
    /// Recoverable database, network, broker, or external service failure.
    Transient(String),
    /// Permanent malformed or unauthorized Kafka record requiring operator intervention.
    PoisonPill {
        reason: PoisonPillReason,
        detail: String,
    },
}

impl OutboxCycleError {
    pub fn transient(detail: impl Into<String>) -> Self {
        Self::Transient(detail.into())
    }

    pub fn poison_pill(reason: PoisonPillReason, detail: impl Into<String>) -> Self {
        Self::PoisonPill {
            reason,
            detail: detail.into(),
        }
    }

    pub fn poison_pill_reason(&self) -> Option<PoisonPillReason> {
        match self {
            Self::PoisonPill { reason, .. } => Some(*reason),
            Self::Transient(_) => None,
        }
    }

    /// Fallback classifier for legacy `Result<_, String>` backends.
    pub fn from_message(msg: String) -> Self {
        if msg.contains("Kafka tombstone is not a proof event") {
            Self::poison_pill(PoisonPillReason::Tombstone, msg)
        } else if msg.contains("Kafka key and event id differ") {
            Self::poison_pill(PoisonPillReason::KeyMismatch, msg)
        } else if msg.contains("Kafka event is not admitted by the verified outbox") {
            Self::poison_pill(PoisonPillReason::UnadmittedEvent, msg)
        } else if msg.contains("anchor id collision") {
            Self::poison_pill(PoisonPillReason::AnchorCollision, msg)
        } else {
            Self::Transient(msg)
        }
    }
}

impl fmt::Display for OutboxCycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(detail) => f.write_str(detail),
            Self::PoisonPill { reason, detail } => {
                write!(f, "poison_pill({}): {}", reason.as_str(), detail)
            }
        }
    }
}

impl std::error::Error for OutboxCycleError {}

impl From<String> for OutboxCycleError {
    fn from(value: String) -> Self {
        Self::Transient(value)
    }
}

impl From<&str> for OutboxCycleError {
    fn from(value: &str) -> Self {
        Self::Transient(value.to_string())
    }
}

/// Classification of per-record consumption failures into permanent poison pills
/// (quarantined atomically with cursor advance) vs transient infrastructure failures
/// (retried with backoff without advancing the cursor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeRecordError {
    Permanent {
        reason: PoisonPillReason,
        detail: String,
    },
    Transient(String),
}

/// Parse and structurally validate a raw Kafka record into a [`VerifiedEvent`],
/// classifying malformed payloads, tombstones, key mismatches, and invalid events
/// as permanent poison-pill errors.
pub fn parse_kafka_record(
    record: &rskafka::record::RecordAndOffset,
) -> Result<VerifiedEvent, ConsumeRecordError> {
    let raw = record
        .record
        .value
        .as_ref()
        .ok_or_else(|| ConsumeRecordError::Permanent {
            reason: PoisonPillReason::Tombstone,
            detail: "Kafka tombstone is not a proof event".into(),
        })?;
    let event: VerifiedEvent =
        serde_json::from_slice(raw).map_err(|e| ConsumeRecordError::Permanent {
            reason: PoisonPillReason::InvalidJson,
            detail: format!("invalid VerifiedEvent JSON: {e}"),
        })?;
    if record.record.key.as_deref() != Some(event.event_id.as_bytes()) {
        return Err(ConsumeRecordError::Permanent {
            reason: PoisonPillReason::KeyMismatch,
            detail: "Kafka key and event id differ".into(),
        });
    }
    event
        .envelope()
        .map_err(|e| ConsumeRecordError::Permanent {
            reason: PoisonPillReason::InvalidEvent,
            detail: e,
        })?;
    Ok(event)
}

/// Marcador determinístico usado na redação de cabeçalhos sensíveis em `ask_kafka_quarantine`.
pub const REDACTED_KAFKA_HEADER_VALUE: &str = "[REDACTED]";

fn is_sensitive_kafka_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
    )
}

pub fn serialize_kafka_headers(headers: &BTreeMap<String, Vec<u8>>) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(headers.len());
    for (k, v) in headers {
        let val = if is_sensitive_kafka_header(k) {
            serde_json::Value::String(REDACTED_KAFKA_HEADER_VALUE.to_owned())
        } else {
            match String::from_utf8(v.clone()) {
                Ok(s) => serde_json::Value::String(s),
                Err(_) => serde_json::Value::String(format!("hex:{}", hex::encode(v))),
            }
        };
        map.insert(k.clone(), val);
    }
    serde_json::Value::Object(map)
}

enum BatchCandidate {
    AlreadyAnchored {
        envelope: EvidenceEnvelope,
    },
    New {
        event: VerifiedEvent,
        payload_json: serde_json::Value,
    },
}

struct PendingBatchEntry {
    candidate: BatchCandidate,
    next_offset: i64,
}

enum HeadFenceCheck {
    Matched,
    Diverged(AnchorFrontier),
}

struct QuarantineRecord<'a> {
    topic: &'a str,
    partition: i32,
    record: &'a rskafka::record::RecordAndOffset,
    expected_cursor: i64,
    next_cursor: i64,
    reason: PoisonPillReason,
    detail: &'a str,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedEvent {
    pub version: u8,
    pub event_id: String,
    pub proof: CitationProof,
}
impl VerifiedEvent {
    pub fn new(proof: CitationProof) -> Self {
        Self {
            version: 1,
            event_id: uuid::Uuid::new_v4().to_string(),
            proof,
        }
    }

    /// Build a verified event with a deterministic RFC 4122 UUID derived from
    /// the canonical `CitationProof` bytes so identical verified proofs map to
    /// the same `custody_receipt_id`.
    pub fn deterministic(proof: CitationProof) -> Self {
        let bytes = serde_json::to_vec(&proof).unwrap_or_default();
        let digest = Digest32::blake3(b"AKG:ASK:RECEIPT-ID:v1\0", &bytes);
        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(&digest.0[..16]);
        uuid_bytes[6] = (uuid_bytes[6] & 0x0f) | 0x50;
        uuid_bytes[8] = (uuid_bytes[8] & 0x3f) | 0x80;
        let event_id = uuid::Uuid::from_bytes(uuid_bytes).to_string();
        Self {
            version: 1,
            event_id,
            proof,
        }
    }
    pub fn envelope(&self) -> Result<EvidenceEnvelope, String> {
        self.envelope_with_policy(None)
    }

    pub fn envelope_with_policy(
        &self,
        policy_digest: Option<Digest32>,
    ) -> Result<EvidenceEnvelope, String> {
        if self.version != 1
            || uuid::Uuid::parse_str(&self.event_id).is_err()
            || self.proof.tenant_id.trim().is_empty()
            || self.proof.evidence_ids.is_empty()
        {
            return Err("invalid verified event".into());
        }
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let payload_digest = Digest32::blake3(b"AKG:ASK:EVENT:v1\0", &bytes);
        let mut envelope = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: "ask.citation.verified.v1".into(),
            subject: self.proof.record_digest,
            payload_digest,
            policy_digest,
            causal_parents: vec![],
        };
        envelope.record_hash = WormGraph::compute_record_hash(&envelope);
        Ok(envelope)
    }
}

/// Compact MMR anchor head resolved in `O(1)` from the latest indexed
/// checkpoint in `ask_proof_anchors`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorHead {
    pub leaf_count: u64,
    pub root: Digest32,
    pub peaks: Vec<Digest32>,
    pub last_event_id: Option<String>,
}

impl AnchorHead {
    /// Empty anchor head representing a chain with zero anchored leaves.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Validate fail-closed MMR peak-count and lineage invariants for this head.
    pub fn validate(&self) -> Result<(), String> {
        if self.leaf_count == 0 {
            if !self.peaks.is_empty() || self.root != Digest32::ZERO || self.last_event_id.is_some()
            {
                return Err(
                    "invalid empty anchor head: expected zero root, no peaks, and no last_event_id"
                        .into(),
                );
            }
            return Ok(());
        }
        if self.peaks.len() != self.leaf_count.count_ones() as usize {
            return Err(format!(
                "anchor head peak count mismatch: leaf_count={} expects {} peaks, got {}",
                self.leaf_count,
                self.leaf_count.count_ones(),
                self.peaks.len()
            ));
        }
        if self
            .last_event_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
        {
            return Err("invalid non-empty anchor head: missing last_event_id".into());
        }
        Ok(())
    }

    /// Construct a validated [`AnchorHead`] from a persisted event ID and signed checkpoint.
    pub fn from_checkpoint(
        event_id: String,
        checkpoint: &SignedCheckpoint,
    ) -> Result<Self, String> {
        if checkpoint.leaf_count == 0 {
            return Err("anchor checkpoint leaf_count must be >= 1".into());
        }
        let head = Self {
            leaf_count: checkpoint.leaf_count,
            root: Digest32(checkpoint.root),
            peaks: checkpoint.peaks.iter().copied().map(Digest32).collect(),
            last_event_id: Some(event_id),
        };
        head.validate()?;
        Ok(head)
    }
}

/// Epoch MMR inclusion proof binding an individual anchored event to a
/// batch-sealed `SignedCheckpoint`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochCustodyProof {
    pub batch_checkpoint_id: String,
    pub leaf_index: u64,
    pub leaf_count: u64,
    pub mmr_inclusion_proof: arkhe_wormgraph::akg_mmr::InclusionProof,
}

/// Compact O(log N) frontier state of the persisted `ask_proof_anchors` MMR.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MmrHead {
    pub leaf_count: u64,
    pub peaks: Vec<Digest32>,
}

/// Cryptographic custody proof persisted alongside each `ask_proof_anchors` row:
/// binds `policy_digest`, the anchored `EvidenceEnvelope.record_hash`, and a
/// KMS-signed `SignedCheckpoint` carrying an external RFC 3161 CMS `TimeStampToken`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskAnchorCustodyProof {
    pub policy_digest_hex: String,
    pub envelope_hash_hex: String,
    pub checkpoint: SignedCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_witness: Option<arkhe_chain::RekorInclusionWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_proof: Option<EpochCustodyProof>,
}

fn akg_leaf_hash(leaf: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

fn akg_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

fn akg_mountain_layout(total_leaves: u64) -> Vec<(u64, u64, u32)> {
    let mut layout = Vec::new();
    let mut current_idx = 0u64;
    let mut remaining = total_leaves;
    while remaining > 0 {
        let height = 63 - remaining.leading_zeros();
        let size = 1u64 << height;
        layout.push((current_idx, size, height));
        current_idx = current_idx.wrapping_add(size);
        remaining -= size;
    }
    layout
}

/// Advance a persisted MMR frontier `(leaf_count, peaks)` across a non-empty batch
/// of `new_leaves` using `arkhe_wormgraph::regenerate::advance_peaks`, and derive
/// O(log N) `AKG-MMR-v2` inclusion proofs for every leaf in the batch without
/// reading historical leaves.
pub fn advance_batch_with_proofs(
    head: &MmrHead,
    new_leaves: &[Digest32],
) -> Result<(MmrSnapshot, Vec<InclusionProof>), String> {
    if new_leaves.is_empty() {
        return Err("cannot advance MMR peaks with an empty batch".into());
    }
    if head.peaks.len() != head.leaf_count.count_ones() as usize {
        return Err(format!(
            "MMR head peak count mismatch: leaf_count={} expects {} peaks, got {}",
            head.leaf_count,
            head.leaf_count.count_ones(),
            head.peaks.len()
        ));
    }

    let mut nodes: HashMap<(u32, u64), [u8; 32]> =
        HashMap::with_capacity(head.peaks.len() + new_leaves.len().saturating_mul(2));
    let prev_layout = akg_mountain_layout(head.leaf_count);
    for (peak, &(start, _size, height)) in head.peaks.iter().zip(prev_layout.iter()) {
        nodes.insert((height, start >> height), peak.0);
    }

    let mut cur_leaf_count = head.leaf_count;
    let mut cur_peaks = head.peaks.clone();
    let mut final_snapshot: Option<MmrSnapshot> = None;

    for leaf in new_leaves {
        let leaf_idx = cur_leaf_count;
        let snap = advance_peaks(cur_leaf_count, &cur_peaks, *leaf)
            .map_err(|e| format!("MMR advance_peaks failed: {e:?}"))?;

        let mut cur = akg_leaf_hash(&leaf.0);
        nodes.insert((0, leaf_idx), cur);
        let mut h = 0u32;
        let mut idx = leaf_idx;
        for _ in 0..leaf_idx.trailing_ones() {
            let left = *nodes.get(&(h, idx - 1)).ok_or_else(|| {
                format!("missing left sibling node at height={h} idx={}", idx - 1)
            })?;
            cur = akg_node_hash(&left, &cur);
            h += 1;
            idx >>= 1;
            nodes.insert((h, idx), cur);
        }

        cur_leaf_count = snap.leaf_count;
        cur_peaks = snap.peaks.clone();
        final_snapshot = Some(snap);
    }

    let snapshot = final_snapshot.expect("new_leaves is non-empty");
    let final_layout = akg_mountain_layout(snapshot.leaf_count);
    let mut proofs = Vec::with_capacity(new_leaves.len());

    for offset in 0..new_leaves.len() {
        let leaf_index = head.leaf_count + offset as u64;
        let (target_peak_idx, &(_start, _size, target_height)) = final_layout
            .iter()
            .enumerate()
            .find(|(_, &(start, size, _))| leaf_index >= start && leaf_index - start < size)
            .ok_or_else(|| format!("leaf_index {leaf_index} out of bounds for final layout"))?;

        let cap = (target_height as usize) + final_layout.len().saturating_sub(1);
        let mut hashes = Vec::with_capacity(cap);
        let mut directions = Vec::with_capacity(cap);

        for h in 0..target_height {
            let idx = leaf_index >> h;
            if (idx & 1) == 0 {
                let sib = *nodes.get(&(h, idx + 1)).ok_or_else(|| {
                    format!("missing right sibling node at height={h} idx={}", idx + 1)
                })?;
                hashes.push(sib);
                directions.push("right".to_string());
            } else {
                let sib = *nodes.get(&(h, idx - 1)).ok_or_else(|| {
                    format!("missing left sibling node at height={h} idx={}", idx - 1)
                })?;
                hashes.push(sib);
                directions.push("left".to_string());
            }
        }

        for (peak_idx, peak) in snapshot.peaks.iter().enumerate() {
            if peak_idx != target_peak_idx {
                hashes.push(peak.0);
                directions.push(format!("bag_peak_{peak_idx}"));
            }
        }

        proofs.push(InclusionProof {
            profile: PROFILE_ID.to_string(),
            leaf_index,
            total_leaves: snapshot.leaf_count,
            hashes,
            directions,
        });
    }

    Ok((snapshot, proofs))
}

/// Cached incremental MMR peak frontier for the linear `ask_proof_anchors` chain.
///
/// Tracks the latest committed leaf count, MMR peak digests, and head row identity
/// (`last_event_id`, `last_anchored_at`) so subsequent events advance in `O(log N)`
/// via `arkhe_wormgraph::regenerate::advance_peaks` without scanning historical rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorFrontier {
    pub leaf_count: u64,
    pub peaks: Vec<Digest32>,
    pub last_event_id: Option<String>,
    pub last_anchored_at: Option<sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>>,
}

impl AnchorFrontier {
    /// Construct a validated frontier from a committed head anchor row's signed checkpoint.
    pub fn from_checkpoint(
        event_id: String,
        anchored_at: sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
        checkpoint: &SignedCheckpoint,
    ) -> Result<Self, String> {
        if checkpoint.leaf_count == 0 {
            return Err("checkpoint leaf_count must be positive".into());
        }
        if checkpoint.peaks.len() != checkpoint.leaf_count.count_ones() as usize {
            return Err(format!(
                "checkpoint peak count {} does not match leaf_count {} popcount {}",
                checkpoint.peaks.len(),
                checkpoint.leaf_count,
                checkpoint.leaf_count.count_ones()
            ));
        }
        Ok(Self {
            leaf_count: checkpoint.leaf_count,
            peaks: checkpoint.peaks.iter().copied().map(Digest32).collect(),
            last_event_id: Some(event_id),
            last_anchored_at: Some(anchored_at),
        })
    }

    /// Project this cached frontier into an [`MmrHead`] for incremental batch sealing.
    pub fn to_mmr_head(&self) -> MmrHead {
        MmrHead {
            leaf_count: self.leaf_count,
            peaks: self.peaks.clone(),
        }
    }
}

/// Production custody configuration for `arkhe-ask` proof anchoring.
///
/// Signs retrieval checkpoints through an external KMS/HSM (`KmsHsmSigner` / `HttpKmsBackend`),
/// attaches an external RFC 3161 CMS `TimeStampToken` (transmitting ONLY the 32-byte SHA-256
/// checkpoint imprint — never raw query, answer, or claim text), and verifies every replayed
/// anchor on startup.
pub struct AskCustodyConfig {
    pub policy_digest: Digest32,
    pub signer: Arc<dyn WerSigner>,
    pub tsa_provider: Arc<dyn TimestampProvider>,
    pub trust: CheckpointTrust,
    pub require_production_custody: bool,
}

fn parse_hex32(label: &str, raw: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes (64 hex chars)"))
}

impl AskCustodyConfig {
    /// Load production custody configuration from environment variables.
    ///
    /// Fails closed whenever production custody is required (default when
    /// `ARKHE_ASK_REQUIRE_CUSTODY` is `"true"`/`"1"`, or when `ARKHE_AUTH_MODE` is
    /// not `"dev-header"`). Returns `Ok(None)` only when explicitly running in
    /// dev mode (`ARKHE_ASK_REQUIRE_CUSTODY=false` or `ARKHE_AUTH_MODE=dev-header`)
    /// with no custody env vars configured.
    pub fn from_env() -> Result<Option<Self>, String> {
        let auth_mode = std::env::var("ARKHE_AUTH_MODE").unwrap_or_else(|_| "keycloak".into());
        let explicit_req = std::env::var("ARKHE_ASK_REQUIRE_CUSTODY").ok();
        let any_custody_var = [
            "ARKHE_ASK_POLICY_DIGEST_HEX",
            "ARKHE_ASK_KMS_URL",
            "ARKHE_ASK_TSA_URL",
            "ARKHE_ASK_TSA_ROOT_CERT_DER_HEX",
        ]
        .iter()
        .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));

        let required = match explicit_req.as_deref().map(str::trim) {
            Some("false" | "0" | "no") => false,
            Some("true" | "1" | "yes") => true,
            Some(other) => return Err(format!("invalid ARKHE_ASK_REQUIRE_CUSTODY value: {other}")),
            None => auth_mode != "dev-header" || any_custody_var,
        };
        if !required && !any_custody_var {
            return Ok(None);
        }

        let policy_hex = std::env::var("ARKHE_ASK_POLICY_DIGEST_HEX")
            .map_err(|_| "ARKHE_ASK_POLICY_DIGEST_HEX is required for production custody")?;
        let policy_digest = Digest32(parse_hex32("ARKHE_ASK_POLICY_DIGEST_HEX", &policy_hex)?);

        let kms_url = std::env::var("ARKHE_ASK_KMS_URL")
            .map_err(|_| "ARKHE_ASK_KMS_URL is required for production custody")?;
        let kms_key_id = std::env::var("ARKHE_ASK_KMS_KEY_ID")
            .map_err(|_| "ARKHE_ASK_KMS_KEY_ID is required for production custody")?;
        let kms_pk_hex = std::env::var("ARKHE_ASK_KMS_PUBLIC_KEY_HEX")
            .map_err(|_| "ARKHE_ASK_KMS_PUBLIC_KEY_HEX is required for production custody")?;
        let kms_pk = parse_hex32("ARKHE_ASK_KMS_PUBLIC_KEY_HEX", &kms_pk_hex)?;
        let kms_token_env = std::env::var("ARKHE_ASK_KMS_TOKEN_ENV")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let kms_timeout = external_client_timeout("ARKHE_ASK_KMS_TIMEOUT_MS");
        let kms_backend =
            Arc::new(HttpKmsBackend::new(kms_url, kms_token_env)?.with_timeout(kms_timeout));
        let signer: Arc<dyn WerSigner> =
            Arc::new(KmsHsmSigner::new(kms_key_id, kms_pk, kms_backend)?);

        let tsa_url = std::env::var("ARKHE_ASK_TSA_URL")
            .map_err(|_| "ARKHE_ASK_TSA_URL is required for production custody")?;
        let tsa_id = std::env::var("ARKHE_ASK_TSA_ID").unwrap_or_else(|_| "arkhe-ask-tsa@1".into());
        let tsa_token_env = std::env::var("ARKHE_ASK_TSA_TOKEN_ENV")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let tsa_timeout = external_client_timeout("ARKHE_ASK_TSA_TIMEOUT_MS");
        let tsa_provider: Arc<dyn TimestampProvider> = Arc::new(
            Rfc3161TsaProvider::new(tsa_id, tsa_url, tsa_token_env)?.with_timeout(tsa_timeout),
        );

        let roots_raw = std::env::var("ARKHE_ASK_TSA_ROOT_CERT_DER_HEX").map_err(|_| {
            "ARKHE_ASK_TSA_ROOT_CERT_DER_HEX is required for RFC 3161 CMS verification"
        })?;
        let pinned_tsa_root_certs_der_hex: Vec<String> = roots_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if pinned_tsa_root_certs_der_hex.is_empty() {
            return Err(
                "ARKHE_ASK_TSA_ROOT_CERT_DER_HEX must contain at least one DER root cert".into(),
            );
        }

        let log_id = match std::env::var("ARKHE_ASK_LOG_ID_HEX") {
            Ok(raw) if !raw.trim().is_empty() => parse_hex32("ARKHE_ASK_LOG_ID_HEX", &raw)?,
            _ => Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        };
        let max_skew_secs = std::env::var("ARKHE_ASK_TSA_MAX_SKEW_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(300);

        let trust = CheckpointTrust {
            log_id,
            public_key: kms_pk,
            tenant_id: "arkhe-ask".into(),
            stream_id: "citation-proofs".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100_000_000,
            earliest_issued_at: 1,
            latest_issued_at: u64::MAX / 2,
            rotated_keys: vec![],
            witness_quorum: None,
            timestamp_trust: None,
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: BTreeMap::new(),
                pinned_tsa_root_certs_der_hex,
                max_skew_secs,
                required: true,
                require_rfc3161_cms: true,
            }),
        };

        Ok(Some(Self {
            policy_digest,
            signer,
            tsa_provider,
            trust,
            require_production_custody: true,
        }))
    }

    /// Build a policy-bound `EvidenceEnvelope` and seal a KMS-signed,
    /// RFC 3161 CMS-timestamped retrieval checkpoint by incrementally advancing
    /// `head` with `envelope.record_hash` in `O(log N)` time.
    ///
    /// Fails closed if `head` violates MMR peak continuity, or if KMS signing,
    /// RFC 3161 TSA timestamping, or offline verification fails.
    /// Never transmits raw query, answer, or claim text outside `arkhe-ask`.
    pub fn seal_event(
        &self,
        event: &VerifiedEvent,
        head: &AnchorHead,
        issued_at: u64,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        self.seal_event_with_timeout(
            event,
            head,
            issued_at,
            external_client_timeout("ARKHE_ASK_EXTERNAL_TIMEOUT_MS"),
        )
    }

    /// Bounded-timeout variant of [`Self::seal_event`] ensuring a hung KMS or TSA
    /// endpoint cannot block callers or hold database connections indefinitely.
    pub fn seal_event_with_timeout(
        &self,
        event: &VerifiedEvent,
        head: &AnchorHead,
        issued_at: u64,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        head.validate()?;
        self.seal_event_from_peaks(event, head.leaf_count, &head.peaks, issued_at, timeout)
    }

    /// Build a policy-bound `EvidenceEnvelope` and seal a KMS-signed, RFC 3161 CMS-timestamped
    /// retrieval checkpoint by advancing `(prev_leaf_count, prev_peaks)` in `O(log N)` via
    /// [`arkhe_wormgraph::regenerate::advance_peaks`].
    pub fn seal_event_from_peaks(
        &self,
        event: &VerifiedEvent,
        prev_leaf_count: u64,
        prev_peaks: &[Digest32],
        issued_at: u64,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        let head = MmrHead {
            leaf_count: prev_leaf_count,
            peaks: prev_peaks.to_vec(),
        };
        self.seal_event_from_head_with_timeout(event, &head, issued_at, timeout)
    }

    /// Incrementally seal a single event against a persisted [`MmrHead`] using
    /// `advance_peaks` without scanning historical leaves.
    pub fn seal_event_from_head_with_timeout(
        &self,
        event: &VerifiedEvent,
        head: &MmrHead,
        issued_at: u64,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        let mut sealed = self.seal_batch_from_head_with_timeout(
            std::slice::from_ref(event),
            head,
            issued_at,
            timeout,
        )?;
        sealed
            .pop()
            .ok_or_else(|| "single-event epoch sealing returned no proof".to_string())
    }

    /// Seal a non-empty batch of verified events against a persisted [`MmrHead`]
    /// into a single KMS-signed, RFC 3161 CMS-timestamped epoch `SignedCheckpoint`,
    /// attaching a per-event `AKG-MMR-v2` inclusion proof (`EpochCustodyProof`).
    ///
    /// Fails closed if KMS signing, RFC 3161 TSA timestamping, or offline verification fails.
    /// Never transmits raw query, answer, or claim text outside `arkhe-ask`.
    pub fn seal_batch_from_head_with_timeout(
        &self,
        events: &[VerifiedEvent],
        head: &MmrHead,
        issued_at: u64,
        timeout: Duration,
    ) -> Result<Vec<(EvidenceEnvelope, AskAnchorCustodyProof)>, String> {
        if events.is_empty() {
            return Err("cannot seal an empty event batch".into());
        }

        let mut envelopes = Vec::with_capacity(events.len());
        let mut new_leaves = Vec::with_capacity(events.len());
        for event in events {
            let envelope = event.envelope_with_policy(Some(self.policy_digest))?;
            new_leaves.push(envelope.record_hash);
            envelopes.push(envelope);
        }

        let (mmr, inclusion_proofs) = advance_batch_with_proofs(head, &new_leaves)?;
        let profile_digest = Digest32(
            hex::decode(PROFILE_DIGEST_HEX)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "invalid MMR profile digest length".to_string())?,
        );
        let covered_up_to = *new_leaves.last().expect("non-empty batch");
        let binding = CheckpointBinding {
            tenant_id: self.trust.tenant_id.clone(),
            stream_id: self.trust.stream_id.clone(),
            leaf_count: mmr.leaf_count,
            mmr_size: mmr.mmr_size,
            root: mmr.root,
            peaks: mmr.peaks,
            profile_digest,
            covered_up_to,
        };
        let mut checkpoint =
            SignedCheckpoint::from_binding(&binding, self.trust.log_id, issued_at, String::new());
        checkpoint.key_id = self.signer.key_id().map(ToOwned::to_owned);

        let signing_bytes = checkpoint.signing_bytes();
        let signer = Arc::clone(&self.signer);
        let sig_bytes = run_with_sync_timeout("KMS signing", timeout, move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to create runtime for KMS signing: {e}"))?;
            rt.block_on(signer.sign(&signing_bytes))
        })?;
        checkpoint.signature_hex = hex::encode(sig_bytes);

        let tsa_provider = Arc::clone(&self.tsa_provider);
        let checkpoint_for_tsa = checkpoint.clone();
        let ts_proof = run_with_sync_timeout("RFC 3161 TSA timestamping", timeout, move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to create runtime for TSA timestamping: {e}"))?;
            rt.block_on(tsa_provider.timestamp_checkpoint(&checkpoint_for_tsa))
        })?;
        checkpoint.timestamp_proof = Some(ts_proof);

        checkpoint
            .verify(&checkpoint.binding(), &self.trust)
            .map_err(|e| {
                format!(
                    "sealed checkpoint failed offline custody verification: {}",
                    e.0
                )
            })?;

        let batch_checkpoint_id = uuid::Uuid::new_v4().to_string();
        let policy_digest_hex = self.policy_digest.to_hex();
        let mut results = Vec::with_capacity(envelopes.len());
        for (envelope, mmr_inclusion_proof) in envelopes.into_iter().zip(inclusion_proofs) {
            verify_inclusion_proof_checked(
                &envelope.record_hash.0,
                &mmr_inclusion_proof,
                &checkpoint.root,
            )
            .map_err(|e| {
                format!("sealed epoch inclusion proof failed offline verification: {e}")
            })?;
            let epoch_proof = EpochCustodyProof {
                batch_checkpoint_id: batch_checkpoint_id.clone(),
                leaf_index: mmr_inclusion_proof.leaf_index,
                leaf_count: checkpoint.leaf_count,
                mmr_inclusion_proof,
            };
            let custody_proof = AskAnchorCustodyProof {
                policy_digest_hex: policy_digest_hex.clone(),
                envelope_hash_hex: envelope.record_hash.to_hex(),
                checkpoint: checkpoint.clone(),
                rekor_witness: None,
                epoch_proof: Some(epoch_proof),
            };
            results.push((envelope, custody_proof));
        }
        Ok(results)
    }

    /// Compute the 32-byte SHA-256 digest of a signed checkpoint's canonical signing bytes.
    /// Used when anchoring a checkpoint to Sigstore Rekor without transmitting raw user data.
    pub fn checkpoint_sha256(checkpoint: &SignedCheckpoint) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(checkpoint.signing_bytes());
        hasher.finalize().into()
    }

    /// Verify a replayed `ask_proof_anchors` row offline.
    ///
    /// Rejects null `policy_digest`, missing/unsigned `custody_proof`, mismatched hashes,
    /// invalid KMS signatures, invalid/non-CMS RFC 3161 timestamps, invalid epoch MMR
    /// inclusion proofs, or invalid Rekor witnesses.
    pub fn verify_replayed_anchor(
        &self,
        envelope: &EvidenceEnvelope,
        policy_digest_col: Option<&str>,
        custody_proof: Option<&AskAnchorCustodyProof>,
    ) -> Result<(), String> {
        let env_policy = envelope.policy_digest.ok_or_else(|| {
            "replayed anchor rejected: null policy_digest in production custody mode".to_string()
        })?;
        let env_policy_hex = env_policy.to_hex();
        match policy_digest_col {
            Some(col) if col == env_policy_hex => {}
            _ => {
                return Err(
                    "replayed anchor rejected: missing or mismatched policy_digest column".into(),
                );
            }
        }
        let proof = custody_proof.ok_or_else(|| {
            "replayed anchor rejected: missing signed custody_proof in production custody mode"
                .to_string()
        })?;
        if proof.policy_digest_hex != env_policy_hex {
            return Err("replayed anchor rejected: custody_proof policy_digest mismatch".into());
        }
        if proof.envelope_hash_hex != envelope.record_hash.to_hex() {
            return Err("replayed anchor rejected: custody_proof envelope hash mismatch".into());
        }
        if proof.checkpoint.leaf_count == 0
            || proof.checkpoint.peaks.len() != proof.checkpoint.leaf_count.count_ones() as usize
        {
            return Err(
                "replayed anchor rejected: checkpoint leaf_count/peaks continuity mismatch".into(),
            );
        }
        proof
            .checkpoint
            .verify(&proof.checkpoint.binding(), &self.trust)
            .map_err(|e| format!("replayed anchor custody verification failed: {}", e.0))?;
        if let Some(ref epoch) = proof.epoch_proof {
            if epoch.batch_checkpoint_id.trim().is_empty() {
                return Err("replayed anchor rejected: empty epoch batch_checkpoint_id".into());
            }
            if epoch.leaf_count != proof.checkpoint.leaf_count
                || epoch.leaf_index >= epoch.leaf_count
            {
                return Err(
                    "replayed anchor rejected: epoch leaf coordinates inconsistent with checkpoint"
                        .into(),
                );
            }
            if epoch.mmr_inclusion_proof.leaf_index != epoch.leaf_index
                || epoch.mmr_inclusion_proof.total_leaves != epoch.leaf_count
            {
                return Err(
                    "replayed anchor rejected: MMR inclusion proof metadata mismatch".into(),
                );
            }
            verify_inclusion_proof_checked(
                &envelope.record_hash.0,
                &epoch.mmr_inclusion_proof,
                &proof.checkpoint.root,
            )
            .map_err(|e| {
                format!("replayed anchor rejected: epoch MMR inclusion verification failed: {e}")
            })?;
        } else if proof.checkpoint.covered_up_to != envelope.record_hash.0 {
            return Err("replayed anchor rejected: custody_proof envelope hash mismatch".into());
        }
        if let Some(ref witness) = proof.rekor_witness {
            let digest = Self::checkpoint_sha256(&proof.checkpoint);
            arkhe_chain::verify_live_witness_rekor_log(&digest, witness)
                .map_err(|e| format!("replayed anchor Rekor witness verification failed: {e}"))?;
        }
        Ok(())
    }
}

/// Estados explícitos da máquina de estados Saga entre `arkhe-ask`, `arkhe-custody` e âncoras.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SagaState {
    PendingCustody,
    CustodyCommitted,
    Anchored,
    CompensationRequired,
    Compensated,
}

impl SagaState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingCustody => "pending_custody",
            Self::CustodyCommitted => "custody_committed",
            Self::Anchored => "anchored",
            Self::CompensationRequired => "compensation_required",
            Self::Compensated => "compensated",
        }
    }
}

impl std::fmt::Display for SagaState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SagaState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending_custody" => Ok(Self::PendingCustody),
            "custody_committed" => Ok(Self::CustodyCommitted),
            "anchored" => Ok(Self::Anchored),
            "compensation_required" => Ok(Self::CompensationRequired),
            "compensated" => Ok(Self::Compensated),
            other => Err(format!("estado Saga inválido: {other}")),
        }
    }
}

/// Estado Saga canônico elegível para publicação no Kafka a partir de `ask_verified_outbox`.
///
/// Invariante SQL de publicação no Kafka: `claim_next_pending` deve reivindicar **apenas**
/// linhas com `saga_state = 'custody_committed'` (`SagaState::CustodyCommitted`), impedindo
/// a publicação de eventos em `pending_custody`, `compensation_required` ou `compensated`.
pub const SAGA_RELAY_ELIGIBLE_STATE: SagaState = SagaState::CustodyCommitted;

/// Contador Prometheus de tentativas de re-execução de compensação Saga em `arkhe-ask`.
pub const SAGA_COMPENSATION_RETRIES_METRIC: &str = "arkhe_ask_saga_compensation_retries_total";

/// Gauge Prometheus de linhas atualmente em `saga_state = 'compensation_required'` em `arkhe-ask`.
pub const SAGA_COMPENSATION_PENDING_METRIC: &str = "arkhe_ask_saga_compensation_pending";

/// Contador Prometheus de falhas ao persistir transições da máquina de estados Saga no outbox.
pub const SAGA_PERSISTENCE_ERRORS_METRIC: &str = "arkhe_ask_saga_persistence_errors_total";

fn describe_saga_reconciler_metrics() {
    let _ = arkhe_observability::prometheus_handle();
    static DESCRIBED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    DESCRIBED.get_or_init(|| {
        metrics::describe_counter!(
            SAGA_COMPENSATION_RETRIES_METRIC,
            "Total de tentativas de reconciliação/re-execução de compensação Saga em arkhe-ask"
        );
        metrics::describe_gauge!(
            SAGA_COMPENSATION_PENDING_METRIC,
            "Quantidade atual de linhas em saga_state = 'compensation_required' aguardando reconciliação"
        );
        metrics::describe_counter!(
            SAGA_PERSISTENCE_ERRORS_METRIC,
            "Total de falhas ao persistir transições da máquina de estados Saga em ask_verified_outbox"
        );
    });
}

/// Incrementa o contador Prometheus `arkhe_ask_saga_compensation_retries_total{outcome}`.
pub fn record_saga_compensation_retry(outcome: &'static str) {
    describe_saga_reconciler_metrics();
    metrics::counter!(SAGA_COMPENSATION_RETRIES_METRIC, "outcome" => outcome).increment(1);
}

/// Atualiza o gauge Prometheus `arkhe_ask_saga_compensation_pending`.
pub fn record_saga_compensation_pending(pending: u64) {
    describe_saga_reconciler_metrics();
    metrics::gauge!(SAGA_COMPENSATION_PENDING_METRIC).set(pending as f64);
}

/// Registra falha de persistência de transição da máquina de estados Saga no outbox.
pub fn record_saga_persistence_error(stage: &'static str, target_state: SagaState) {
    describe_saga_reconciler_metrics();
    metrics::counter!(
        SAGA_PERSISTENCE_ERRORS_METRIC,
        "stage" => stage,
        "target_state" => target_state.as_str(),
    )
    .increment(1);
    arkhe_observability::record_saga_compensation(stage, "saga_transition_persist_failed");
}

/// Evento reivindicado de `ask_verified_outbox` sob lease limitado para publicação no Kafka.
#[derive(Debug, Clone)]
pub struct ClaimedOutboxEvent {
    pub event_id: String,
    pub payload: serde_json::Value,
    pub trace_context: serde_json::Value,
}

/// Linha de `ask_verified_outbox` em `saga_state = 'compensation_required'` reivindicada
/// sob lease limitado (`FOR UPDATE SKIP LOCKED`) pelo reconciliador periódico de Saga.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SagaCompensationCandidate {
    pub event_id: String,
    pub tenant_id: String,
    pub saga_id: String,
    pub custody_receipt_id: Option<String>,
    pub compensation_reason: String,
    pub claim_token: String,
}

/// Resultado de um ciclo único do reconciliador periódico de compensação Saga.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SagaCompensationCycleOutcome {
    /// Nenhuma linha elegível em `compensation_required` encontrada neste ciclo.
    Idle,
    /// Compensação concluída e linha promovida para `saga_state = 'compensated'`.
    Reconciled,
    /// Tentativa falhou e a linha permaneceu em `compensation_required` com backoff agendado.
    RetryScheduled,
}

/// Configuração do worker periódico de reconciliação de compensações Saga.
#[derive(Debug, Clone, Copy)]
pub struct SagaReconcilerConfig {
    pub poll_interval: Duration,
    pub lease_duration: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for SagaReconcilerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            lease_duration: DEFAULT_OUTBOX_LEASE_DURATION,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
        }
    }
}

/// Contrato de compensação semântica idempotente vinculado à chave ponta a ponta
/// `saga_id = commitment_digest_hex`.
#[async_trait]
pub trait SagaCompensator: Send + Sync {
    async fn compensate(
        &self,
        tenant_id: &str,
        saga_id: &str,
        custody_receipt_id: &str,
        stage: &str,
        reason: &str,
    ) -> Result<arkhe_custody::bundle::CustodyCompensateResponse, String>;
}

/// Contrato de persistência para reivindicação, backoff e promoção de linhas em
/// `saga_state = 'compensation_required'` durante a reconciliação periódica da Saga.
#[async_trait]
pub trait SagaCompensationStore: Send + Sync {
    /// Reivindica a próxima linha em `saga_state = 'compensation_required'` cujo lease
    /// esteja ausente ou expirado usando `FOR UPDATE SKIP LOCKED`.
    async fn claim_next_compensation_required(
        &self,
        claim_token: &str,
        lease_duration: Duration,
    ) -> Result<Option<SagaCompensationCandidate>, String>;

    /// Promove a linha reivindicada para `saga_state = 'compensated'`, liberando o lease
    /// somente se `claim_token` ainda pertencer ao worker atual.
    async fn mark_saga_compensated(
        &self,
        candidate: &SagaCompensationCandidate,
    ) -> Result<bool, String>;

    /// Mantém a linha em `saga_state = 'compensation_required'` e agenda backoff
    /// via `claimed_until = now() + retry_after` para nova tentativa posterior.
    async fn defer_saga_compensation(
        &self,
        candidate: &SagaCompensationCandidate,
        retry_after: Duration,
        reason: &str,
    ) -> Result<(), String>;

    /// Conta quantas linhas permanecem em `saga_state = 'compensation_required'`.
    async fn pending_saga_compensation_count(&self) -> Result<u64, String>;
}

#[async_trait]
pub trait ProofJournal: Send + Sync {
    async fn record(&self, proof: &CitationProof) -> Result<String, String>;

    /// Durable persistence with optional cryptographic custody sealing.
    /// Default implementation delegates to [`Self::record`] and returns `Ok(None)`.
    async fn record_with_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        self.record(proof).await?;
        Ok(None)
    }

    /// Durable persistence returning both the deterministic receipt ID and optional
    /// synchronous custody proof in a single operation.
    async fn record_with_receipt_and_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        let receipt_id = self.record(proof).await?;
        Ok((receipt_id, None))
    }

    /// Persiste a intenção no outbox já associada ao `saga_id` em estado `PendingCustody`
    /// antes da chamada externa `custody.commit`, garantindo ordem outbox-first fail-closed.
    async fn record_pending_saga_with_receipt(
        &self,
        proof: &CitationProof,
        saga_id: &str,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        let (receipt_id, custody_proof) = self.record_with_receipt_and_custody(proof).await?;
        if !receipt_id.is_empty() {
            self.record_saga_transition(
                &proof.tenant_id,
                &receipt_id,
                saga_id,
                SagaState::PendingCustody,
                None,
                None,
            )
            .await?;
        }
        Ok((receipt_id, custody_proof))
    }

    /// Atualiza o estado da máquina de estados Saga no outbox para o evento informado,
    /// vinculando `saga_id = commitment_digest_hex`, `custody_receipt_id` e motivo de compensação.
    async fn record_saga_transition(
        &self,
        _tenant_id: &str,
        _event_id: &str,
        _saga_id: &str,
        _state: SagaState,
        _custody_receipt_id: Option<&str>,
        _compensation_reason: Option<&str>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// In-memory synchronous custody journal backed by [`AskCustodyConfig`] and an optional
/// [`arkhe_chain::RekorSubmitter`]. Seals custody proofs synchronously during `/v1/ask`
/// without requiring Kafka or an external database daemon.
pub struct InMemoryCustodyJournal {
    custody: Arc<AskCustodyConfig>,
    rekor: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
    head: tokio::sync::Mutex<AnchorHead>,
}

impl InMemoryCustodyJournal {
    pub fn new(custody: Arc<AskCustodyConfig>) -> Self {
        Self {
            custody,
            rekor: None,
            head: tokio::sync::Mutex::new(AnchorHead::empty()),
        }
    }

    pub fn with_rekor_submitter(mut self, rekor: Arc<dyn arkhe_chain::RekorSubmitter>) -> Self {
        self.rekor = Some(rekor);
        self
    }

    async fn seal_and_append(
        &self,
        proof: &CitationProof,
    ) -> Result<(String, AskAnchorCustodyProof), String> {
        let event = VerifiedEvent::new(proof.clone());
        let event_id = event.event_id.clone();
        let mut head = self.head.lock().await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        let (_envelope, mut custody_proof) = self.custody.seal_event(&event, &head, now)?;
        if let Some(ref rekor) = self.rekor {
            let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
            let rekor_timeout = external_client_timeout("ARKHE_ASK_REKOR_TIMEOUT_MS");
            let witness = tokio::time::timeout(rekor_timeout, rekor.submit_digest(&digest))
                .await
                .map_err(|_| "Rekor checkpoint submission timed out".to_string())?
                .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
            custody_proof.rekor_witness = Some(witness);
        }
        *head = AnchorHead::from_checkpoint(event_id.clone(), &custody_proof.checkpoint)?;
        Ok((event_id, custody_proof))
    }
}

#[async_trait]
impl ProofJournal for InMemoryCustodyJournal {
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        self.seal_and_append(proof).await.map(|(id, _)| id)
    }

    async fn record_with_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        self.seal_and_append(proof).await.map(|(_, p)| Some(p))
    }

    async fn record_with_receipt_and_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        self.seal_and_append(proof)
            .await
            .map(|(id, p)| (id, Some(p)))
    }
}

#[async_trait]
pub trait EventPublisher: Send + Sync {
    async fn publish(&self, event: &VerifiedEvent) -> Result<(), String>;
}

pub struct PgProofJournal {
    pool: RlsPool,
    pub graph: Arc<WormGraph>,
    custody: Option<Arc<AskCustodyConfig>>,
    rekor: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
    external_timeout: Duration,
    max_batch_size: usize,
    frontier: Arc<tokio::sync::RwLock<AnchorFrontier>>,
}
impl PgProofJournal {
    pub async fn connect(pool: impl Into<RlsPool>) -> Result<Self, String> {
        Self::connect_with_custody(pool, None).await
    }

    pub async fn connect_with_custody(
        pool: impl Into<RlsPool>,
        custody: Option<Arc<AskCustodyConfig>>,
    ) -> Result<Self, String> {
        let pool = pool.into();
        pool.migrate_if_privileged().await?;
        let graph = Arc::new(WormGraph::new());
        type ReplayAnchorRow = (
            String,
            sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
            serde_json::Value,
            Option<String>,
            Option<serde_json::Value>,
            Option<i64>,
            Option<String>,
        );
        let mut tx = pool.begin_system().await?;
        let rows: Vec<ReplayAnchorRow> = sqlx::query_as(
            "SELECT event_id, anchored_at, envelope, policy_digest, custody_proof, leaf_count, batch_checkpoint_id \
             FROM ask_proof_anchors \
             ORDER BY leaf_count ASC NULLS LAST, anchored_at ASC, event_id ASC",
        )
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        let mut frontier = AnchorFrontier::default();
        let mut expected_leaf_count: u64 = 1;
        let mut last_checkpoint_leaf_count: Option<u64> = None;
        for (
            event_id,
            anchored_at,
            value,
            policy_col,
            proof_val,
            leaf_count_col,
            batch_checkpoint_id_col,
        ) in rows
        {
            let envelope: EvidenceEnvelope =
                serde_json::from_value(value).map_err(|e| e.to_string())?;
            let parsed_proof: Option<AskAnchorCustodyProof> = proof_val
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("malformed custody_proof JSON on replay: {e}"))?;
            if let Some(ref cfg) = custody {
                cfg.verify_replayed_anchor(
                    &envelope,
                    policy_col.as_deref(),
                    parsed_proof.as_ref(),
                )?;
                let col_lc = leaf_count_col
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or_else(|| {
                        "replayed anchor rejected: missing or invalid leaf_count column".to_string()
                    })?;
                if col_lc != expected_leaf_count {
                    return Err(format!(
                        "replayed anchor sequence gap detected: expected leaf_count={}, got col={}",
                        expected_leaf_count, col_lc
                    ));
                }
                let proof = parsed_proof
                    .as_ref()
                    .expect("verify_replayed_anchor requires custody_proof");
                let cp = &proof.checkpoint;
                if let Some(ref epoch) = proof.epoch_proof {
                    if let Some(col_batch_id) = batch_checkpoint_id_col.as_deref() {
                        if col_batch_id != epoch.batch_checkpoint_id {
                            return Err(
                                "replayed anchor rejected: batch_checkpoint_id column mismatch"
                                    .into(),
                            );
                        }
                    }
                    let expected_pos = epoch
                        .leaf_index
                        .checked_add(1)
                        .ok_or_else(|| "leaf_index overflow on replay".to_string())?;
                    if col_lc != expected_pos
                        || cp.leaf_count < col_lc
                        || cp.peaks.len() != cp.leaf_count.count_ones() as usize
                    {
                        return Err(format!(
                            "replayed anchor rejected: epoch leaf_count mismatch (col={}, epoch_pos={}, checkpoint={})",
                            col_lc, expected_pos, cp.leaf_count
                        ));
                    }
                } else {
                    if batch_checkpoint_id_col.is_some() {
                        return Err(
                            "replayed anchor rejected: batch_checkpoint_id column present without epoch_proof"
                                .into(),
                        );
                    }
                    if cp.leaf_count != col_lc || cp.peaks.len() != col_lc.count_ones() as usize {
                        return Err(format!(
                            "replayed anchor sequence gap detected: expected leaf_count={}, got col={} checkpoint={}",
                            expected_leaf_count, col_lc, cp.leaf_count
                        ));
                    }
                }
                expected_leaf_count = expected_leaf_count
                    .checked_add(1)
                    .ok_or_else(|| "anchor leaf_count overflow on replay".to_string())?;
            }
            let snap = advance_peaks(frontier.leaf_count, &frontier.peaks, envelope.record_hash)
                .map_err(|e| format!("MMR replay advance_peaks failed: {e:?}"))?;
            if let Some(ref proof) = parsed_proof {
                let expected_peaks: Vec<[u8; 32]> = snap.peaks.iter().map(|p| p.0).collect();
                if proof.epoch_proof.is_some() {
                    if proof.checkpoint.leaf_count < snap.leaf_count {
                        return Err(
                            "replayed anchor rejected: epoch checkpoint leaf_count precedes anchor position"
                                .into(),
                        );
                    }
                    if proof.checkpoint.leaf_count == snap.leaf_count
                        && (proof.checkpoint.peaks != expected_peaks
                            || proof.checkpoint.root != snap.root.0)
                    {
                        return Err(
                            "replayed anchor rejected: epoch custody_proof MMR checkpoint diverges from anchor chain"
                                .into(),
                        );
                    }
                } else if proof.checkpoint.leaf_count != snap.leaf_count
                    || proof.checkpoint.peaks != expected_peaks
                    || proof.checkpoint.root != snap.root.0
                {
                    return Err(
                        "replayed anchor rejected: custody_proof MMR checkpoint diverges from anchor chain"
                            .into(),
                    );
                }
                last_checkpoint_leaf_count = Some(proof.checkpoint.leaf_count);
            }
            frontier = AnchorFrontier {
                leaf_count: snap.leaf_count,
                peaks: snap.peaks,
                last_event_id: Some(event_id),
                last_anchored_at: Some(anchored_at),
            };
            graph.append_verified(envelope).await?;
        }
        if custody.is_some() {
            if let Some(cp_lc) = last_checkpoint_leaf_count {
                if cp_lc != frontier.leaf_count {
                    return Err(format!(
                        "replayed anchor rejected: trailing epoch checkpoint expects leaf_count={}, got {}",
                        cp_lc, frontier.leaf_count
                    ));
                }
            }
        }
        Ok(Self {
            pool,
            graph,
            custody,
            rekor: None,
            external_timeout: external_client_timeout("ARKHE_ASK_EXTERNAL_TIMEOUT_MS"),
            max_batch_size: DEFAULT_OUTBOX_MAX_BATCH_SIZE,
            frontier: Arc::new(tokio::sync::RwLock::new(frontier)),
        })
    }

    pub fn with_rekor_submitter(mut self, rekor: Arc<dyn arkhe_chain::RekorSubmitter>) -> Self {
        self.rekor = Some(rekor);
        self
    }

    pub fn rls_pool(&self) -> &RlsPool {
        &self.pool
    }

    pub fn pool(&self) -> &PgPool {
        self.pool.raw_pool()
    }

    /// Override the bounded timeout enforced on KMS, TSA, and Rekor calls.
    pub fn with_external_timeout(mut self, timeout: Duration) -> Self {
        self.external_timeout = timeout;
        self
    }

    /// Override the maximum number of contiguous Kafka records batched into one
    /// epoch MMR checkpoint per worker tick.
    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size.max(1);
        self
    }

    pub fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// Create a sibling journal view sharing the rehydrated graph, custody config,
    /// cached MMR peak frontier, and Rekor submitter, but backed by an isolated
    /// PostgreSQL connection pool.
    pub fn with_pool(&self, pool: PgPool) -> Self {
        Self {
            pool: RlsPool::new(pool),
            graph: Arc::clone(&self.graph),
            custody: self.custody.clone(),
            rekor: self.rekor.clone(),
            external_timeout: self.external_timeout,
            max_batch_size: self.max_batch_size,
            frontier: Arc::clone(&self.frontier),
        }
    }

    /// Count unpublished rows currently eligible for Kafka relay in `ask_verified_outbox`.
    pub async fn pending_outbox_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_relay().await?;
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM ask_verified_outbox \
             WHERE published_at IS NULL \
               AND saga_state = 'custody_committed'",
        )
        .fetch_one(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(count.max(0) as u64)
    }

    /// Count quarantined poison-pill rows currently stored in `ask_kafka_quarantine`
    /// via the audited `SECURITY DEFINER` RPC `ask_quarantine_count()`.
    pub async fn quarantine_row_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_quarantine_worker().await?;
        let (count,): (i64,) = sqlx::query_as("SELECT ask_quarantine_count()")
            .fetch_one(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(count.max(0) as u64)
    }

    /// Expurga linhas expiradas de `ask_kafka_quarantine` (`expires_at <= now_unix_secs`)
    /// por meio da RPC `SECURITY DEFINER` `ask_quarantine_purge_expired(p_now TIMESTAMPTZ)`.
    pub async fn purge_expired_quarantine(&self, now_unix_secs: i64) -> Result<u64, String> {
        let mut tx = self.pool.begin_quarantine_worker().await?;
        let (deleted,): (i64,) = sqlx::query_as(
            "SELECT ask_quarantine_purge_expired(to_timestamp($1::double precision))",
        )
        .bind(now_unix_secs as f64)
        .fetch_one(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(deleted.max(0) as u64)
    }

    async fn update_cached_frontier(&self, next: AnchorFrontier) {
        let mut guard = self.frontier.write().await;
        if next.leaf_count >= guard.leaf_count {
            *guard = next;
        }
    }

    /// Resolve the latest indexed MMR anchor head in `O(1)` via
    /// `ORDER BY leaf_count DESC LIMIT 1`.
    ///
    /// Fails closed if the latest row is missing `custody_proof`, has a
    /// mismatched `leaf_count`, or violates `peaks.len() == leaf_count.count_ones()`.
    pub async fn load_latest_anchor_head(conn: &mut PgConnection) -> Result<AnchorHead, String> {
        let latest: Option<(String, i64, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT event_id, leaf_count, custody_proof \
             FROM ask_proof_anchors \
             WHERE leaf_count IS NOT NULL \
             ORDER BY leaf_count DESC \
             LIMIT 1",
        )
        .fetch_optional(conn)
        .await
        .map_err(|e| e.to_string())?;

        let Some((event_id, leaf_count_raw, proof_val)) = latest else {
            return Ok(AnchorHead::empty());
        };
        let leaf_count = u64::try_from(leaf_count_raw)
            .map_err(|_| format!("invalid negative anchor leaf_count: {leaf_count_raw}"))?;
        if leaf_count == 0 {
            return Err("anchor head leaf_count must be >= 1".into());
        }
        let proof_json =
            proof_val.ok_or_else(|| "anchor head row missing custody_proof payload".to_string())?;
        let custody_proof: AskAnchorCustodyProof = serde_json::from_value(proof_json)
            .map_err(|e| format!("malformed custody_proof JSON at anchor head: {e}"))?;
        if custody_proof.checkpoint.leaf_count != leaf_count {
            return Err(format!(
                "anchor head leaf_count mismatch: column={} checkpoint={}",
                leaf_count, custody_proof.checkpoint.leaf_count
            ));
        }
        AnchorHead::from_checkpoint(event_id, &custody_proof.checkpoint)
    }

    async fn check_anchor_head_fence(
        conn: &mut PgConnection,
        cfg: &AskCustodyConfig,
        expected: &AnchorFrontier,
    ) -> Result<HeadFenceCheck, String> {
        let head: Option<(
            String,
            i64,
            sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
            Option<serde_json::Value>,
        )> = sqlx::query_as(
            "SELECT event_id, leaf_count, anchored_at, custody_proof \
             FROM ask_proof_anchors \
             WHERE leaf_count IS NOT NULL \
             ORDER BY leaf_count DESC \
             LIMIT 1",
        )
        .fetch_optional(conn)
        .await
        .map_err(|e| e.to_string())?;

        let Some((event_id, leaf_count_raw, anchored_at, proof_val)) = head else {
            if expected.leaf_count == 0
                && expected.last_event_id.is_none()
                && expected.last_anchored_at.is_none()
            {
                return Ok(HeadFenceCheck::Matched);
            }
            return Ok(HeadFenceCheck::Diverged(AnchorFrontier::default()));
        };

        let leaf_count = u64::try_from(leaf_count_raw)
            .map_err(|_| format!("invalid negative anchor leaf_count: {leaf_count_raw}"))?;
        if leaf_count == 0 {
            return Err("anchor head leaf_count must be >= 1".into());
        }

        if expected.leaf_count == leaf_count
            && expected.last_event_id.as_deref() == Some(event_id.as_str())
            && expected.last_anchored_at == Some(anchored_at)
        {
            return Ok(HeadFenceCheck::Matched);
        }

        let proof_val = proof_val.ok_or_else(|| {
            "head anchor row missing custody_proof in production custody mode".to_string()
        })?;
        let proof: AskAnchorCustodyProof = serde_json::from_value(proof_val)
            .map_err(|e| format!("malformed head custody_proof JSON: {e}"))?;
        if proof.checkpoint.leaf_count != leaf_count {
            return Err(format!(
                "anchor head leaf_count mismatch: column={} checkpoint={}",
                leaf_count, proof.checkpoint.leaf_count
            ));
        }
        proof
            .checkpoint
            .verify(&proof.checkpoint.binding(), &cfg.trust)
            .map_err(|e| format!("head anchor custody verification failed: {}", e.0))?;
        let refreshed = AnchorFrontier::from_checkpoint(event_id, anchored_at, &proof.checkpoint)?;
        Ok(HeadFenceCheck::Diverged(refreshed))
    }

    async fn seal_event_from_head_off_tx(
        cfg: &Arc<AskCustodyConfig>,
        event: &VerifiedEvent,
        frontier: &AnchorFrontier,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        let cfg = Arc::clone(cfg);
        let event = event.clone();
        let prev_leaf_count = frontier.leaf_count;
        let prev_peaks = frontier.peaks.clone();
        tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                cfg.seal_event_from_peaks(&event, prev_leaf_count, &prev_peaks, now, timeout)
            }),
        )
        .await
        .map_err(|_| "custody sealing timed out".to_string())?
        .map_err(|e| format!("custody sealing task failed: {e}"))?
    }

    async fn seal_batch_from_head_off_tx(
        cfg: &Arc<AskCustodyConfig>,
        events: &[VerifiedEvent],
        head: &MmrHead,
        timeout: Duration,
    ) -> Result<Vec<(EvidenceEnvelope, AskAnchorCustodyProof)>, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        let cfg = Arc::clone(cfg);
        let events = events.to_vec();
        let head = head.clone();
        tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                cfg.seal_batch_from_head_with_timeout(&events, &head, now, timeout)
            }),
        )
        .await
        .map_err(|_| "custody batch sealing timed out".to_string())?
        .map_err(|e| format!("custody batch sealing task failed: {e}"))?
    }

    /// Persist `proof` into `ask_verified_outbox` and, when custody is configured,
    /// synchronously seal and persist the custody proof into `ask_proof_anchors`
    /// using incremental O(1) head lookup + `advance_peaks`, without holding any
    /// PostgreSQL transaction across KMS, TSA, or Rekor calls.
    pub async fn record_and_seal(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        let event = VerifiedEvent::new(proof.clone());
        event.envelope()?;
        if event.proof.tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let payload = serde_json::to_value(&event).map_err(|e| e.to_string())?;
        let trace_ctx =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;

        // Step 1: Short transaction to persist outbox row.
        {
            let mut tx = self.pool.begin_tenant(&event.proof.tenant_id).await?;
            let outbox_res = sqlx::query(
                "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context,saga_state)
                VALUES($1,$2,$3,$4,'custody_committed') ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
                WHERE ask_verified_outbox.payload=EXCLUDED.payload
                    AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
            )
            .bind(&event.event_id)
            .bind(&event.proof.tenant_id)
            .bind(&payload)
            .bind(&trace_ctx)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
            if outbox_res.rows_affected() != 1 {
                return Err("event id bound to different payload".into());
            }
            tx.commit().await?;
        }

        let Some(ref cfg) = self.custody else {
            return Ok(None);
        };

        let mut expected_frontier = self.frontier.read().await.clone();
        let timeout = self.external_timeout;
        // Steps 2 & 3: Seal outside any DB transaction, then optimistically validate
        // the head row under the advisory lock and commit the anchor chain.
        for _ in 0..MAX_ANCHOR_COMMIT_RETRIES {
            let (envelope, mut custody_proof) =
                Self::seal_event_from_head_off_tx(cfg, &event, &expected_frontier, timeout).await?;
            if let Some(ref rekor) = self.rekor {
                let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
                let witness = tokio::time::timeout(timeout, rekor.submit_digest(&digest))
                    .await
                    .map_err(|_| "Rekor checkpoint submission timed out".to_string())?
                    .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
                custody_proof.rekor_witness = Some(witness);
            }

            let next_leaf_count = expected_frontier
                .leaf_count
                .checked_add(1)
                .ok_or_else(|| "anchor leaf_count overflow".to_string())?;
            if custody_proof.checkpoint.leaf_count != next_leaf_count
                || custody_proof.checkpoint.peaks.len() != next_leaf_count.count_ones() as usize
            {
                return Err("sealed checkpoint violates strict sequential continuity".into());
            }
            let leaf_count_i64 = i64::try_from(next_leaf_count)
                .map_err(|_| "anchor leaf_count exceeds BIGINT range".to_string())?;

            let policy_hex = cfg.policy_digest.to_hex();
            let env_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
            let proof_json = serde_json::to_value(&custody_proof).map_err(|e| e.to_string())?;
            let epoch = custody_proof
                .epoch_proof
                .as_ref()
                .ok_or_else(|| "single-event seal missing epoch_proof".to_string())?;
            let batch_checkpoint_id = epoch.batch_checkpoint_id.clone();

            let mut tx = self.pool.begin_system().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ask_proof_anchors_chain'))")
                .execute(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
            if let HeadFenceCheck::Diverged(refreshed) =
                Self::check_anchor_head_fence(tx.conn(), cfg, &expected_frontier).await?
            {
                // Anchor chain advanced concurrently while sealing; close tx before retrying I/O.
                drop(tx);
                self.update_cached_frontier(refreshed.clone()).await;
                expected_frontier = refreshed;
                continue;
            }
            let anchored_at: Option<(sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,)> =
                sqlx::query_as(
                    "INSERT INTO ask_proof_anchors(\
                        event_id,payload,envelope,policy_digest,custody_proof,leaf_count,batch_checkpoint_id\
                     ) VALUES($1,$2,$3,$4,$5,$6,$7) \
                     ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
                     WHERE ask_proof_anchors.payload=EXCLUDED.payload \
                       AND ask_proof_anchors.envelope=EXCLUDED.envelope \
                       AND ask_proof_anchors.policy_digest=EXCLUDED.policy_digest \
                     RETURNING anchored_at",
                )
                .bind(&event.event_id)
                .bind(&payload)
                .bind(&env_json)
                .bind(&policy_hex)
                .bind(&proof_json)
                .bind(leaf_count_i64)
                .bind(&batch_checkpoint_id)
                .fetch_optional(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
            let Some((anchored_at,)) = anchored_at else {
                return Err("anchor id collision".into());
            };
            let next_frontier = AnchorFrontier::from_checkpoint(
                event.event_id.clone(),
                anchored_at,
                &custody_proof.checkpoint,
            )?;
            tx.commit().await?;
            self.update_cached_frontier(next_frontier).await;
            self.graph.append_verified(envelope).await?;
            return Ok(Some(custody_proof));
        }

        Err("anchor chain contention exceeded optimistic retry limit".into())
    }

    pub async fn enqueue(&self, event: &VerifiedEvent) -> Result<(), String> {
        event.envelope()?;
        let payload = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let trace_context =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;
        let mut tx = self.pool.begin_tenant(&event.proof.tenant_id).await?;
        let result = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context,saga_state)
            VALUES($1,$2,$3,$4,'custody_committed') ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
            WHERE ask_verified_outbox.payload=EXCLUDED.payload
                AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(payload)
        .bind(trace_context)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if result.rows_affected() != 1 {
            return Err("event id bound to different payload".into());
        }
        tx.commit().await?;
        Ok(())
    }

    /// Atomically enqueue a verified event in `ask_verified_outbox` and persist
    /// its initial `pending` custody receipt row in `ask_custody_receipts`.
    /// Commits only local PostgreSQL writes and never waits on external KMS/TSA/Rekor RPCs.
    pub async fn enqueue_with_receipt(&self, event: &VerifiedEvent) -> Result<(), String> {
        self.enqueue_with_receipt_in_saga_state(event, None, SagaState::CustodyCommitted)
            .await
    }

    /// Enfileira atomicamente um evento verificado em `ask_verified_outbox` e seu recibo
    /// em `ask_custody_receipts` já com `saga_id` e `saga_state` explícitos (ex.:
    /// `SagaState::PendingCustody` antes da chamada externa `custody.commit`).
    pub async fn enqueue_with_receipt_saga(
        &self,
        event: &VerifiedEvent,
        saga_id: &str,
        initial_state: SagaState,
    ) -> Result<(), String> {
        self.enqueue_with_receipt_in_saga_state(event, Some(saga_id), initial_state)
            .await
    }

    async fn enqueue_with_receipt_in_saga_state(
        &self,
        event: &VerifiedEvent,
        saga_id: Option<&str>,
        initial_state: SagaState,
    ) -> Result<(), String> {
        let policy_digest = self.custody.as_ref().map(|c| c.policy_digest);
        let envelope = event.envelope_with_policy(policy_digest)?;
        if event.proof.tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let payload = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let envelope_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
        let trace_ctx =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;

        let mut tx = self.pool.begin_tenant(&event.proof.tenant_id).await?;
        let outbox_res = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context,saga_id,saga_state)
             VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
             WHERE ask_verified_outbox.payload=EXCLUDED.payload
               AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(&payload)
        .bind(trace_ctx)
        .bind(saga_id)
        .bind(initial_state.as_str())
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if outbox_res.rows_affected() != 1 {
            return Err("event id bound to different payload".into());
        }

        let receipt_res = sqlx::query(
            "INSERT INTO ask_custody_receipts(receipt_id,tenant_id,status,record_digest_hex,payload,envelope)
             VALUES($1,$2,'pending',$3,$4,$5)
             ON CONFLICT(receipt_id) DO UPDATE SET receipt_id=EXCLUDED.receipt_id
             WHERE ask_custody_receipts.payload=EXCLUDED.payload
               AND ask_custody_receipts.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(event.proof.record_digest.to_hex())
        .bind(&payload)
        .bind(&envelope_json)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if receipt_res.rows_affected() != 1 {
            return Err("custody receipt id bound to different payload".into());
        }

        tx.commit().await?;
        Ok(())
    }

    /// Claim one unpublished outbox row using a bounded lease, publish to Kafka
    /// outside any PostgreSQL transaction, and mark `published_at` in a second
    /// short transaction that verifies `claim_token`.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay")]
    pub async fn relay_once(&self, publisher: &dyn EventPublisher) -> Result<bool, String> {
        self.relay_once_with_lease(publisher, DEFAULT_OUTBOX_LEASE_DURATION)
            .await
    }

    /// Reivindica uma linha não publicada de `ask_verified_outbox` sob lease limitado.
    ///
    /// Invariante de contrato: somente linhas em [`SAGA_RELAY_ELIGIBLE_STATE`]
    /// (`saga_state = 'custody_committed'`) são elegíveis para publicação no Kafka;
    /// linhas em `pending_custody`, `compensation_required` ou `compensated` não devem
    /// ser reivindicadas para relay.
    pub async fn claim_next_pending(
        &self,
        claim_token: &str,
        lease_duration: Duration,
    ) -> Result<Option<ClaimedOutboxEvent>, String> {
        let lease_ms = lease_duration.as_millis().clamp(1, i64::MAX as u128) as i64;
        let mut tx = self.pool.begin_relay().await?;
        let row: Option<(String, serde_json::Value, serde_json::Value)> = sqlx::query_as(
            "WITH candidate AS ( \
                 SELECT event_id \
                 FROM ask_verified_outbox \
                 WHERE published_at IS NULL \
                   AND saga_state = 'custody_committed' \
                   AND (claimed_until IS NULL OR claimed_until <= now()) \
                 ORDER BY created_at, event_id \
                 FOR UPDATE SKIP LOCKED \
                 LIMIT 1 \
             ) \
             UPDATE ask_verified_outbox o \
             SET claimed_until = now() + ($2::bigint * interval '1 millisecond'), \
                 claim_token = $1 \
             FROM candidate c \
             WHERE o.event_id = c.event_id \
             RETURNING o.event_id, o.payload, o.trace_context",
        )
        .bind(claim_token)
        .bind(lease_ms)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(
            row.map(|(event_id, payload, trace_context)| ClaimedOutboxEvent {
                event_id,
                payload,
                trace_context,
            }),
        )
    }

    /// Lease-based outbox relay with a caller-specified lease duration.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay")]
    pub async fn relay_once_with_lease(
        &self,
        publisher: &dyn EventPublisher,
        lease_duration: Duration,
    ) -> Result<bool, String> {
        let claim_token = uuid::Uuid::new_v4().to_string();

        // Step 1: Short transaction to claim a single unleased/expired row.
        let claimed = self
            .claim_next_pending(&claim_token, lease_duration)
            .await?;

        let Some(ClaimedOutboxEvent {
            event_id: id,
            payload: value,
            trace_context: context,
        }) = claimed
        else {
            return Ok(false);
        };

        let event: VerifiedEvent = serde_json::from_value(value).map_err(|e| e.to_string())?;
        let context: HashMap<String, String> =
            serde_json::from_value(context).map_err(|e| e.to_string())?;

        // Step 2: Publish to Kafka completely outside any PostgreSQL transaction.
        let span = tracing::info_span!(
            "arkhe.ask.proof.publish",
            otel.kind = "producer",
            messaging.system = "kafka"
        );
        crate::telemetry::restore_parent(&span, &context);
        let publish_res = tokio::time::timeout(
            Duration::from_secs(10),
            publisher.publish(&event).instrument(span),
        )
        .await
        .map_err(|_| "Kafka publish timed out".to_string())
        .and_then(|res| res);

        if let Err(err) = publish_res {
            // Best-effort release so transient publish failures can retry immediately
            // while hard worker crashes still fall back to lease expiry.
            if let Ok(mut tx) = self.pool.begin_relay().await {
                let _ = sqlx::query(
                    "UPDATE ask_verified_outbox \
                     SET claimed_until = NULL, claim_token = NULL \
                     WHERE event_id = $1 AND claim_token = $2 AND published_at IS NULL",
                )
                .bind(&id)
                .bind(&claim_token)
                .execute(tx.conn())
                .await;
                let _ = tx.commit().await;
            }
            return Err(err);
        }

        // Step 3: Short transaction to mark published_at only if our claim_token still owns the lease.
        let mut tx = self.pool.begin_relay().await?;
        let updated = sqlx::query(
            "UPDATE ask_verified_outbox \
             SET published_at = now(), claimed_until = NULL, claim_token = NULL \
             WHERE event_id = $1 AND claim_token = $2 AND published_at IS NULL",
        )
        .bind(&id)
        .bind(&claim_token)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;
        if updated.rows_affected() == 0 {
            tracing::warn!(
                event_id = %id,
                "outbox lease was reclaimed or already published before ack commit"
            );
        }
        Ok(true)
    }

    async fn prepare_batch_candidate(
        &self,
        event: VerifiedEvent,
    ) -> Result<BatchCandidate, ConsumeRecordError> {
        let value = serde_json::to_value(&event)
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;

        // Short read transaction: verify outbox admission and check existing anchor.
        let mut tx = self
            .pool
            .begin_tenant(&event.proof.tenant_id)
            .await
            .map_err(ConsumeRecordError::Transient)?;
        let expected: Option<(String, serde_json::Value)> =
            sqlx::query_as("SELECT tenant_id,payload FROM ask_verified_outbox WHERE event_id=$1")
                .bind(&event.event_id)
                .fetch_optional(tx.conn())
                .await
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
        if expected != Some((event.proof.tenant_id.clone(), value.clone())) {
            return Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::UnadmittedEvent,
                detail: "Kafka event is not admitted by the verified outbox".into(),
            });
        }

        if let Some(ref cfg) = self.custody {
            let already_anchored: Option<(serde_json::Value, serde_json::Value, Option<String>)> =
                sqlx::query_as(
                    "SELECT payload, envelope, policy_digest \
                 FROM ask_proof_anchors WHERE event_id=$1",
                )
                .bind(&event.event_id)
                .fetch_optional(tx.conn())
                .await
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if let Some((stored_payload, stored_env, stored_policy)) = already_anchored {
                let policy_hex = cfg.policy_digest.to_hex();
                if stored_payload != value || stored_policy.as_deref() != Some(policy_hex.as_str())
                {
                    return Err(ConsumeRecordError::Permanent {
                        reason: PoisonPillReason::AnchorCollision,
                        detail: "anchor id collision".into(),
                    });
                }
                let envelope: EvidenceEnvelope = serde_json::from_value(stored_env)
                    .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                tx.commit().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(BatchCandidate::AlreadyAnchored { envelope });
            }
        }
        tx.commit().await.map_err(ConsumeRecordError::Transient)?;

        // Validate envelope construction early so invalid events quarantine cleanly.
        event
            .envelope_with_policy(self.custody.as_ref().map(|c| c.policy_digest))
            .map_err(|e| ConsumeRecordError::Permanent {
                reason: PoisonPillReason::InvalidEvent,
                detail: e,
            })?;

        Ok(BatchCandidate::New {
            event,
            payload_json: value,
        })
    }

    async fn quarantine_and_advance_cursor(
        &self,
        entry: QuarantineRecord<'_>,
    ) -> Result<bool, String> {
        let headers_json = serialize_kafka_headers(&entry.record.record.headers);
        let mut tx = self.pool.begin_quarantine_worker().await?;
        sqlx::query("SELECT ask_quarantine_record($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(entry.topic)
            .bind(entry.partition)
            .bind(entry.record.offset)
            .bind(entry.record.record.key.as_deref())
            .bind(entry.record.record.value.as_deref())
            .bind(headers_json)
            .bind(entry.reason.as_str())
            .bind(entry.detail)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        let cursor_res = sqlx::query(
            "UPDATE ask_kafka_cursors SET next_offset = $2 \
             WHERE topic = $1 AND partition = $4 AND next_offset = $3",
        )
        .bind(entry.topic)
        .bind(entry.next_cursor)
        .bind(entry.expected_cursor)
        .bind(entry.partition)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        if cursor_res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        tx.commit().await?;
        crate::telemetry::record_kafka_poison_pill(entry.reason.as_str());
        tracing::warn!(
            topic = %entry.topic,
            partition = entry.partition,
            kafka_offset = entry.record.offset,
            reason = entry.reason.as_str(),
            error = %entry.detail,
            "quarantined Kafka poison-pill record and advanced cursor"
        );
        Ok(true)
    }

    /// Seal a contiguous batch of valid outbox records into one epoch MMR checkpoint
    /// (when custody is configured) and commit all anchor rows plus the Kafka cursor
    /// atomically under a single `pg_advisory_xact_lock` transaction.
    async fn commit_batch_and_cursor(
        &self,
        topic: &str,
        partition: i32,
        entries: &[PendingBatchEntry],
        expected_cursor: i64,
        next_cursor: i64,
    ) -> Result<Option<Vec<EvidenceEnvelope>>, ConsumeRecordError> {
        if entries.is_empty() {
            return Ok(Some(Vec::new()));
        }

        let mut already_envelopes = Vec::new();
        let mut new_events = Vec::new();
        let mut new_payloads = Vec::new();
        for entry in entries {
            match &entry.candidate {
                BatchCandidate::AlreadyAnchored { envelope } => {
                    already_envelopes.push(envelope.clone());
                }
                BatchCandidate::New {
                    event,
                    payload_json,
                } => {
                    new_events.push(event.clone());
                    new_payloads.push(payload_json.clone());
                }
            }
        }

        // Fast path: all records in this batch were already anchored; advance cursor only.
        if new_events.is_empty() {
            let mut tx = self
                .pool
                .begin_system()
                .await
                .map_err(ConsumeRecordError::Transient)?;
            let cursor_res = sqlx::query(
                "UPDATE ask_kafka_cursors SET next_offset = $2 \
                 WHERE topic = $1 AND partition = $3 AND next_offset = $4",
            )
            .bind(topic)
            .bind(next_cursor)
            .bind(partition)
            .bind(expected_cursor)
            .execute(tx.conn())
            .await
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if cursor_res.rows_affected() == 0 {
                tx.rollback().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(None);
            }
            tx.commit().await.map_err(ConsumeRecordError::Transient)?;
            return Ok(Some(already_envelopes));
        }

        // Plain mode (no production custody configured): batch-insert envelopes and advance cursor.
        let Some(ref cfg) = self.custody else {
            let mut tx = self
                .pool
                .begin_system()
                .await
                .map_err(ConsumeRecordError::Transient)?;
            let mut all_envelopes = already_envelopes;
            for (event, payload_json) in new_events.iter().zip(new_payloads.iter()) {
                let envelope = event
                    .envelope()
                    .map_err(|e| ConsumeRecordError::Permanent {
                        reason: PoisonPillReason::InvalidEvent,
                        detail: e,
                    })?;
                let env_json = serde_json::to_value(&envelope)
                    .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                let result = sqlx::query(
                    "INSERT INTO ask_proof_anchors(event_id,payload,envelope) \
                     VALUES($1,$2,$3) \
                     ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
                     WHERE ask_proof_anchors.payload=EXCLUDED.payload \
                       AND ask_proof_anchors.envelope=EXCLUDED.envelope",
                )
                .bind(&event.event_id)
                .bind(payload_json)
                .bind(env_json)
                .execute(tx.conn())
                .await
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                if result.rows_affected() != 1 {
                    return Err(ConsumeRecordError::Permanent {
                        reason: PoisonPillReason::AnchorCollision,
                        detail: "anchor id collision".into(),
                    });
                }
                all_envelopes.push(envelope);
            }
            let cursor_res = sqlx::query(
                "UPDATE ask_kafka_cursors SET next_offset = $2 \
                 WHERE topic = $1 AND partition = $3 AND next_offset = $4",
            )
            .bind(topic)
            .bind(next_cursor)
            .bind(partition)
            .bind(expected_cursor)
            .execute(tx.conn())
            .await
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if cursor_res.rows_affected() == 0 {
                tx.rollback().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(None);
            }
            tx.commit().await.map_err(ConsumeRecordError::Transient)?;
            return Ok(Some(all_envelopes));
        };

        // Custody mode: snapshot the cached MMR peak frontier, seal ONE epoch checkpoint off-tx,
        // and validate the head fence + commit all batch rows + cursor under a single pg_advisory_xact_lock.
        let mut expected_frontier = self.frontier.read().await.clone();

        let policy_hex = cfg.policy_digest.to_hex();
        for _ in 0..MAX_ANCHOR_COMMIT_RETRIES {
            let expected_head = expected_frontier.to_mmr_head();
            let mut sealed_batch = Self::seal_batch_from_head_off_tx(
                cfg,
                &new_events,
                &expected_head,
                self.external_timeout,
            )
            .await
            .map_err(ConsumeRecordError::Transient)?;

            if let Some(ref rekor) = self.rekor {
                if let Some((_, first_proof)) = sealed_batch.first() {
                    let digest = AskCustodyConfig::checkpoint_sha256(&first_proof.checkpoint);
                    let witness =
                        tokio::time::timeout(self.external_timeout, rekor.submit_digest(&digest))
                            .await
                            .map_err(|_| {
                                ConsumeRecordError::Transient(
                                    "Rekor checkpoint submission timed out".into(),
                                )
                            })?
                            .map_err(|e| {
                                ConsumeRecordError::Transient(format!(
                                    "Rekor checkpoint submission failed: {e}"
                                ))
                            })?;
                    for (_, proof) in &mut sealed_batch {
                        proof.rekor_witness = Some(witness.clone());
                    }
                }
            }

            let mut tx = self
                .pool
                .begin_system()
                .await
                .map_err(ConsumeRecordError::Transient)?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ask_proof_anchors_chain'))")
                .execute(tx.conn())
                .await
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if let HeadFenceCheck::Diverged(refreshed) =
                Self::check_anchor_head_fence(tx.conn(), cfg, &expected_frontier)
                    .await
                    .map_err(ConsumeRecordError::Transient)?
            {
                // Anchor chain advanced concurrently while sealing; drop tx before re-sealing off-tx.
                drop(tx);
                self.update_cached_frontier(refreshed.clone()).await;
                expected_frontier = refreshed;
                continue;
            }

            let mut all_envelopes = already_envelopes.clone();
            let mut committed_frontier: Option<AnchorFrontier> = None;
            for ((event, payload_json), (envelope, custody_proof)) in
                new_events.iter().zip(new_payloads.iter()).zip(sealed_batch)
            {
                let epoch = custody_proof.epoch_proof.as_ref().ok_or_else(|| {
                    ConsumeRecordError::Transient("batch seal missing epoch_proof".into())
                })?;
                let leaf_pos =
                    i64::try_from(epoch.leaf_index.checked_add(1).ok_or_else(|| {
                        ConsumeRecordError::Transient("leaf_index overflow".into())
                    })?)
                    .map_err(|_| {
                        ConsumeRecordError::Transient("leaf_count exceeds i64::MAX".into())
                    })?;
                let env_json = serde_json::to_value(&envelope)
                    .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                let proof_json = serde_json::to_value(&custody_proof)
                    .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                let anchored_at: Option<(
                    sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>,
                )> = sqlx::query_as(
                    "INSERT INTO ask_proof_anchors(\
                        event_id,payload,envelope,policy_digest,custody_proof,leaf_count,batch_checkpoint_id\
                     ) VALUES($1,$2,$3,$4,$5,$6,$7) \
                     ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
                     WHERE ask_proof_anchors.payload=EXCLUDED.payload \
                       AND ask_proof_anchors.envelope=EXCLUDED.envelope \
                       AND ask_proof_anchors.policy_digest=EXCLUDED.policy_digest \
                     RETURNING anchored_at",
                )
                .bind(&event.event_id)
                .bind(payload_json)
                .bind(env_json)
                .bind(&policy_hex)
                .bind(proof_json)
                .bind(leaf_pos)
                .bind(&epoch.batch_checkpoint_id)
                .fetch_optional(tx.conn())
                .await
                .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
                let Some((anchored_at,)) = anchored_at else {
                    return Err(ConsumeRecordError::Permanent {
                        reason: PoisonPillReason::AnchorCollision,
                        detail: "anchor id collision".into(),
                    });
                };
                if leaf_pos as u64 == custody_proof.checkpoint.leaf_count {
                    committed_frontier = Some(
                        AnchorFrontier::from_checkpoint(
                            event.event_id.clone(),
                            anchored_at,
                            &custody_proof.checkpoint,
                        )
                        .map_err(ConsumeRecordError::Transient)?,
                    );
                }
                all_envelopes.push(envelope);
            }

            let cursor_res = sqlx::query(
                "UPDATE ask_kafka_cursors SET next_offset = $2 \
                 WHERE topic = $1 AND partition = $3 AND next_offset = $4",
            )
            .bind(topic)
            .bind(next_cursor)
            .bind(partition)
            .bind(expected_cursor)
            .execute(tx.conn())
            .await
            .map_err(|e| ConsumeRecordError::Transient(e.to_string()))?;
            if cursor_res.rows_affected() == 0 {
                tx.rollback().await.map_err(ConsumeRecordError::Transient)?;
                return Ok(None);
            }
            tx.commit().await.map_err(ConsumeRecordError::Transient)?;
            if let Some(updated_frontier) = committed_frontier {
                self.update_cached_frontier(updated_frontier).await;
            }
            return Ok(Some(all_envelopes));
        }

        Err(ConsumeRecordError::Transient(
            "anchor chain contention exceeded optimistic retry limit".into(),
        ))
    }

    async fn flush_pending_batch(
        &self,
        topic: &str,
        partition: i32,
        pending_batch: &mut Vec<PendingBatchEntry>,
        seen_in_batch: &mut HashMap<String, serde_json::Value>,
        current_offset: &mut i64,
        processed: &mut usize,
    ) -> Result<bool, ConsumeRecordError> {
        if pending_batch.is_empty() {
            return Ok(true);
        }
        let next_cursor = pending_batch
            .last()
            .expect("non-empty pending_batch")
            .next_offset;
        let batch_len = pending_batch.len();
        let committed = self
            .commit_batch_and_cursor(
                topic,
                partition,
                pending_batch,
                *current_offset,
                next_cursor,
            )
            .await?;
        pending_batch.clear();
        seen_in_batch.clear();
        match committed {
            Some(envelopes) => {
                for envelope in envelopes {
                    self.graph
                        .append_verified(envelope)
                        .await
                        .map_err(ConsumeRecordError::Transient)?;
                }
                *current_offset = next_cursor;
                *processed += batch_len;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Consume up to `self.max_batch_size` contiguous Kafka records per partition
    /// without holding database locks across broker RPCs, DLQ publication, or
    /// external custody sealing.
    ///
    /// Retention gaps (`offset < earliest`) fail closed and halt consumption.
    /// Permanent poison-pill records flush any preceding valid batch, publish to
    /// `<topic>.dlq` off-transaction, and quarantine atomically in
    /// `ask_kafka_quarantine` alongside the cursor advance so valid records
    /// behind them resume batching on the next offset.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once(&self, bus: &KafkaBus) -> Result<usize, String> {
        self.consume_once_batch_with_dlq(bus, bus, self.max_batch_size)
            .await
    }

    /// Consume up to `max_batch_size` contiguous Kafka records per partition,
    /// routing poison pills to `bus` as `<topic>.dlq`.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once_batch(
        &self,
        bus: &KafkaBus,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        self.consume_once_batch_with_dlq(bus, bus, max_batch_size)
            .await
    }

    /// Consume up to `self.max_batch_size` contiguous Kafka records per partition
    /// with a caller-supplied [`DlqPublisher`].
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once_with_dlq(
        &self,
        bus: &KafkaBus,
        dlq: &dyn DlqPublisher,
    ) -> Result<usize, String> {
        self.consume_once_batch_with_dlq(bus, dlq, self.max_batch_size)
            .await
    }

    /// Multi-partition batched Kafka consumer with explicit `max_batch_size` and
    /// injectable [`DlqPublisher`].
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once_batch_with_dlq(
        &self,
        bus: &KafkaBus,
        dlq: &dyn DlqPublisher,
        max_batch_size: usize,
    ) -> Result<usize, String> {
        let batch_cap = max_batch_size.max(1);
        let mut total_processed = 0usize;
        let mut total_lag = 0u64;
        let mut quarantined_any = false;

        for (&partition_id, partition_client) in &bus.partitions {
            // Step 1: Short query to initialize and read durable cursor (no FOR UPDATE across I/O).
            let mut current_offset: i64 = {
                let mut tx = self.pool.begin_system().await?;
                sqlx::query(
                    "INSERT INTO ask_kafka_cursors(topic, partition, next_offset) \
                     VALUES($1, $2, 0) ON CONFLICT DO NOTHING",
                )
                .bind(&bus.topic)
                .bind(partition_id)
                .execute(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
                let (offset,): (i64,) = sqlx::query_as(
                    "SELECT next_offset FROM ask_kafka_cursors \
                     WHERE topic = $1 AND partition = $2",
                )
                .bind(&bus.topic)
                .bind(partition_id)
                .fetch_one(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
                tx.commit().await?;
                offset
            };

            // Step 2: Kafka broker RPCs completely outside any database transaction.
            let earliest = tokio::time::timeout(
                Duration::from_secs(10),
                partition_client.get_offset(OffsetAt::Earliest),
            )
            .await
            .map_err(|_| "Kafka earliest offset timed out".to_string())?
            .map_err(|e| e.to_string())?;
            if current_offset < earliest {
                tracing::error!(
                    topic = %bus.topic,
                    partition = partition_id,
                    cursor_offset = current_offset,
                    earliest_offset = earliest,
                    "Kafka retention gap detected; halting consumption until manual replay"
                );
                return Err("Kafka retention gap; manual replay required".into());
            }
            let (records, high_watermark) = tokio::time::timeout(
                Duration::from_secs(10),
                partition_client.fetch_records(current_offset, 1..1_048_576, 100),
            )
            .await
            .map_err(|_| "Kafka fetch timed out".to_string())?
            .map_err(|e| e.to_string())?;

            let mut pending_batch: Vec<PendingBatchEntry> =
                Vec::with_capacity(records.len().min(batch_cap));
            let mut seen_in_batch: HashMap<String, serde_json::Value> = HashMap::new();
            let mut cursor_contested = false;

            for record in records.iter().take(batch_cap) {
                let next_offset = record
                    .offset
                    .checked_add(1)
                    .ok_or("Kafka offset overflow")?;

                let candidate_res: Result<BatchCandidate, ConsumeRecordError> =
                    match parse_kafka_record(record) {
                        Ok(event) => {
                            let context: HashMap<String, String> = record
                                .record
                                .headers
                                .iter()
                                .filter(|(k, v)| {
                                    matches!(k.as_str(), "traceparent" | "tracestate")
                                        && v.len() <= 512
                                })
                                .filter_map(|(k, v)| {
                                    String::from_utf8(v.clone()).ok().map(|v| (k.clone(), v))
                                })
                                .collect();
                            let consumer = tracing::info_span!(
                                "arkhe.ask.proof.consume",
                                otel.kind = "consumer",
                                messaging.system = "kafka"
                            );
                            crate::telemetry::restore_parent(&consumer, &context);
                            let anchor =
                                tracing::info_span!(parent: &consumer, "arkhe.ask.proof.anchor");
                            let candidate =
                                self.prepare_batch_candidate(event).instrument(anchor).await;
                            match candidate {
                                Ok(BatchCandidate::New {
                                    event,
                                    payload_json,
                                }) => {
                                    if let Some(prev_payload) = seen_in_batch.get(&event.event_id) {
                                        if prev_payload != &payload_json {
                                            Err(ConsumeRecordError::Permanent {
                                                reason: PoisonPillReason::AnchorCollision,
                                                detail: "anchor id collision".into(),
                                            })
                                        } else {
                                            event
                                                .envelope_with_policy(
                                                    self.custody.as_ref().map(|c| c.policy_digest),
                                                )
                                                .map(|envelope| BatchCandidate::AlreadyAnchored {
                                                    envelope,
                                                })
                                                .map_err(|e| ConsumeRecordError::Permanent {
                                                    reason: PoisonPillReason::InvalidEvent,
                                                    detail: e,
                                                })
                                        }
                                    } else {
                                        seen_in_batch
                                            .insert(event.event_id.clone(), payload_json.clone());
                                        Ok(BatchCandidate::New {
                                            event,
                                            payload_json,
                                        })
                                    }
                                }
                                other => other,
                            }
                        }
                        Err(err) => Err(err),
                    };

                match candidate_res {
                    Ok(candidate) => {
                        pending_batch.push(PendingBatchEntry {
                            candidate,
                            next_offset,
                        });
                    }
                    Err(ConsumeRecordError::Permanent { reason, detail }) => {
                        // Commit valid events preceding the poison pill before quarantining it.
                        let flushed = match self
                            .flush_pending_batch(
                                &bus.topic,
                                partition_id,
                                &mut pending_batch,
                                &mut seen_in_batch,
                                &mut current_offset,
                                &mut total_processed,
                            )
                            .await
                        {
                            Ok(v) => v,
                            Err(ConsumeRecordError::Transient(err)) => return Err(err),
                            Err(ConsumeRecordError::Permanent { detail, .. }) => {
                                return Err(detail)
                            }
                        };
                        if !flushed {
                            cursor_contested = true;
                            break;
                        }

                        // Publish poison pill to DLQ completely outside any DB transaction.
                        // If DLQ publication fails, return Err without advancing the cursor.
                        let dlq_reason = reason.dlq_reason();
                        dlq.publish_dlq(
                            partition_id,
                            record.offset,
                            dlq_reason,
                            record.record.key.clone(),
                            record.record.value.clone(),
                        )
                        .await?;
                        crate::telemetry::record_kafka_dlq_published(dlq_reason);

                        let advanced = self
                            .quarantine_and_advance_cursor(QuarantineRecord {
                                topic: &bus.topic,
                                partition: partition_id,
                                record,
                                expected_cursor: current_offset,
                                next_cursor: next_offset,
                                reason,
                                detail: &detail,
                            })
                            .await?;
                        if !advanced {
                            cursor_contested = true;
                            break;
                        }
                        quarantined_any = true;
                        current_offset = next_offset;
                        total_processed += 1;
                    }
                    Err(ConsumeRecordError::Transient(err)) => {
                        return Err(err);
                    }
                }
            }

            if !cursor_contested {
                match self
                    .flush_pending_batch(
                        &bus.topic,
                        partition_id,
                        &mut pending_batch,
                        &mut seen_in_batch,
                        &mut current_offset,
                        &mut total_processed,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(ConsumeRecordError::Transient(err)) => return Err(err),
                    Err(ConsumeRecordError::Permanent { detail, .. }) => return Err(detail),
                }
            }

            let part_lag = high_watermark.saturating_sub(current_offset).max(0) as u64;
            crate::telemetry::record_kafka_partition_offset_lag(partition_id, part_lag);
            total_lag = total_lag.saturating_add(part_lag);
        }

        crate::telemetry::record_kafka_consumer_offset_lag(total_lag);
        if quarantined_any {
            if let Ok(q_rows) = self.quarantine_row_count().await {
                crate::telemetry::record_kafka_quarantine_rows(q_rows);
            }
        }
        Ok(total_processed)
    }

    /// Compute aggregate and per-partition non-negative offset lag across all partitions.
    ///
    /// Reads all durable topic cursors in a single `ask_kafka_cursors` transaction and
    /// fans out per-partition `OffsetAt::Latest` RPCs concurrently with bounded concurrency.
    pub async fn kafka_offset_lag(&self, bus: &KafkaBus) -> Result<u64, String> {
        compute_kafka_offset_lag(
            self,
            &bus.topic,
            &bus.partitions,
            DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
    }
}

/// Cursor lookup seam for computing Kafka consumer offset lag.
#[async_trait]
pub trait KafkaCursorStore: Send + Sync {
    /// Fetch all durable `(partition, next_offset)` cursors for `topic` in a single query.
    async fn fetch_topic_cursors(&self, topic: &str) -> Result<HashMap<i32, i64>, String>;
}

/// Per-partition Kafka high-watermark lookup seam for lag calculation.
#[async_trait]
pub trait KafkaPartitionOffsetClient: Send + Sync {
    /// Fetch the latest high-watermark offset (`OffsetAt::Latest`) for this partition.
    async fn latest_offset(&self) -> Result<i64, String>;
}

#[async_trait]
impl KafkaCursorStore for PgProofJournal {
    async fn fetch_topic_cursors(&self, topic: &str) -> Result<HashMap<i32, i64>, String> {
        let mut tx = self.pool.begin_system().await?;
        let rows: Vec<(i32, i64)> =
            sqlx::query_as("SELECT partition, next_offset FROM ask_kafka_cursors WHERE topic = $1")
                .bind(topic)
                .fetch_all(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
}

#[async_trait]
impl KafkaPartitionOffsetClient for PartitionClient {
    async fn latest_offset(&self) -> Result<i64, String> {
        self.get_offset(OffsetAt::Latest)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Compute aggregate and per-partition non-negative Kafka offset lag for `topic`
/// by fetching all partition cursors in one query and running per-partition
/// `OffsetAt::Latest` RPCs concurrently with bounded concurrency and timeout.
pub async fn compute_kafka_offset_lag<C, P>(
    cursor_store: &C,
    topic: &str,
    partitions: &BTreeMap<i32, Arc<P>>,
    rpc_timeout: Duration,
    max_concurrency: usize,
) -> Result<u64, String>
where
    C: KafkaCursorStore + ?Sized,
    P: KafkaPartitionOffsetClient + 'static,
{
    if partitions.is_empty() {
        return Ok(0);
    }
    let cursors = cursor_store.fetch_topic_cursors(topic).await?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let mut join_set = tokio::task::JoinSet::new();

    for (&partition_id, partition_client) in partitions {
        let next_offset = cursors.get(&partition_id).copied().unwrap_or(0);
        let client = Arc::clone(partition_client);
        let sem = Arc::clone(&semaphore);
        join_set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "Kafka offset semaphore closed".to_string())?;
            let latest = tokio::time::timeout(rpc_timeout, client.latest_offset())
                .await
                .map_err(|_| "Kafka latest offset timed out".to_string())??;
            let lag = latest.saturating_sub(next_offset).max(0) as u64;
            Ok::<(i32, u64), String>((partition_id, lag))
        });
    }

    let mut partition_lags = Vec::with_capacity(partitions.len());
    while let Some(joined) = join_set.join_next().await {
        let (partition_id, lag) =
            joined.map_err(|e| format!("Kafka latest offset task failed: {e}"))??;
        partition_lags.push((partition_id, lag));
    }
    partition_lags.sort_unstable_by_key(|&(partition_id, _)| partition_id);

    let mut total_lag = 0u64;
    for (partition_id, lag) in partition_lags {
        crate::telemetry::record_kafka_partition_offset_lag(partition_id, lag);
        total_lag = total_lag.saturating_add(lag);
    }
    Ok(total_lag)
}

/// Fan out per-partition `OffsetAt::Latest` fetches with bounded concurrency and compute
/// non-negative lag against durable `cursors`.
pub async fn sample_partition_lags<F, Fut>(
    partitions: impl IntoIterator<Item = i32>,
    cursors: &HashMap<i32, i64>,
    max_concurrency: usize,
    fetch_latest: F,
) -> Result<Vec<(i32, u64)>, String>
where
    F: Fn(i32) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<i64, String>> + Send + 'static,
{
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let fetch_latest = Arc::new(fetch_latest);
    let mut join_set = tokio::task::JoinSet::new();

    for partition_id in partitions {
        let next_offset = cursors.get(&partition_id).copied().unwrap_or(0);
        let sem = Arc::clone(&semaphore);
        let fetch = Arc::clone(&fetch_latest);
        join_set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "lag sampler semaphore closed".to_string())?;
            let latest = fetch(partition_id).await?;
            let lag = latest.saturating_sub(next_offset).max(0) as u64;
            Ok::<(i32, u64), String>((partition_id, lag))
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        let (partition_id, lag) = joined.map_err(|e| format!("lag sampler task failed: {e}"))??;
        results.push((partition_id, lag));
    }
    results.sort_unstable_by_key(|(partition_id, _)| *partition_id);
    Ok(results)
}

/// Lock-free aggregate Kafka offset lag snapshot shared between the outbox relay tick
/// and the background cadence lag sampler.
#[derive(Clone, Debug, Default)]
pub struct LagSnapshot {
    latest: Arc<std::sync::atomic::AtomicU64>,
}

impl LagSnapshot {
    pub fn new(initial: u64) -> Self {
        Self {
            latest: Arc::new(std::sync::atomic::AtomicU64::new(initial)),
        }
    }

    pub fn load(&self) -> u64 {
        self.latest.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn store(&self, lag: u64) {
        self.latest.store(lag, std::sync::atomic::Ordering::Release);
    }

    pub fn as_atomic(&self) -> &Arc<std::sync::atomic::AtomicU64> {
        &self.latest
    }
}

/// Scoped handle for a session-bound background Kafka partition lag sampler task.
///
/// Cancels and awaits the task deterministically on [`Self::stop`] and aborts it on
/// [`Drop`] so no sampler task can outlive its connected session or worker shutdown.
pub struct LagSamplerHandle {
    cancel: arkhe_supervisor::ShutdownTrigger,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LagSamplerHandle {
    /// Spawns a scoped background lag sampler running `sample_fn` on `interval`.
    ///
    /// Sampler failures are logged with `tracing::warn!` and counted via
    /// `arkhe_outbox_lag_sample_retries_total` without affecting readiness or the
    /// active relay session.
    pub fn spawn<F, Fut>(
        interval: Duration,
        parent_shutdown: arkhe_supervisor::ShutdownToken,
        snapshot: LagSnapshot,
        sample_fn: F,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<u64, String>> + Send + 'static,
    {
        let (cancel, session_shutdown) = arkhe_supervisor::ShutdownToken::pair();
        let sleep_interval = interval.max(Duration::from_millis(1));
        let task = tokio::spawn(async move {
            loop {
                if session_shutdown.is_cancelled() || parent_shutdown.is_cancelled() {
                    break;
                }
                let sample_result = tokio::select! {
                    biased;
                    _ = session_shutdown.cancelled() => break,
                    _ = parent_shutdown.cancelled() => break,
                    res = sample_fn() => res,
                };
                match sample_result {
                    Ok(lag) => {
                        snapshot.store(lag);
                        crate::telemetry::record_kafka_consumer_offset_lag(lag);
                    }
                    Err(err) => {
                        crate::telemetry::record_outbox_lag_sample_retry();
                        tracing::warn!(
                            worker = "proof_outbox",
                            phase = "lag_sample",
                            error = %err,
                            "partition lag sample failed; keeping cached lag snapshot and relay session active"
                        );
                    }
                }
                tokio::select! {
                    biased;
                    _ = session_shutdown.cancelled() => break,
                    _ = parent_shutdown.cancelled() => break,
                    _ = tokio::time::sleep(sleep_interval) => {}
                }
            }
        });
        Self {
            cancel,
            task: Some(task),
        }
    }

    /// Deterministically cancels and awaits completion of the background sampler task.
    pub async fn stop(mut self) {
        self.cancel.trigger();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LagSamplerHandle {
    fn drop(&mut self) {
        self.cancel.trigger();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Low-cardinality lag snapshot emitted after each successful outbox worker tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboxTickMetrics {
    pub pending_outbox_rows: u64,
    pub kafka_offset_lag: u64,
    pub quarantine_rows: u64,
}

/// Abstract driver for the supervised proof outbox relay/consumer loop.
#[async_trait]
pub trait OutboxWorkerDriver: Send + Sync {
    type Session: Send + Sync;

    async fn connect(&self) -> Result<Self::Session, String>;
    async fn tick(&self, session: &Self::Session) -> Result<OutboxTickMetrics, String>;

    async fn tick_classified(
        &self,
        session: &Self::Session,
    ) -> Result<OutboxTickMetrics, OutboxCycleError> {
        self.tick(session)
            .await
            .map_err(OutboxCycleError::from_message)
    }

    /// Optional session-scoped background lag sampler started when a session connects
    /// and deterministically stopped before session drop, reconnect, or shutdown.
    fn spawn_lag_sampler(
        &self,
        _session: &Self::Session,
        _shutdown: arkhe_supervisor::ShutdownToken,
    ) -> Option<LagSamplerHandle> {
        None
    }
}

/// Production driver backed by [`PgProofJournal`] and [`KafkaBus`].
pub struct PgKafkaOutboxDriver {
    journal: Arc<PgProofJournal>,
    brokers: Vec<String>,
    topic: String,
    readiness_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    lag_snapshot: LagSnapshot,
    lag_sample_interval: Duration,
    max_batch_size: usize,
}

impl PgKafkaOutboxDriver {
    pub fn new(journal: Arc<PgProofJournal>, brokers: Vec<String>, topic: String) -> Self {
        let max_batch_size = journal.max_batch_size();
        Self {
            journal,
            brokers,
            topic,
            readiness_flag: None,
            lag_snapshot: LagSnapshot::default(),
            lag_sample_interval: DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL,
            max_batch_size,
        }
    }

    pub fn with_readiness_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.readiness_flag = Some(flag);
        self
    }

    pub fn with_lag_sample_interval(mut self, interval: Duration) -> Self {
        self.lag_sample_interval = interval;
        self
    }

    pub fn with_lag_snapshot(mut self, snapshot: LagSnapshot) -> Self {
        self.lag_snapshot = snapshot;
        self
    }

    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size.max(1);
        self
    }

    pub fn lag_snapshot(&self) -> LagSnapshot {
        self.lag_snapshot.clone()
    }

    fn set_ready(&self, ready: bool) {
        if let Some(flag) = &self.readiness_flag {
            flag.store(ready, std::sync::atomic::Ordering::Release);
        }
    }
}

#[async_trait]
impl OutboxWorkerDriver for PgKafkaOutboxDriver {
    type Session = Arc<KafkaBus>;

    async fn connect(&self) -> Result<Self::Session, String> {
        match KafkaBus::connect(self.brokers.clone(), self.topic.clone()).await {
            Ok(bus) => {
                self.set_ready(true);
                Ok(Arc::new(bus))
            }
            Err(err) => {
                self.set_ready(false);
                Err(err)
            }
        }
    }

    async fn tick(&self, bus: &Self::Session) -> Result<OutboxTickMetrics, String> {
        self.tick_classified(bus).await.map_err(|e| e.to_string())
    }

    async fn tick_classified(
        &self,
        bus: &Self::Session,
    ) -> Result<OutboxTickMetrics, OutboxCycleError> {
        let res: Result<OutboxTickMetrics, OutboxCycleError> = async {
            for _ in 0..self.max_batch_size {
                if !self
                    .journal
                    .relay_once(bus.as_ref())
                    .await
                    .map_err(OutboxCycleError::transient)?
                {
                    break;
                }
            }
            self.journal
                .consume_once_batch(bus, self.max_batch_size)
                .await
                .map_err(OutboxCycleError::from_message)?;
            let pending_outbox_rows = self
                .journal
                .pending_outbox_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            let kafka_offset_lag = self.lag_snapshot.load();
            let quarantine_rows = self
                .journal
                .quarantine_row_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            Ok(OutboxTickMetrics {
                pending_outbox_rows,
                kafka_offset_lag,
                quarantine_rows,
            })
        }
        .await;
        self.set_ready(res.is_ok());
        res
    }

    fn spawn_lag_sampler(
        &self,
        bus: &Self::Session,
        shutdown: arkhe_supervisor::ShutdownToken,
    ) -> Option<LagSamplerHandle> {
        let journal = Arc::clone(&self.journal);
        let bus = Arc::clone(bus);
        let snapshot = self.lag_snapshot.clone();
        Some(LagSamplerHandle::spawn(
            self.lag_sample_interval,
            shutdown,
            snapshot,
            move || {
                let journal = Arc::clone(&journal);
                let bus = Arc::clone(&bus);
                async move { journal.kafka_offset_lag(&bus).await }
            },
        ))
    }
}

/// Run the proof outbox relay and consumer loop under [`arkhe_supervisor`] with
/// capped exponential backoff, structured `tracing` events, low-cardinality
/// Prometheus lag/retry metrics, fail-closed poison-pill latch, and graceful shutdown drain.
pub async fn run_outbox_worker<D: OutboxWorkerDriver>(
    driver: D,
    poll_interval: Duration,
    backoff: arkhe_supervisor::BackoffPolicy,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let mut backoff_state = backoff.state();

    while !shutdown.is_cancelled() {
        match driver.connect().await {
            Ok(bus) => {
                tracing::info!(worker = "proof_outbox", "Kafka outbox session connected");
                let mut lag_sampler = driver.spawn_lag_sampler(&bus, shutdown.clone());
                while !shutdown.is_cancelled() {
                    match driver.tick_classified(&bus).await {
                        Ok(snapshot) => {
                            backoff_state.reset();
                            crate::telemetry::record_outbox_pending_rows(
                                snapshot.pending_outbox_rows,
                            );
                            crate::telemetry::record_kafka_consumer_offset_lag(
                                snapshot.kafka_offset_lag,
                            );
                            crate::telemetry::record_kafka_quarantine_rows(
                                snapshot.quarantine_rows,
                            );
                            if backoff.sleep_or_shutdown(poll_interval, &shutdown).await {
                                break;
                            }
                        }
                        Err(OutboxCycleError::PoisonPill { reason, detail }) => {
                            if let Some(sampler) = lag_sampler.take() {
                                sampler.stop().await;
                            }
                            crate::telemetry::record_kafka_poison_pill(reason.as_str());
                            crate::telemetry::set_kafka_consumer_halted(true);
                            tracing::error!(
                                worker = "proof_outbox",
                                reason = reason.as_str(),
                                error = %detail,
                                "permanent Kafka poison-pill error detected; latching consumer halted until operator intervention"
                            );
                            shutdown.cancelled().await;
                            tracing::info!(
                                worker = "proof_outbox",
                                "halted proof outbox worker drained cleanly on shutdown"
                            );
                            return;
                        }
                        Err(OutboxCycleError::Transient(err)) => {
                            if let Some(sampler) = lag_sampler.take() {
                                sampler.stop().await;
                            }
                            crate::telemetry::record_outbox_worker_retry("relay");
                            let delay = backoff_state.next_delay();
                            tracing::warn!(
                                worker = "proof_outbox",
                                phase = "relay",
                                attempt = backoff_state.attempts(),
                                backoff_ms = delay.as_millis() as u64,
                                error = %err,
                                "proof outbox tick failed; reconnecting with backoff"
                            );
                            if backoff.sleep_or_shutdown(delay, &shutdown).await {
                                return;
                            }
                            break;
                        }
                    }
                }
                if let Some(sampler) = lag_sampler.take() {
                    sampler.stop().await;
                }
            }
            Err(err) => {
                crate::telemetry::record_outbox_worker_retry("connect");
                let delay = backoff_state.next_delay();
                tracing::warn!(
                    worker = "proof_outbox",
                    phase = "connect",
                    attempt = backoff_state.attempts(),
                    backoff_ms = delay.as_millis() as u64,
                    error = %err,
                    "Kafka connect failed; retrying with backoff"
                );
                if backoff.sleep_or_shutdown(delay, &shutdown).await {
                    break;
                }
            }
        }
    }

    tracing::info!(
        worker = "proof_outbox",
        "proof outbox worker drained cleanly"
    );
}
#[async_trait]
impl ProofJournal for PgProofJournal {
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        let event = VerifiedEvent::deterministic(proof.clone());
        let receipt_id = event.event_id.clone();
        self.enqueue_with_receipt(&event).await?;
        Ok(receipt_id)
    }

    async fn record_with_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        self.record(proof).await?;
        Ok(None)
    }

    async fn record_pending_saga_with_receipt(
        &self,
        proof: &CitationProof,
        saga_id: &str,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        let event = VerifiedEvent::deterministic(proof.clone());
        let receipt_id = event.event_id.clone();
        self.enqueue_with_receipt_saga(&event, saga_id, SagaState::PendingCustody)
            .await?;
        Ok((receipt_id, None))
    }

    async fn record_saga_transition(
        &self,
        tenant_id: &str,
        event_id: &str,
        saga_id: &str,
        state: SagaState,
        custody_receipt_id: Option<&str>,
        compensation_reason: Option<&str>,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin_tenant(tenant_id).await?;
        let res = sqlx::query(
            "UPDATE ask_verified_outbox \
             SET saga_id = $3, \
                 saga_state = $4, \
                 custody_receipt_id = COALESCE($5, custody_receipt_id), \
                 compensation_reason = COALESCE($6, compensation_reason) \
             WHERE tenant_id = $1 AND event_id = $2",
        )
        .bind(tenant_id)
        .bind(event_id)
        .bind(saga_id)
        .bind(state.as_str())
        .bind(custody_receipt_id)
        .bind(compensation_reason)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("falha ao atualizar estado Saga no outbox: {e}"))?;
        if res.rows_affected() != 1 {
            return Err(format!(
                "evento de outbox não encontrado para atualização Saga: {event_id}"
            ));
        }
        tx.commit().await?;
        Ok(())
    }
}

#[async_trait]
impl SagaCompensationStore for PgProofJournal {
    async fn claim_next_compensation_required(
        &self,
        claim_token: &str,
        lease_duration: Duration,
    ) -> Result<Option<SagaCompensationCandidate>, String> {
        let lease_ms = lease_duration.as_millis().clamp(1, i64::MAX as u128) as i64;
        let mut tx = self.pool.begin_relay().await?;
        let row: Option<(String, String, String, Option<String>, String)> = sqlx::query_as(
            "WITH candidate AS ( \
                 SELECT event_id \
                 FROM ask_verified_outbox \
                 WHERE saga_state = 'compensation_required' \
                   AND (claimed_until IS NULL OR claimed_until <= now()) \
                 ORDER BY created_at, event_id \
                 FOR UPDATE SKIP LOCKED \
                 LIMIT 1 \
             ) \
             UPDATE ask_verified_outbox o \
             SET claimed_until = now() + ($2::bigint * interval '1 millisecond'), \
                 claim_token = $1 \
             FROM candidate c \
             WHERE o.event_id = c.event_id \
             RETURNING o.event_id, \
                       o.tenant_id, \
                       COALESCE(o.saga_id, o.event_id), \
                       o.custody_receipt_id, \
                       COALESCE(o.compensation_reason, 'compensation_required')",
        )
        .bind(claim_token)
        .bind(lease_ms)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| format!("falha ao reivindicar linha Saga em compensation_required: {e}"))?;
        tx.commit().await?;
        Ok(row.map(
            |(event_id, tenant_id, saga_id, custody_receipt_id, compensation_reason)| {
                SagaCompensationCandidate {
                    event_id,
                    tenant_id,
                    saga_id,
                    custody_receipt_id,
                    compensation_reason,
                    claim_token: claim_token.to_string(),
                }
            },
        ))
    }

    async fn mark_saga_compensated(
        &self,
        candidate: &SagaCompensationCandidate,
    ) -> Result<bool, String> {
        let mut tx = self.pool.begin_relay().await?;
        let res = sqlx::query(
            "UPDATE ask_verified_outbox \
             SET saga_state = 'compensated', \
                 claimed_until = NULL, \
                 claim_token = NULL \
             WHERE event_id = $1 \
               AND claim_token = $2 \
               AND saga_state = 'compensation_required'",
        )
        .bind(&candidate.event_id)
        .bind(&candidate.claim_token)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("falha ao promover linha Saga para compensated: {e}"))?;
        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }

    async fn defer_saga_compensation(
        &self,
        candidate: &SagaCompensationCandidate,
        retry_after: Duration,
        reason: &str,
    ) -> Result<(), String> {
        let retry_ms = retry_after.as_millis().clamp(1, i64::MAX as u128) as i64;
        let mut tx = self.pool.begin_relay().await?;
        sqlx::query(
            "UPDATE ask_verified_outbox \
             SET claimed_until = now() + ($3::bigint * interval '1 millisecond'), \
                 claim_token = NULL, \
                 compensation_reason = COALESCE($4, compensation_reason) \
             WHERE event_id = $1 \
               AND claim_token = $2 \
               AND saga_state = 'compensation_required'",
        )
        .bind(&candidate.event_id)
        .bind(&candidate.claim_token)
        .bind(retry_ms)
        .bind(reason)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("falha ao agendar backoff de compensação Saga: {e}"))?;
        tx.commit().await?;
        Ok(())
    }

    async fn pending_saga_compensation_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_relay().await?;
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM ask_verified_outbox WHERE saga_state = 'compensation_required'",
        )
        .fetch_one(tx.conn())
        .await
        .map_err(|e| format!("falha ao contar compensações Saga pendentes: {e}"))?;
        tx.commit().await?;
        Ok(count.max(0) as u64)
    }
}

/// Reconciliador periódico que re-tenta `custody.compensate` para linhas em
/// `saga_state = 'compensation_required'` usando a mesma chave `saga_id` (`idempotency_key`)
/// e promove para `compensated` em caso de sucesso.
pub struct SagaCompensationReconciler {
    store: Arc<dyn SagaCompensationStore>,
    compensator: Arc<dyn SagaCompensator>,
}

impl SagaCompensationReconciler {
    pub fn new(
        store: Arc<dyn SagaCompensationStore>,
        compensator: Arc<dyn SagaCompensator>,
    ) -> Self {
        Self { store, compensator }
    }

    /// Executa um ciclo unitário de reconciliação de compensação Saga:
    /// 1. Atualiza o gauge `arkhe_ask_saga_compensation_pending`.
    /// 2. Reivindica uma linha em `compensation_required` com `FOR UPDATE SKIP LOCKED`.
    /// 3. Chama `custody.compensate` fora de qualquer transação PostgreSQL usando o mesmo `saga_id`.
    /// 4. Promove para `compensated` em sucesso ou agenda backoff em falha.
    #[tracing::instrument(skip_all, name = "arkhe.ask.saga.reconcile")]
    pub async fn reconcile_once(
        &self,
        lease_duration: Duration,
        retry_backoff: Duration,
    ) -> Result<SagaCompensationCycleOutcome, String> {
        let pending_before = self.store.pending_saga_compensation_count().await?;
        record_saga_compensation_pending(pending_before);

        let claim_token = uuid::Uuid::new_v4().to_string();
        let Some(candidate) = self
            .store
            .claim_next_compensation_required(&claim_token, lease_duration)
            .await?
        else {
            return Ok(SagaCompensationCycleOutcome::Idle);
        };

        if let Some(receipt_id) = candidate.custody_receipt_id.as_deref() {
            match self
                .compensator
                .compensate(
                    &candidate.tenant_id,
                    &candidate.saga_id,
                    receipt_id,
                    "ask_saga_reconciler",
                    &candidate.compensation_reason,
                )
                .await
            {
                Ok(_) => {
                    record_saga_compensation_retry("succeeded");
                    let promoted = self.store.mark_saga_compensated(&candidate).await?;
                    let pending_after = self.store.pending_saga_compensation_count().await?;
                    record_saga_compensation_pending(pending_after);
                    if !promoted {
                        tracing::warn!(
                            saga_id = %candidate.saga_id,
                            event_id = %candidate.event_id,
                            custody_receipt_id = %receipt_id,
                            "lease de reconciliação Saga expirou antes de marcar compensated"
                        );
                    } else {
                        tracing::info!(
                            saga_id = %candidate.saga_id,
                            event_id = %candidate.event_id,
                            custody_receipt_id = %receipt_id,
                            "reconciliador Saga concluiu compensação idempotente e promoveu linha para compensated"
                        );
                    }
                    Ok(SagaCompensationCycleOutcome::Reconciled)
                }
                Err(err) => {
                    record_saga_compensation_retry("failed");
                    self.store
                        .defer_saga_compensation(
                            &candidate,
                            retry_backoff,
                            &candidate.compensation_reason,
                        )
                        .await?;
                    let pending_after = self.store.pending_saga_compensation_count().await?;
                    record_saga_compensation_pending(pending_after);
                    tracing::warn!(
                        saga_id = %candidate.saga_id,
                        event_id = %candidate.event_id,
                        custody_receipt_id = %receipt_id,
                        retry_backoff_ms = retry_backoff.as_millis() as u64,
                        error = %err,
                        "reconciliador Saga falhou ao chamar custody.compensate; mantendo compensation_required com backoff"
                    );
                    Ok(SagaCompensationCycleOutcome::RetryScheduled)
                }
            }
        } else {
            // Falha ocorreu antes de arkhe-custody emitir custody_receipt_id;
            // não há recibo remoto para tombstone e a linha já está bloqueada do relay Kafka.
            record_saga_compensation_retry("local_abort");
            let _ = self.store.mark_saga_compensated(&candidate).await?;
            let pending_after = self.store.pending_saga_compensation_count().await?;
            record_saga_compensation_pending(pending_after);
            tracing::warn!(
                saga_id = %candidate.saga_id,
                event_id = %candidate.event_id,
                "linha em compensation_required sem custody_receipt_id promovida localmente para compensated"
            );
            Ok(SagaCompensationCycleOutcome::Reconciled)
        }
    }
}

/// Loop assíncrono supervisionado que reconcilia periodicamente linhas em
/// `saga_state = 'compensation_required'` com backoff exponencial e drenagem limpa.
pub async fn run_saga_compensation_reconciler(
    reconciler: Arc<SagaCompensationReconciler>,
    config: SagaReconcilerConfig,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let backoff = arkhe_supervisor::BackoffPolicy::new(config.initial_backoff, config.max_backoff);
    let mut backoff_state = backoff.state();

    while !shutdown.is_cancelled() {
        let retry_backoff = backoff_state.next_delay();
        match reconciler
            .reconcile_once(config.lease_duration, retry_backoff)
            .await
        {
            Ok(SagaCompensationCycleOutcome::Reconciled) => {
                backoff_state.reset();
            }
            Ok(SagaCompensationCycleOutcome::Idle) => {
                backoff_state.reset();
                if backoff
                    .sleep_or_shutdown(config.poll_interval, &shutdown)
                    .await
                {
                    break;
                }
            }
            Ok(SagaCompensationCycleOutcome::RetryScheduled) => {
                if backoff.sleep_or_shutdown(retry_backoff, &shutdown).await {
                    break;
                }
            }
            Err(err) => {
                tracing::error!(
                    worker = "saga_compensation_reconciler",
                    attempt = backoff_state.attempts(),
                    backoff_ms = retry_backoff.as_millis() as u64,
                    error = %err,
                    "ciclo do reconciliador Saga falhou; aguardando backoff"
                );
                if backoff.sleep_or_shutdown(retry_backoff, &shutdown).await {
                    break;
                }
            }
        }
    }

    tracing::info!(
        worker = "saga_compensation_reconciler",
        "reconciliador de compensação Saga drenado com sucesso"
    );
}

/// Consulta SQL em lote para marcar recibos pendentes como selados em uma única instrução.
pub const MARK_EVENTS_SEALED_BATCH_SQL: &str = "UPDATE ask_custody_receipts AS r \
     SET status = $1, \
         batch_id = $2, \
         envelope = u.envelope, \
         leaf_index = u.leaf_index, \
         leaf_count = u.leaf_count, \
         mmr_inclusion_steps = u.mmr_inclusion_steps, \
         sealed_at = now() \
     FROM UNNEST( \
         $3::text[], \
         $4::jsonb[], \
         $5::bigint[], \
         $6::bigint[], \
         $7::jsonb[] \
     ) AS u(receipt_id, envelope, leaf_index, leaf_count, mmr_inclusion_steps) \
     WHERE r.receipt_id = u.receipt_id \
       AND r.receipt_id = ANY($3::text[]) \
       AND r.status = 'pending'";

/// Contrato de execução SQL para persistência em lote de recibos selados.
#[async_trait]
pub trait SealedBatchSqlExecutor: Send {
    async fn execute_insert_batch(
        &mut self,
        sql: &'static str,
        batch: &crate::custody::CustodyBatchRecord,
        checkpoint_json: serde_json::Value,
        rekor_json: Option<serde_json::Value>,
    ) -> Result<(), String>;

    #[allow(clippy::too_many_arguments)]
    async fn execute_mark_events_sealed_batch(
        &mut self,
        sql: &'static str,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        receipt_ids: &[String],
        envelopes: &[serde_json::Value],
        leaf_indices: &[i64],
        leaf_counts: &[i64],
        mmr_inclusion_steps: &[serde_json::Value],
    ) -> Result<u64, String>;
}

/// Consulta SQL para inserção de registro de lote em `ask_custody_batches`.
const INSERT_CUSTODY_BATCH_SQL: &str = "INSERT INTO ask_custody_batches( \
        batch_id, status, policy_digest, leaf_count, checkpoint, \
        ots_proof_hex, ots_pending_commitment_hex, ots_calendar_url, \
        ots_bitcoin_block_height, ots_bitcoin_merkle_root_hex, rekor_witness, anchored_at \
     ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
        CASE WHEN $2 = 'anchored' THEN now() ELSE NULL END)";

struct PgTxSealedBatchExecutor<'a>(&'a mut sqlx::PgConnection);

#[async_trait]
impl SealedBatchSqlExecutor for PgTxSealedBatchExecutor<'_> {
    async fn execute_insert_batch(
        &mut self,
        sql: &'static str,
        batch: &crate::custody::CustodyBatchRecord,
        checkpoint_json: serde_json::Value,
        rekor_json: Option<serde_json::Value>,
    ) -> Result<(), String> {
        sqlx::query(sql)
            .bind(&batch.batch_id)
            .bind(batch.status.as_str())
            .bind(&batch.policy_digest_hex)
            .bind(batch.leaf_count as i64)
            .bind(checkpoint_json)
            .bind(&batch.ots_proof_hex)
            .bind(&batch.ots_pending_commitment_hex)
            .bind(&batch.ots_calendar_url)
            .bind(batch.ots_bitcoin_block_height.map(|h| h as i64))
            .bind(&batch.ots_bitcoin_merkle_root_hex)
            .bind(rekor_json)
            .execute(&mut *self.0)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn execute_mark_events_sealed_batch(
        &mut self,
        sql: &'static str,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        receipt_ids: &[String],
        envelopes: &[serde_json::Value],
        leaf_indices: &[i64],
        leaf_counts: &[i64],
        mmr_inclusion_steps: &[serde_json::Value],
    ) -> Result<u64, String> {
        let res = sqlx::query(sql)
            .bind(status.as_str())
            .bind(batch_id)
            .bind(receipt_ids)
            .bind(envelopes)
            .bind(leaf_indices)
            .bind(leaf_counts)
            .bind(mmr_inclusion_steps)
            .execute(&mut *self.0)
            .await
            .map_err(|e| e.to_string())?;
        Ok(res.rows_affected())
    }
}

impl PgProofJournal {
    /// Executa a atualização em conjunto dos recibos selados usando uma única instrução SQL `UPDATE ... FROM UNNEST`.
    pub async fn mark_events_sealed_batch_with_executor(
        executor: &mut dyn SealedBatchSqlExecutor,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<u64, String> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut receipt_ids = Vec::with_capacity(updates.len());
        let mut envelopes = Vec::with_capacity(updates.len());
        let mut leaf_indices = Vec::with_capacity(updates.len());
        let mut leaf_counts = Vec::with_capacity(updates.len());
        let mut mmr_inclusion_steps = Vec::with_capacity(updates.len());

        for update in updates {
            receipt_ids.push(update.receipt_id.clone());
            envelopes.push(serde_json::to_value(&update.envelope).map_err(|e| e.to_string())?);
            leaf_indices.push(
                i64::try_from(update.leaf_index)
                    .map_err(|_| "leaf_index excede i64::MAX".to_string())?,
            );
            leaf_counts.push(
                i64::try_from(update.leaf_count)
                    .map_err(|_| "leaf_count excede i64::MAX".to_string())?,
            );
            mmr_inclusion_steps.push(
                serde_json::to_value(&update.mmr_inclusion_steps).map_err(|e| e.to_string())?,
            );
        }

        executor
            .execute_mark_events_sealed_batch(
                MARK_EVENTS_SEALED_BATCH_SQL,
                batch_id,
                status,
                &receipt_ids,
                &envelopes,
                &leaf_indices,
                &leaf_counts,
                &mmr_inclusion_steps,
            )
            .await
    }

    /// Persiste o registro do lote e atualiza todos os recibos selados em no máximo duas instruções SQL.
    pub async fn commit_sealed_batch_with_executor(
        executor: &mut dyn SealedBatchSqlExecutor,
        batch: &crate::custody::CustodyBatchRecord,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<u64, String> {
        let checkpoint_json = serde_json::to_value(&batch.checkpoint).map_err(|e| e.to_string())?;
        let rekor_json = batch
            .rekor_witness
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        executor
            .execute_insert_batch(INSERT_CUSTODY_BATCH_SQL, batch, checkpoint_json, rekor_json)
            .await?;
        Self::mark_events_sealed_batch_with_executor(
            executor,
            &batch.batch_id,
            batch.status,
            updates,
        )
        .await
    }
}

#[async_trait]
impl crate::custody::CustodyReceiptStore for PgProofJournal {
    async fn get_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<crate::custody::CustodyReceiptResponse>, String> {
        type Row = (
            String,
            String,
            String,
            String,
            serde_json::Value,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<serde_json::Value>,
            Option<String>,
            Option<serde_json::Value>,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<serde_json::Value>,
        );
        let mut tx = self.pool.begin_tenant(tenant_id).await?;
        let row: Option<Row> = sqlx::query_as(
            "SELECT r.receipt_id, r.tenant_id, r.status, r.record_digest_hex, r.envelope, \
                    r.batch_id, r.leaf_index, r.leaf_count, r.mmr_inclusion_steps, \
                    b.policy_digest, b.checkpoint, b.ots_proof_hex, \
                    b.ots_bitcoin_block_height, b.ots_bitcoin_merkle_root_hex, b.rekor_witness \
             FROM ask_custody_receipts r \
             LEFT JOIN ask_custody_batches b ON b.batch_id = r.batch_id \
             WHERE r.tenant_id = $1 AND r.receipt_id = $2",
        )
        .bind(tenant_id)
        .bind(receipt_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;

        let Some((
            receipt_id,
            tenant_id,
            status_str,
            record_digest_hex,
            envelope_val,
            batch_id,
            leaf_index,
            leaf_count,
            steps_val,
            policy_digest,
            checkpoint_val,
            ots_proof_hex,
            ots_bitcoin_block_height,
            ots_bitcoin_merkle_root_hex,
            rekor_witness_val,
        )) = row
        else {
            return Ok(None);
        };

        let status = crate::custody::ReceiptStatus::parse(&status_str)?;
        let record_digest = Digest32(parse_hex32("record_digest_hex", &record_digest_hex)?);
        let envelope: EvidenceEnvelope =
            serde_json::from_value(envelope_val).map_err(|e| e.to_string())?;

        let bundle = match (
            batch_id,
            leaf_index,
            leaf_count,
            steps_val,
            policy_digest,
            checkpoint_val,
        ) {
            (
                Some(batch_id),
                Some(leaf_index),
                Some(leaf_count),
                Some(steps_val),
                Some(policy_digest_hex),
                Some(checkpoint_val),
            ) => {
                let mmr_inclusion_steps: arkhe_wormgraph::akg_mmr::InclusionProof =
                    serde_json::from_value(steps_val).map_err(|e| e.to_string())?;
                let checkpoint: SignedCheckpoint =
                    serde_json::from_value(checkpoint_val).map_err(|e| e.to_string())?;
                let rekor_witness: Option<arkhe_chain::RekorInclusionWitness> = rekor_witness_val
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                Some(crate::custody::CustodyBundle {
                    batch_id,
                    policy_digest_hex,
                    leaf_index: usize::try_from(leaf_index)
                        .map_err(|_| "negative leaf_index in custody receipt".to_string())?,
                    leaf_count: usize::try_from(leaf_count)
                        .map_err(|_| "negative leaf_count in custody receipt".to_string())?,
                    mmr_inclusion_steps,
                    checkpoint,
                    ots_proof_hex,
                    ots_bitcoin_block_height: ots_bitcoin_block_height
                        .map(|h| u64::try_from(h).map_err(|_| "negative bitcoin block height"))
                        .transpose()?,
                    ots_bitcoin_merkle_root_hex,
                    rekor_witness,
                })
            }
            _ => None,
        };

        Ok(Some(crate::custody::CustodyReceiptResponse {
            receipt_id,
            tenant_id,
            status,
            record_digest,
            envelope,
            bundle,
        }))
    }

    async fn list_pending_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::custody::PendingCustodyReceipt>, String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        let rows: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
            "SELECT receipt_id, tenant_id, payload \
             FROM ask_custody_receipts \
             WHERE status = 'pending' \
             ORDER BY created_at ASC, receipt_id ASC \
             LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;

        let mut out = Vec::with_capacity(rows.len());
        for (receipt_id, tenant_id, payload) in rows {
            let event: VerifiedEvent =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            out.push(crate::custody::PendingCustodyReceipt {
                receipt_id,
                tenant_id,
                event,
            });
        }
        Ok(out)
    }

    async fn commit_sealed_batch(
        &self,
        batch: &crate::custody::CustodyBatchRecord,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<(), String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        let mut executor = PgTxSealedBatchExecutor(tx.conn());
        Self::commit_sealed_batch_with_executor(&mut executor, batch, updates).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_events_sealed_batch(
        &self,
        batch_id: &str,
        status: crate::custody::ReceiptStatus,
        updates: &[crate::custody::SealedReceiptUpdate],
    ) -> Result<u64, String> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin_custody_worker().await?;
        let mut executor = PgTxSealedBatchExecutor(tx.conn());
        let updated =
            Self::mark_events_sealed_batch_with_executor(&mut executor, batch_id, status, updates)
                .await?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn list_pending_ots_batches(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::custody::PendingOtsBatch>, String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        let rows: Vec<(String, serde_json::Value, String, String, String)> = sqlx::query_as(
            "SELECT batch_id, checkpoint, ots_proof_hex, ots_pending_commitment_hex, ots_calendar_url \
             FROM ask_custody_batches \
             WHERE status = 'sealed' \
               AND ots_proof_hex IS NOT NULL \
               AND ots_pending_commitment_hex IS NOT NULL \
               AND ots_calendar_url IS NOT NULL \
             ORDER BY created_at ASC \
             LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            batch_id,
            checkpoint_val,
            ots_proof_hex,
            ots_pending_commitment_hex,
            ots_calendar_url,
        ) in rows
        {
            let checkpoint: SignedCheckpoint =
                serde_json::from_value(checkpoint_val).map_err(|e| e.to_string())?;
            out.push(crate::custody::PendingOtsBatch {
                batch_id,
                checkpoint_imprint: checkpoint.timestamp_imprint(),
                ots_proof_hex,
                ots_pending_commitment_hex,
                ots_calendar_url,
            });
        }
        Ok(out)
    }

    async fn mark_batch_anchored(
        &self,
        batch_id: &str,
        ots_proof_hex: &str,
        block_height: u64,
        merkle_root_hex: &str,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin_custody_worker().await?;
        sqlx::query(
            "UPDATE ask_custody_batches \
             SET status = 'anchored', \
                 ots_proof_hex = $2, \
                 ots_pending_commitment_hex = NULL, \
                 ots_bitcoin_block_height = $3, \
                 ots_bitcoin_merkle_root_hex = $4, \
                 anchored_at = now() \
             WHERE batch_id = $1",
        )
        .bind(batch_id)
        .bind(ots_proof_hex)
        .bind(block_height as i64)
        .bind(merkle_root_hex)
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;

        sqlx::query("UPDATE ask_custody_receipts SET status = 'anchored' WHERE batch_id = $1")
            .bind(batch_id)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;

        tx.commit().await?;
        Ok(())
    }
}

/// Sink for Kafka dead-letter publication of permanent poison-pill records.
#[async_trait]
pub trait DlqPublisher: Send + Sync {
    async fn publish_dlq(
        &self,
        source_partition: i32,
        source_offset: i64,
        reason: &'static str,
        key: Option<Vec<u8>>,
        value: Option<Vec<u8>>,
    ) -> Result<(), String>;
}

/// Multi-partition Kafka client with dedicated `<topic>.dlq` dead-letter topic.
pub struct KafkaBus {
    pub topic: String,
    pub dlq_topic: String,
    /// Primary partition client (lowest partition ID, typically 0).
    pub partition: Arc<PartitionClient>,
    /// All discovered partition clients keyed by partition ID.
    pub partitions: BTreeMap<i32, Arc<PartitionClient>>,
    /// Partition 0 client for `<topic>.dlq`.
    pub dlq_partition: Arc<PartitionClient>,
}

impl KafkaBus {
    /// Discover all partitions of `topic`, connect partition clients, and ensure
    /// the companion `<topic>.dlq` dead-letter topic is provisioned and connected.
    pub async fn connect(brokers: Vec<String>, topic: String) -> Result<Self, String> {
        let dlq_topic = format!("{topic}.dlq");
        let (partitions, dlq_partition) = tokio::time::timeout(Duration::from_secs(10), async {
            let client = ClientBuilder::new(brokers)
                .build()
                .await
                .map_err(|e| e.to_string())?;
            let topics = client.list_topics().await.map_err(|e| e.to_string())?;

            let mut partition_ids: Vec<i32> = topics
                .iter()
                .find(|t| t.name == topic)
                .map(|t| t.partitions.iter().copied().collect())
                .unwrap_or_else(|| vec![0]);
            if partition_ids.is_empty() {
                partition_ids.push(0);
            }
            partition_ids.sort_unstable();
            partition_ids.dedup();

            let mut partitions = BTreeMap::new();
            for pid in partition_ids {
                let pc = client
                    .partition_client(topic.clone(), pid, UnknownTopicHandling::Error)
                    .await
                    .map_err(|e| e.to_string())?;
                partitions.insert(pid, Arc::new(pc));
            }

            if !topics.iter().any(|t| t.name == dlq_topic) {
                let controller = client
                    .controller_client()
                    .map_err(|e| format!("Kafka controller client unavailable: {e}"))?;
                if let Err(err) = controller.create_topic(&dlq_topic, 1, 1, 5_000).await {
                    let msg = err.to_string();
                    if !msg.contains("TopicAlreadyExists") {
                        return Err(format!("failed to provision DLQ topic {dlq_topic}: {msg}"));
                    }
                }
            }

            let dlq_pc = client
                .partition_client(dlq_topic.clone(), 0, UnknownTopicHandling::Retry)
                .await
                .map_err(|e| format!("failed to connect DLQ topic {dlq_topic}: {e}"))?;

            Ok::<_, String>((partitions, Arc::new(dlq_pc)))
        })
        .await
        .map_err(|_| "Kafka connection timed out")??;

        let partition = partitions
            .values()
            .next()
            .cloned()
            .ok_or_else(|| "Kafka topic has no partitions".to_string())?;

        Ok(Self {
            topic,
            dlq_topic,
            partition,
            partitions,
            dlq_partition,
        })
    }

    /// Deterministically select a partition for `routing_key` (typically `tenant_id`).
    pub fn partition_for_key(&self, routing_key: &str) -> (i32, &Arc<PartitionClient>) {
        let count = self.partitions.len();
        let digest = blake3::hash(routing_key.as_bytes());
        let mut idx_bytes = [0u8; 8];
        idx_bytes.copy_from_slice(&digest.as_bytes()[..8]);
        let target_idx = (u64::from_le_bytes(idx_bytes) as usize) % count;
        let (&pid, client) = self
            .partitions
            .iter()
            .nth(target_idx)
            .expect("KafkaBus has at least one partition");
        (pid, client)
    }

    /// Publish a raw record to a specific partition (useful for multi-partition tests).
    pub async fn produce_raw(&self, partition: i32, record: Record) -> Result<i64, String> {
        let client = self
            .partitions
            .get(&partition)
            .ok_or_else(|| format!("unknown Kafka partition {partition}"))?;
        let offsets = tokio::time::timeout(
            Duration::from_secs(10),
            client.produce(vec![record], Compression::NoCompression),
        )
        .await
        .map_err(|_| "Kafka produce timed out")?
        .map_err(|e| e.to_string())?;
        offsets
            .into_iter()
            .next()
            .ok_or_else(|| "Kafka produce returned no offset".to_string())
    }
}

#[async_trait]
impl DlqPublisher for KafkaBus {
    async fn publish_dlq(
        &self,
        source_partition: i32,
        source_offset: i64,
        reason: &'static str,
        key: Option<Vec<u8>>,
        value: Option<Vec<u8>>,
    ) -> Result<(), String> {
        let mut headers = BTreeMap::new();
        headers.insert("x-dlq-reason".to_string(), reason.as_bytes().to_vec());
        headers.insert("x-source-topic".to_string(), self.topic.as_bytes().to_vec());
        headers.insert(
            "x-source-partition".to_string(),
            source_partition.to_string().into_bytes(),
        );
        headers.insert(
            "x-source-offset".to_string(),
            source_offset.to_string().into_bytes(),
        );
        let record = Record {
            key,
            value,
            headers,
            timestamp: rskafka::chrono::Utc::now(),
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            self.dlq_partition
                .produce(vec![record], Compression::NoCompression),
        )
        .await
        .map_err(|_| "Kafka DLQ publish timed out")?
        .map_err(|e| format!("Kafka DLQ publish failed: {e}"))?;
        Ok(())
    }
}

#[async_trait]
impl EventPublisher for KafkaBus {
    async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
        let record = Record {
            key: Some(event.event_id.as_bytes().to_vec()),
            value: Some(serde_json::to_vec(event).map_err(|e| e.to_string())?),
            headers: crate::telemetry::capture_context()
                .into_iter()
                .map(|(k, v)| (k, v.into_bytes()))
                .collect(),
            timestamp: rskafka::chrono::Utc::now(),
        };
        let (_pid, client) = self.partition_for_key(&event.proof.tenant_id);
        client
            .produce(vec![record], Compression::NoCompression)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Explicit PostgreSQL connection pool sizing and acquire timeouts separating
/// request-serving HTTP queries from background worker pools.
#[derive(Debug, Clone, Copy)]
pub struct SplitPgPoolsConfig {
    pub http_max_connections: u32,
    pub http_acquire_timeout: Duration,
    pub worker_max_connections: u32,
    pub worker_acquire_timeout: Duration,
}

impl Default for SplitPgPoolsConfig {
    fn default() -> Self {
        Self {
            http_max_connections: 10,
            http_acquire_timeout: Duration::from_secs(2),
            worker_max_connections: 5,
            worker_acquire_timeout: Duration::from_secs(5),
        }
    }
}

impl SplitPgPoolsConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("ARKHE_ASK_HTTP_DB_MAX_CONNS") {
            if let Ok(n) = v.trim().parse::<u32>() {
                if n > 0 {
                    cfg.http_max_connections = n;
                }
            }
        }
        if let Ok(v) = std::env::var("ARKHE_ASK_HTTP_DB_ACQUIRE_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                if ms > 0 {
                    cfg.http_acquire_timeout = Duration::from_millis(ms);
                }
            }
        }
        if let Ok(v) = std::env::var("ARKHE_ASK_WORKER_DB_MAX_CONNS") {
            if let Ok(n) = v.trim().parse::<u32>() {
                if n > 0 {
                    cfg.worker_max_connections = n;
                }
            }
        }
        if let Ok(v) = std::env::var("ARKHE_ASK_WORKER_DB_ACQUIRE_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                if ms > 0 {
                    cfg.worker_acquire_timeout = Duration::from_millis(ms);
                }
            }
        }
        cfg
    }

    pub async fn connect(&self, database_url: &str) -> Result<SplitPgPools, String> {
        let http = sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.http_max_connections)
            .acquire_timeout(self.http_acquire_timeout)
            .connect(database_url)
            .await
            .map_err(|e| format!("HTTP Postgres pool connection failed: {e}"))?;
        let worker = sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.worker_max_connections)
            .acquire_timeout(self.worker_acquire_timeout)
            .connect(database_url)
            .await
            .map_err(|e| format!("worker Postgres pool connection failed: {e}"))?;
        crate::telemetry::record_db_pool_metrics("http", &http);
        crate::telemetry::record_db_pool_metrics("worker", &worker);
        Ok(SplitPgPools { http, worker })
    }
}

/// Isolated HTTP and worker PostgreSQL pools.
#[derive(Clone)]
pub struct SplitPgPools {
    pub http: PgPool,
    pub worker: PgPool,
}

#[derive(Debug, Clone, Copy)]
pub struct OutboxWorkerConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub idle_poll: Duration,
    pub drain_timeout: Duration,
    pub lag_sample_interval: Duration,
    pub max_batch_size: usize,
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            idle_poll: Duration::from_millis(250),
            drain_timeout: Duration::from_secs(10),
            lag_sample_interval: DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL,
            max_batch_size: DEFAULT_OUTBOX_MAX_BATCH_SIZE,
        }
    }
}

impl OutboxWorkerConfig {
    pub fn from_env() -> Self {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    fn from_env_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Self {
        let mut cfg = Self::default();
        if let Some(ms) = lookup("ARKHE_OUTBOX_DRAIN_TIMEOUT_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.drain_timeout = Duration::from_millis(parsed);
                }
            }
        }
        if let Some(ms) = lookup("ARKHE_OUTBOX_LAG_SAMPLE_INTERVAL_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.lag_sample_interval = Duration::from_millis(parsed);
                }
            }
        }
        if let Some(sz) = lookup("ARKHE_OUTBOX_MAX_BATCH_SIZE") {
            if let Ok(parsed) = sz.trim().parse::<usize>() {
                if parsed > 0 {
                    cfg.max_batch_size = parsed;
                }
            }
        }
        cfg
    }
}

/// Computes capped exponential backoff with equal jitter in `[base / 2, base]`,
/// bounded above by `max_backoff`.
pub fn compute_backoff_delay(
    attempt: u32,
    initial: Duration,
    max_backoff: Duration,
    jitter_seed: u64,
) -> Duration {
    if initial.is_zero() || max_backoff.is_zero() {
        return Duration::ZERO;
    }
    let multiplier = 1u32.checked_shl(attempt.min(30)).unwrap_or(u32::MAX);
    let base = initial.saturating_mul(multiplier).min(max_backoff);
    let half_ns = (base.as_nanos() / 2) as u64;
    // SplitMix64 finalizer for low-overhead, dependency-free jitter.
    let mut z = jitter_seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let jitter_ns = if half_ns == 0 { 0 } else { z % (half_ns + 1) };
    let total_ns = half_ns.saturating_add(jitter_ns);
    Duration::from_nanos(total_ns).min(max_backoff)
}

fn backoff_jitter_seed(attempt: u32) -> u64 {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    now_ns ^ ((attempt as u64).wrapping_mul(0x517C_C1B7_2722_0A95))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OutboxCycleMetrics {
    pub pending_rows: Option<u64>,
    pub consumer_lag: Option<u64>,
    pub quarantine_rows: Option<u64>,
}

#[async_trait]
pub trait OutboxWorkerBackend: Send + Sync + 'static {
    type Connection: Send + Sync;

    async fn connect(&self) -> Result<Self::Connection, String>;
    async fn run_cycle(&self, conn: &Self::Connection) -> Result<OutboxCycleMetrics, String>;

    async fn run_cycle_classified(
        &self,
        conn: &Self::Connection,
    ) -> Result<OutboxCycleMetrics, OutboxCycleError> {
        self.run_cycle(conn)
            .await
            .map_err(OutboxCycleError::from_message)
    }
}

pub struct PgKafkaOutboxBackend {
    journal: Arc<PgProofJournal>,
    brokers: Vec<String>,
    topic: String,
    relay_ready: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl PgKafkaOutboxBackend {
    pub fn new(journal: Arc<PgProofJournal>, brokers: Vec<String>, topic: String) -> Self {
        Self {
            journal,
            brokers,
            topic,
            relay_ready: None,
        }
    }

    pub fn with_readiness_flag(mut self, relay_ready: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.relay_ready = Some(relay_ready);
        self
    }
}

#[async_trait]
impl OutboxWorkerBackend for PgKafkaOutboxBackend {
    type Connection = KafkaBus;

    async fn connect(&self) -> Result<Self::Connection, String> {
        let res = KafkaBus::connect(self.brokers.clone(), self.topic.clone()).await;
        if res.is_err() {
            if let Some(flag) = &self.relay_ready {
                flag.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        res
    }

    async fn run_cycle(&self, bus: &Self::Connection) -> Result<OutboxCycleMetrics, String> {
        self.run_cycle_classified(bus)
            .await
            .map_err(|e| e.to_string())
    }

    async fn run_cycle_classified(
        &self,
        bus: &Self::Connection,
    ) -> Result<OutboxCycleMetrics, OutboxCycleError> {
        let res: Result<OutboxCycleMetrics, OutboxCycleError> = async {
            self.journal
                .relay_once(bus)
                .await
                .map_err(OutboxCycleError::transient)?;
            self.journal
                .consume_once(bus)
                .await
                .map_err(OutboxCycleError::from_message)?;
            let pending = self
                .journal
                .pending_outbox_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            let quarantine = self
                .journal
                .quarantine_row_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            Ok(OutboxCycleMetrics {
                pending_rows: Some(pending),
                consumer_lag: None,
                quarantine_rows: Some(quarantine),
            })
        }
        .await;
        if let Some(flag) = &self.relay_ready {
            flag.store(res.is_ok(), std::sync::atomic::Ordering::Release);
        }
        res
    }
}

async fn sleep_or_shutdown(
    duration: Duration,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        res = shutdown.changed() => res.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(duration) => *shutdown.borrow(),
    }
}

async fn wait_for_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

fn run_with_sync_timeout<T, F>(label: &'static str, timeout: Duration, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(format!("{label} timed out after {}ms", timeout.as_millis()))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(format!("{label} worker thread terminated unexpectedly"))
        }
    }
}

pub fn spawn_outbox_worker<B: OutboxWorkerBackend>(
    backend: Arc<B>,
    config: OutboxWorkerConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt: u32 = 0;
        loop {
            if *shutdown.borrow() {
                tracing::info!("proof outbox worker received shutdown signal");
                break;
            }
            match backend.connect().await {
                Ok(conn) => loop {
                    if *shutdown.borrow() {
                        tracing::info!("proof outbox worker stopping cleanly");
                        return;
                    }
                    match backend.run_cycle_classified(&conn).await {
                        Ok(cycle_metrics) => {
                            attempt = 0;
                            if let Some(pending) = cycle_metrics.pending_rows {
                                crate::telemetry::record_outbox_pending_rows(pending);
                            }
                            if let Some(lag) = cycle_metrics.consumer_lag {
                                crate::telemetry::record_kafka_consumer_offset_lag(lag);
                            }
                            if let Some(quarantine) = cycle_metrics.quarantine_rows {
                                crate::telemetry::record_kafka_quarantine_rows(quarantine);
                            }
                            if sleep_or_shutdown(config.idle_poll, &mut shutdown).await {
                                tracing::info!("proof outbox worker stopped during idle poll");
                                return;
                            }
                        }
                        Err(OutboxCycleError::PoisonPill { reason, detail }) => {
                            crate::telemetry::record_kafka_poison_pill(reason.as_str());
                            crate::telemetry::set_kafka_consumer_halted(true);
                            tracing::error!(
                                reason = reason.as_str(),
                                error = %detail,
                                "permanent Kafka poison-pill error detected; latching outbox worker halted until operator intervention"
                            );
                            wait_for_shutdown(&mut shutdown).await;
                            tracing::info!(
                                "halted proof outbox worker stopped cleanly on shutdown"
                            );
                            return;
                        }
                        Err(OutboxCycleError::Transient(err)) => {
                            crate::telemetry::record_outbox_worker_retry("cycle");
                            let delay = compute_backoff_delay(
                                attempt,
                                config.initial_backoff,
                                config.max_backoff,
                                backoff_jitter_seed(attempt),
                            );
                            attempt = attempt.saturating_add(1);
                            tracing::error!(
                                attempt,
                                backoff_ms = delay.as_millis() as u64,
                                error = %err,
                                "proof outbox worker cycle failed; reconnecting after backoff"
                            );
                            if sleep_or_shutdown(delay, &mut shutdown).await {
                                tracing::info!("proof outbox worker stopped during retry backoff");
                                return;
                            }
                            break;
                        }
                    }
                },
                Err(err) => {
                    crate::telemetry::record_outbox_worker_retry("connect");
                    let delay = compute_backoff_delay(
                        attempt,
                        config.initial_backoff,
                        config.max_backoff,
                        backoff_jitter_seed(attempt),
                    );
                    attempt = attempt.saturating_add(1);
                    tracing::warn!(
                        attempt,
                        backoff_ms = delay.as_millis() as u64,
                        error = %err,
                        "kafka connect failed; retrying with backoff"
                    );
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        tracing::info!("proof outbox worker stopped during connect backoff");
                        return;
                    }
                }
            }
        }
    })
}

/// Awaits the outbox worker until it exits or `timeout` elapses, aborting it on timeout.
/// Returns `true` if the worker drained cleanly before the timeout.
pub async fn drain_outbox_worker(handle: tokio::task::JoinHandle<()>, timeout: Duration) -> bool {
    let abort_handle = handle.abort_handle();
    match tokio::time::timeout(timeout, handle).await {
        Ok(Ok(())) => {
            tracing::info!("proof outbox worker drained cleanly");
            true
        }
        Ok(Err(join_err)) => {
            tracing::error!(
                error = %join_err,
                "proof outbox worker task terminated abnormally during drain"
            );
            false
        }
        Err(_) => {
            abort_handle.abort();
            tracing::warn!(
                timeout_ms = timeout.as_millis() as u64,
                "proof outbox worker drain timed out; task aborted"
            );
            false
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use rskafka::record::RecordAndOffset;

    fn sample_event() -> VerifiedEvent {
        VerifiedEvent::new(CitationProof {
            tenant_id: "tenant-a".into(),
            evidence_ids: vec!["e1".into()],
            record_digest: Digest32::blake3(b"unit-test", b"proof"),
        })
    }

    fn make_record(offset: i64, key: Option<Vec<u8>>, value: Option<Vec<u8>>) -> RecordAndOffset {
        RecordAndOffset {
            record: Record {
                key,
                value,
                headers: BTreeMap::new(),
                timestamp: rskafka::chrono::Utc::now(),
            },
            offset,
        }
    }

    #[test]
    fn parse_kafka_record_classifies_permanent_poison_pills() {
        // Tombstone
        let tombstone = make_record(0, Some(b"k".to_vec()), None);
        assert!(matches!(
            parse_kafka_record(&tombstone),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::Tombstone,
                ..
            })
        ));

        // Invalid JSON
        let bad_json = make_record(1, Some(b"k".to_vec()), Some(b"{not-json".to_vec()));
        assert!(matches!(
            parse_kafka_record(&bad_json),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::InvalidJson,
                ..
            })
        ));

        // Key mismatch
        let ev = sample_event();
        let bytes = serde_json::to_vec(&ev).unwrap();
        let key_mismatch = make_record(2, Some(b"wrong-key".to_vec()), Some(bytes.clone()));
        assert!(matches!(
            parse_kafka_record(&key_mismatch),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::KeyMismatch,
                ..
            })
        ));

        // Invalid event (version != 1)
        let mut bad_ev = sample_event();
        bad_ev.version = 99;
        let bad_ev_bytes = serde_json::to_vec(&bad_ev).unwrap();
        let invalid_ev = make_record(
            3,
            Some(bad_ev.event_id.as_bytes().to_vec()),
            Some(bad_ev_bytes),
        );
        assert!(matches!(
            parse_kafka_record(&invalid_ev),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::InvalidEvent,
                ..
            })
        ));

        // Valid event
        let valid = make_record(4, Some(ev.event_id.as_bytes().to_vec()), Some(bytes));
        assert_eq!(parse_kafka_record(&valid).unwrap(), ev);
    }

    #[test]
    fn db_pool_config_has_bounded_defaults() {
        let http = DbPoolConfig::http_default();
        let worker = DbPoolConfig::worker_default();
        assert!(http.max_connections >= 2);
        assert!(worker.max_connections >= 2);
        assert!(http.acquire_timeout > Duration::ZERO);
        assert!(worker.acquire_timeout > Duration::ZERO);
        assert_eq!(
            http.statement_cache_capacity, 0,
            "HTTP pool deve desabilitar statement cache por padrão para PgBouncer transaction mode"
        );
        assert_eq!(
            worker.statement_cache_capacity, 0,
            "Worker pool deve desabilitar statement cache por padrão para PgBouncer transaction mode"
        );
        assert_eq!(PgPoolConfig::default().statement_cache_capacity, 0);
    }

    #[test]
    fn db_pool_config_connect_options_applies_statement_cache_capacity() {
        let cfg = DbPoolConfig::http_default();
        let opts = cfg
            .connect_options("postgres://arkhe:secret@arkhe-postgres-pooler-rw:5432/arkhe")
            .expect("URL PostgreSQL válida deve gerar PgConnectOptions");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgConnectOptions deve conter statement_cache_capacity: 0, obtido: {opts:?}"
        );

        let custom = cfg.with_statement_cache_capacity(32);
        let custom_opts = custom
            .connect_options("postgres://arkhe:secret@127.0.0.1:5432/arkhe")
            .expect("URL PostgreSQL válida com cache explícito deve gerar PgConnectOptions");
        assert!(
            format!("{custom_opts:?}").contains("statement_cache_capacity: 32"),
            "PgConnectOptions deve refletir statement_cache_capacity: 32, obtido: {custom_opts:?}"
        );

        let pg_cfg = PgPoolConfig::default();
        let pg_opts = pg_cfg
            .connect_options("postgres://arkhe:secret@arkhe-postgres-pooler-rw:5432/arkhe")
            .expect("PgPoolConfig deve gerar PgConnectOptions com statement_cache_capacity(0)");
        assert!(
            format!("{pg_opts:?}").contains("statement_cache_capacity: 0"),
            "PgPoolConfig deve configurar statement_cache_capacity: 0, obtido: {pg_opts:?}"
        );
    }

    struct StubCursorStore {
        cursors: HashMap<i32, i64>,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl KafkaCursorStore for StubCursorStore {
        async fn fetch_topic_cursors(&self, _topic: &str) -> Result<HashMap<i32, i64>, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.cursors.clone())
        }
    }

    struct CappedClient {
        latest: i64,
        delay: Duration,
        in_flight: Arc<std::sync::atomic::AtomicUsize>,
        peak_in_flight: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl KafkaPartitionOffsetClient for CappedClient {
        async fn latest_offset(&self) -> Result<i64, String> {
            let active = self
                .in_flight
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.peak_in_flight
                .fetch_max(active, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.latest)
        }
    }

    enum ScriptedPartitionOutcome {
        FailAfter(Duration, &'static str),
        HangUntilCancelled {
            started: Arc<tokio::sync::Notify>,
            cancelled: Arc<std::sync::atomic::AtomicBool>,
        },
    }

    struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl KafkaPartitionOffsetClient for ScriptedPartitionOutcome {
        async fn latest_offset(&self) -> Result<i64, String> {
            match self {
                Self::FailAfter(delay, msg) => {
                    tokio::time::sleep(*delay).await;
                    Err((*msg).to_string())
                }
                Self::HangUntilCancelled { started, cancelled } => {
                    let _guard = DropFlag(Arc::clone(cancelled));
                    started.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
            }
        }
    }

    #[tokio::test]
    async fn compute_kafka_offset_lag_enforces_semaphore_concurrency_cap() {
        let store = StubCursorStore {
            cursors: HashMap::from([(0, 1), (1, 2), (2, 3), (3, 4)]),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut partitions = BTreeMap::new();
        for pid in 0..8 {
            partitions.insert(
                pid,
                Arc::new(CappedClient {
                    latest: 10,
                    delay: Duration::from_millis(15),
                    in_flight: Arc::clone(&in_flight),
                    peak_in_flight: Arc::clone(&peak_in_flight),
                }),
            );
        }

        let total = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &partitions,
            Duration::from_secs(2),
            3,
        )
        .await
        .unwrap();

        // Partitions 0..4 have cursors 1..=4 -> lags 9+8+7+6 = 30.
        // Partitions 4..8 default to cursor 0 -> lags 10*4 = 40.
        assert_eq!(total, 70);
        assert_eq!(store.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let peak = peak_in_flight.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            (2..=3).contains(&peak),
            "expected bounded concurrency in 2..=3, got {peak}"
        );
    }

    #[tokio::test]
    async fn compute_kafka_offset_lag_cancels_inflight_tasks_on_error_and_timeout() {
        let store = StubCursorStore {
            cursors: HashMap::new(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        // 1. Broker error parity + sibling cancellation via JoinSet drop.
        let started = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut partitions = BTreeMap::new();
        partitions.insert(
            0,
            Arc::new(ScriptedPartitionOutcome::FailAfter(
                Duration::from_millis(15),
                "simulated broker failure",
            )),
        );
        partitions.insert(
            1,
            Arc::new(ScriptedPartitionOutcome::HangUntilCancelled {
                started: Arc::clone(&started),
                cancelled: Arc::clone(&cancelled),
            }),
        );

        let err = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &partitions,
            Duration::from_secs(5),
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "simulated broker failure");
        tokio::task::yield_now().await;
        assert!(
            cancelled.load(std::sync::atomic::Ordering::SeqCst),
            "remaining in-flight partition task must be cancelled on JoinSet drop"
        );

        // 2. Per-partition timeout parity + sibling cancellation.
        let started_t = Arc::new(tokio::sync::Notify::new());
        let cancelled_t = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut timeout_partitions = BTreeMap::new();
        timeout_partitions.insert(
            0,
            Arc::new(ScriptedPartitionOutcome::HangUntilCancelled {
                started: Arc::clone(&started_t),
                cancelled: Arc::clone(&cancelled_t),
            }),
        );
        timeout_partitions.insert(
            1,
            Arc::new(ScriptedPartitionOutcome::FailAfter(
                Duration::from_secs(5),
                "too late",
            )),
        );

        let timeout_err = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &timeout_partitions,
            Duration::from_millis(25),
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
        .unwrap_err();
        assert_eq!(timeout_err, "Kafka latest offset timed out");
        tokio::task::yield_now().await;
        assert!(
            cancelled_t.load(std::sync::atomic::Ordering::SeqCst),
            "timed-out partition task must be cancelled on JoinSet drop"
        );
    }

    #[tokio::test]
    async fn compute_kafka_offset_lag_empty_partitions_skips_cursor_query() {
        let store = StubCursorStore {
            cursors: HashMap::new(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let partitions: BTreeMap<i32, Arc<CappedClient>> = BTreeMap::new();
        let total = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &partitions,
            DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
        .unwrap();
        assert_eq!(total, 0);
        assert_eq!(store.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn outbox_worker_config_supports_lag_sample_interval_default_and_env() {
        let default_cfg = OutboxWorkerConfig::default();
        assert_eq!(default_cfg.lag_sample_interval, Duration::from_secs(5));

        let overridden = OutboxWorkerConfig::from_env_lookup(|name| match name {
            "ARKHE_OUTBOX_LAG_SAMPLE_INTERVAL_MS" => Some("1500".into()),
            "ARKHE_OUTBOX_DRAIN_TIMEOUT_MS" => Some("4000".into()),
            _ => None,
        });
        assert_eq!(overridden.lag_sample_interval, Duration::from_millis(1500));
        assert_eq!(overridden.drain_timeout, Duration::from_millis(4000));

        // Zero or invalid values fall back safely to the 5-second default.
        let invalid = OutboxWorkerConfig::from_env_lookup(|name| match name {
            "ARKHE_OUTBOX_LAG_SAMPLE_INTERVAL_MS" => Some("0".into()),
            _ => None,
        });
        assert_eq!(invalid.lag_sample_interval, Duration::from_secs(5));
    }

    #[tokio::test]
    async fn sample_partition_lags_fans_out_concurrently_with_bounded_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let mut cursors = HashMap::new();
        for p in 0..8 {
            cursors.insert(p, (p as i64) * 10);
        }
        // Partition 7 has cursor ahead of latest to verify non-negative clamping.
        cursors.insert(7, 500);

        let started = Instant::now();
        let in_flight_clone = Arc::clone(&in_flight);
        let max_seen_clone = Arc::clone(&max_seen);
        let per_partition = sample_partition_lags(0..8, &cursors, 4, move |pid| {
            let in_flight = Arc::clone(&in_flight_clone);
            let max_seen = Arc::clone(&max_seen_clone);
            async move {
                let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(80)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok((pid as i64) * 10 + (pid as i64) + 1)
            }
        })
        .await
        .expect("concurrent lag sampling should succeed");

        let elapsed = started.elapsed();
        assert_eq!(per_partition.len(), 8);
        assert!(
            max_seen.load(Ordering::SeqCst) <= 4,
            "concurrency exceeded semaphore bound: {}",
            max_seen.load(Ordering::SeqCst)
        );
        assert!(
            max_seen.load(Ordering::SeqCst) >= 2,
            "expected concurrent fan-out across partitions"
        );
        // 8 partitions at 80ms each sequentially would take >= 640ms; with concurrency=4 it takes ~160ms.
        assert!(
            elapsed < Duration::from_millis(450),
            "expected bounded concurrent speedup over sequential execution, elapsed={elapsed:?}"
        );
        assert_eq!(
            per_partition,
            vec![
                (0, 1),
                (1, 2),
                (2, 3),
                (3, 4),
                (4, 5),
                (5, 6),
                (6, 7),
                (7, 0),
            ]
        );
    }

    #[test]
    fn epoch_custody_proof_serde_roundtrip_and_legacy_compatibility() {
        let mut mmr = arkhe_wormgraph::akg_mmr::Mmr::new();
        let leaf0 = Digest32::blake3(b"AKG:TEST:EPOCH:v1\0", b"leaf-0");
        let leaf1 = Digest32::blake3(b"AKG:TEST:EPOCH:v1\0", b"leaf-1");
        mmr.append(leaf0.0);
        mmr.append(leaf1.0);
        let inclusion = mmr.generate_proof(0).expect("inclusion proof");

        let epoch = EpochCustodyProof {
            batch_checkpoint_id: "epoch-batch-001".into(),
            leaf_index: 0,
            leaf_count: 2,
            mmr_inclusion_proof: inclusion,
        };
        let encoded = serde_json::to_value(&epoch).expect("serialize epoch proof");
        let decoded: EpochCustodyProof =
            serde_json::from_value(encoded).expect("deserialize epoch proof");
        assert_eq!(decoded, epoch);

        let profile_digest = Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap());
        let binding = CheckpointBinding {
            tenant_id: "arkhe-ask".into(),
            stream_id: "citation-proofs".into(),
            leaf_count: 2,
            mmr_size: mmr.node_count() as u64,
            root: Digest32(mmr.root()),
            peaks: mmr.peaks().into_iter().map(Digest32).collect(),
            profile_digest,
            covered_up_to: leaf1,
        };
        let cp =
            SignedCheckpoint::from_binding(&binding, [0x11; 32], 1_750_000_000, "00".repeat(64));

        // Legacy JSON without `epoch_proof` must deserialize cleanly.
        let legacy_json = serde_json::json!({
            "policy_digest_hex": leaf0.to_hex(),
            "envelope_hash_hex": leaf1.to_hex(),
            "checkpoint": cp,
        });
        let legacy: AskAnchorCustodyProof =
            serde_json::from_value(legacy_json).expect("legacy custody proof deserializes");
        assert!(legacy.epoch_proof.is_none());

        // Epoch JSON with `epoch_proof` round-trips cleanly.
        let with_epoch = AskAnchorCustodyProof {
            epoch_proof: Some(epoch.clone()),
            ..legacy
        };
        let roundtrip: AskAnchorCustodyProof =
            serde_json::from_value(serde_json::to_value(&with_epoch).unwrap()).unwrap();
        assert_eq!(roundtrip.epoch_proof, Some(epoch));
    }

    #[test]
    fn advance_batch_with_proofs_matches_full_mmr_across_multiple_epochs() {
        let mut full_mmr = arkhe_wormgraph::akg_mmr::Mmr::new();
        let mut head = MmrHead::default();
        let batch_sizes = [1usize, 3, 5, 8, 7, 13];
        let mut next_leaf_id = 0u64;

        for &batch_size in &batch_sizes {
            let mut leaves = Vec::with_capacity(batch_size);
            for _ in 0..batch_size {
                let leaf =
                    Digest32::blake3(b"AKG:TEST:EPOCH-BATCH:v1\0", &next_leaf_id.to_le_bytes());
                full_mmr.append(leaf.0);
                leaves.push(leaf);
                next_leaf_id += 1;
            }

            let (snap, proofs) =
                advance_batch_with_proofs(&head, &leaves).expect("advance_batch_with_proofs");
            assert_eq!(snap.leaf_count, next_leaf_id);
            assert_eq!(snap.mmr_size, full_mmr.node_count() as u64);
            assert_eq!(snap.root, Digest32(full_mmr.root()));
            let expected_peaks: Vec<Digest32> =
                full_mmr.peaks().into_iter().map(Digest32).collect();
            assert_eq!(snap.peaks, expected_peaks);
            assert_eq!(proofs.len(), batch_size);

            for (idx, (leaf, proof)) in leaves.iter().zip(proofs.iter()).enumerate() {
                assert_eq!(proof.leaf_index, head.leaf_count + idx as u64);
                assert_eq!(proof.total_leaves, snap.leaf_count);
                verify_inclusion_proof_checked(&leaf.0, proof, &snap.root.0)
                    .expect("incremental inclusion proof must verify against epoch root");

                let mut tampered = leaf.0;
                tampered[0] ^= 0xff;
                assert!(
                    verify_inclusion_proof_checked(&tampered, proof, &snap.root.0).is_err(),
                    "tampered leaf must fail inclusion verification"
                );
            }

            head = MmrHead {
                leaf_count: snap.leaf_count,
                peaks: snap.peaks,
            };
        }
    }

    #[test]
    fn seal_batch_from_head_seals_once_and_verifies_every_event_offline() {
        use arkhe_verify_core::rfc3161::{
            build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
        };
        use arkhe_wormgraph::anchor::TimestampProof;
        use ed25519_dalek::{Signer, SigningKey};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingSigner {
            key: SigningKey,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl WerSigner for CountingSigner {
            async fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.key.sign(payload).to_bytes())
            }
            fn public_key(&self) -> [u8; 32] {
                self.key.verifying_key().to_bytes()
            }
            fn key_id(&self) -> Option<&str> {
                Some("kms/unit-epoch-batch@v1")
            }
        }

        struct CountingTsa {
            tsa_der: Vec<u8>,
            tsa_seed: [u8; 32],
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl TimestampProvider for CountingTsa {
            async fn timestamp_checkpoint(
                &self,
                checkpoint: &SignedCheckpoint,
            ) -> Result<TimestampProof, String> {
                let serial = self.calls.fetch_add(1, Ordering::SeqCst) as u64 + 1;
                let imprint = checkpoint.timestamp_imprint();
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    serial,
                    checkpoint.issued_at,
                    &self.tsa_seed,
                    std::slice::from_ref(&self.tsa_der),
                )?;
                Ok(TimestampProof::Rfc3161CmsToken {
                    tsa_id: "unit-tsa@1".into(),
                    token_der_hex: hex::encode(token_der),
                    gen_time: checkpoint.issued_at,
                    message_imprint_hex: hex::encode(imprint),
                })
            }
        }

        let now = 1_750_000_000u64;
        let root_seed = [0x11u8; 32];
        let tsa_seed = [0x22u8; 32];
        let (root_der, tsa_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &tsa_seed, now - 3_600, now + 86_400 * 365)
                .unwrap();

        let kms_calls = Arc::new(AtomicUsize::new(0));
        let tsa_calls = Arc::new(AtomicUsize::new(0));
        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"epoch-unit");

        let cfg = AskCustodyConfig {
            policy_digest,
            signer: Arc::new(CountingSigner {
                key: signing_key,
                calls: Arc::clone(&kms_calls),
            }),
            tsa_provider: Arc::new(CountingTsa {
                tsa_der,
                tsa_seed,
                calls: Arc::clone(&tsa_calls),
            }),
            trust: CheckpointTrust {
                log_id: [0x33u8; 32],
                public_key: pk,
                tenant_id: "arkhe-ask".into(),
                stream_id: "citation-proofs".into(),
                minimum_leaf_count: 1,
                maximum_leaf_count: 100_000,
                earliest_issued_at: 1,
                latest_issued_at: u64::MAX / 2,
                rotated_keys: vec![],
                witness_quorum: None,
                timestamp_trust: None,
                timestamp_authority: Some(TimestampAuthorityTrust {
                    trusted_authorities: BTreeMap::new(),
                    pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
                    max_skew_secs: 60,
                    required: true,
                    require_rfc3161_cms: true,
                }),
            },
            require_production_custody: true,
        };

        let batch1: Vec<VerifiedEvent> = (0..5)
            .map(|i| {
                VerifiedEvent::new(CitationProof {
                    tenant_id: "tenant-a".into(),
                    evidence_ids: vec![format!("e-{i}")],
                    record_digest: Digest32::blake3(b"unit-batch-1", &[i as u8]),
                })
            })
            .collect();

        let sealed1 = cfg
            .seal_batch_from_head_with_timeout(
                &batch1,
                &MmrHead::default(),
                now,
                Duration::from_secs(5),
            )
            .expect("seal batch 1");
        assert_eq!(sealed1.len(), 5);
        assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);

        let batch1_id = sealed1[0]
            .1
            .epoch_proof
            .as_ref()
            .unwrap()
            .batch_checkpoint_id
            .clone();
        for (idx, (env, proof)) in sealed1.iter().enumerate() {
            let epoch = proof.epoch_proof.as_ref().unwrap();
            assert_eq!(epoch.batch_checkpoint_id, batch1_id);
            assert_eq!(epoch.leaf_index, idx as u64);
            assert_eq!(epoch.leaf_count, 5);
            cfg.verify_replayed_anchor(env, Some(&policy_digest.to_hex()), Some(proof))
                .expect("batch 1 event must verify offline");
        }

        // Advance into a second epoch batch from batch 1's head.
        let head1 = MmrHead {
            leaf_count: sealed1[4].1.checkpoint.leaf_count,
            peaks: sealed1[4]
                .1
                .checkpoint
                .peaks
                .iter()
                .copied()
                .map(Digest32)
                .collect(),
        };
        let batch2: Vec<VerifiedEvent> = (5..9)
            .map(|i| {
                VerifiedEvent::new(CitationProof {
                    tenant_id: "tenant-b".into(),
                    evidence_ids: vec![format!("e-{i}")],
                    record_digest: Digest32::blake3(b"unit-batch-2", &[i as u8]),
                })
            })
            .collect();

        let sealed2 = cfg
            .seal_batch_from_head_with_timeout(&batch2, &head1, now + 1, Duration::from_secs(5))
            .expect("seal batch 2");
        assert_eq!(sealed2.len(), 4);
        assert_eq!(kms_calls.load(Ordering::SeqCst), 2);
        assert_eq!(tsa_calls.load(Ordering::SeqCst), 2);

        for (idx, (env, proof)) in sealed2.iter().enumerate() {
            let epoch = proof.epoch_proof.as_ref().unwrap();
            assert_eq!(epoch.leaf_index, 5 + idx as u64);
            assert_eq!(epoch.leaf_count, 9);
            cfg.verify_replayed_anchor(env, Some(&policy_digest.to_hex()), Some(proof))
                .expect("batch 2 event must verify offline");
        }

        // Tampering with an inclusion proof hash must fail replay verification.
        let (env0, mut tampered_proof) = sealed2[0].clone();
        tampered_proof
            .epoch_proof
            .as_mut()
            .unwrap()
            .mmr_inclusion_proof
            .hashes[0][0] ^= 0x01;
        assert!(
            cfg.verify_replayed_anchor(&env0, Some(&policy_digest.to_hex()), Some(&tampered_proof))
                .is_err(),
            "tampered MMR inclusion proof must be rejected on replay"
        );
    }

    #[test]
    fn outbox_worker_config_parses_max_batch_size() {
        assert_eq!(
            OutboxWorkerConfig::default().max_batch_size,
            DEFAULT_OUTBOX_MAX_BATCH_SIZE
        );
        let cfg = OutboxWorkerConfig::from_env_lookup(|name| match name {
            "ARKHE_OUTBOX_MAX_BATCH_SIZE" => Some("128".into()),
            _ => None,
        });
        assert_eq!(cfg.max_batch_size, 128);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kafka_quarantine_redacts_sensitive_headers_and_preserves_safe_headers() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            b"Bearer super-secret-jwt".to_vec(),
        );
        headers.insert("cookie".to_string(), b"session=secret-cookie".to_vec());
        headers.insert("X-Api-Key".to_string(), b"ak_live_secret_123".to_vec());
        headers.insert(
            "Proxy-Authorization".to_string(),
            b"Basic dXNlcjpwYXNz".to_vec(),
        );
        headers.insert("Set-Cookie".to_string(), b"sid=abc; HttpOnly".to_vec());
        headers.insert("traceparent".to_string(), b"00-abc-def-01".to_vec());
        headers.insert("x-binary".to_string(), vec![0xff, 0x00, 0xab]);

        let serialized = serialize_kafka_headers(&headers);
        let obj = serialized
            .as_object()
            .expect("serialized headers must be a JSON object");

        for sensitive_key in [
            "Authorization",
            "cookie",
            "X-Api-Key",
            "Proxy-Authorization",
            "Set-Cookie",
        ] {
            assert_eq!(
                obj.get(sensitive_key).and_then(|v| v.as_str()),
                Some(REDACTED_KAFKA_HEADER_VALUE),
                "sensitive header `{sensitive_key}` must be redacted before quarantine persistence"
            );
        }

        let raw_json = serialized.to_string();
        assert!(!raw_json.contains("super-secret-jwt"));
        assert!(!raw_json.contains("secret-cookie"));
        assert!(!raw_json.contains("ak_live_secret_123"));
        assert!(!raw_json.contains("dXNlcjpwYXNz"));
        assert!(!raw_json.contains("sid=abc"));

        assert_eq!(
            obj.get("traceparent").and_then(|v| v.as_str()),
            Some("00-abc-def-01")
        );
        assert_eq!(
            obj.get("x-binary").and_then(|v| v.as_str()),
            Some("hex:ff00ab")
        );
    }

    #[test]
    fn test_kafka_quarantine_retention_migration_defines_ttl_and_security_definer_purge() {
        let migration_sql =
            include_str!("../migrations/20261222000001_kafka_quarantine_retention.sql");
        assert!(
            migration_sql
                .contains("expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '30 days') NOT NULL"),
            "retention migration must add expires_at with 30-day default TTL"
        );
        assert!(
            migration_sql.contains("ask_quarantine_purge_expired("),
            "retention migration must define ask_quarantine_purge_expired(p_now TIMESTAMPTZ)"
        );
        assert!(
            migration_sql.contains("SECURITY DEFINER"),
            "ask_quarantine_purge_expired must be SECURITY DEFINER"
        );
        assert!(
            migration_sql.contains("GRANT EXECUTE ON FUNCTION %I.ask_quarantine_purge_expired(TIMESTAMPTZ) TO arkhe_ask_quarantine_worker"),
            "ask_quarantine_purge_expired must be executable exclusively by arkhe_ask_quarantine_worker"
        );
    }
}
