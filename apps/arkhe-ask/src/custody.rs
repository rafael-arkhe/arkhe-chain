//! Async batched custody receipts, supervised background batch sealer,
//! and live OpenTimestamps calendar client.
//!
//! Only 32-byte digests are ever transmitted to external RFC 3161 TSA or
//! OpenTimestamps calendar servers; raw query, answer, and chunk text remain
//! strictly local.

use crate::events::{AskCustodyConfig, ProofJournal, VerifiedEvent};
use crate::pipeline::CitationProof;
use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use arkhe_verify_core::ots::{build_ots_proof, upgrade_ots_proof, verify_ots_proof};
use arkhe_wormgraph::{
    akg_mmr::{verify_inclusion_proof, InclusionProof, Mmr},
    anchor::{CheckpointTrust, SignedCheckpoint},
    regenerate::{rebuild, CheckpointBinding, PROFILE_DIGEST_HEX},
};
use async_trait::async_trait;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Lifecycle state of an asynchronous custody receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReceiptStatus {
    Pending,
    Sealed,
    Anchored,
}

impl ReceiptStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sealed => "sealed",
            Self::Anchored => "anchored",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "pending" => Ok(Self::Pending),
            "sealed" => Ok(Self::Sealed),
            "anchored" => Ok(Self::Anchored),
            other => Err(format!("unknown custody receipt status: {other}")),
        }
    }
}

/// Complete offline-verifiable custody bundle for a sealed or anchored receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyBundle {
    pub batch_id: String,
    pub policy_digest_hex: String,
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub mmr_inclusion_steps: InclusionProof,
    pub checkpoint: SignedCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ots_proof_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ots_bitcoin_block_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ots_bitcoin_merkle_root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_witness: Option<arkhe_chain::RekorInclusionWitness>,
}

impl CustodyBundle {
    /// Verify the entire custody bundle completely offline (zero network or clock I/O):
    /// 1. `envelope.policy_digest` matches `policy_digest_hex`.
    /// 2. `checkpoint` passes KMS Ed25519 signature and RFC 3161 CMS TSA verification.
    /// 3. `envelope.record_hash` is included in `checkpoint.root` via `mmr_inclusion_steps`.
    /// 4. If an OpenTimestamps proof is attached, it verifies against `checkpoint.timestamp_imprint()`
    ///    and matches any declared Bitcoin block height / Merkle root.
    pub fn verify_offline(
        &self,
        envelope: &EvidenceEnvelope,
        trust: &CheckpointTrust,
    ) -> Result<(), String> {
        let env_policy = envelope
            .policy_digest
            .ok_or_else(|| "custody bundle envelope missing policy_digest".to_string())?;
        if env_policy.to_hex() != self.policy_digest_hex {
            return Err("custody bundle policy_digest mismatch".into());
        }
        if self.leaf_count == 0 || self.leaf_index >= self.leaf_count {
            return Err("custody bundle leaf index out of bounds".into());
        }
        if self.leaf_count as u64 != self.checkpoint.leaf_count {
            return Err("custody bundle leaf_count does not match checkpoint".into());
        }

        self.checkpoint
            .verify(&self.checkpoint.binding(), trust)
            .map_err(|e| format!("checkpoint verification failed: {}", e.0))?;

        if self.mmr_inclusion_steps.leaf_index != self.leaf_index as u64
            || self.mmr_inclusion_steps.total_leaves != self.leaf_count as u64
        {
            return Err(
                "MMR inclusion proof metadata does not match bundle leaf coordinates".into(),
            );
        }
        let included = verify_inclusion_proof(
            &envelope.record_hash.0,
            &self.mmr_inclusion_steps,
            &self.checkpoint.root,
        );
        if !included {
            return Err("envelope record_hash is not included in checkpoint MMR root".into());
        }

        if let Some(ref ots_hex) = self.ots_proof_hex {
            let ots_bytes =
                hex::decode(ots_hex).map_err(|_| "invalid ots_proof_hex encoding".to_string())?;
            let imprint = self.checkpoint.timestamp_imprint();
            let verified_ots = verify_ots_proof(&ots_bytes, &imprint)
                .map_err(|e| format!("OpenTimestamps offline verification failed: {e}"))?;
            if let Some(expected_height) = self.ots_bitcoin_block_height {
                let (actual_height, actual_root) =
                    verified_ots.first_bitcoin().ok_or_else(|| {
                        "OTS proof missing BitcoinBlockHeaderAttestation for anchored bundle"
                            .to_string()
                    })?;
                if actual_height != expected_height {
                    return Err("OTS Bitcoin block height mismatch".into());
                }
                if let Some(ref expected_root_hex) = self.ots_bitcoin_merkle_root_hex {
                    if hex::encode(actual_root) != *expected_root_hex {
                        return Err("OTS Bitcoin merkle root mismatch".into());
                    }
                }
            }
        }
        if let Some(ref witness) = self.rekor_witness {
            let digest = AskCustodyConfig::checkpoint_sha256(&self.checkpoint);
            arkhe_chain::verify_live_witness_rekor_log(&digest, witness)
                .map_err(|e| format!("Rekor witness offline verification failed: {e}"))?;
        }
        Ok(())
    }
}

/// Response returned by `GET /v1/ask/receipts/{receipt_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyReceiptResponse {
    pub receipt_id: String,
    pub tenant_id: String,
    pub status: ReceiptStatus,
    pub record_digest: Digest32,
    pub envelope: EvidenceEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<CustodyBundle>,
}

/// Result of submitting a 32-byte digest to an OpenTimestamps calendar server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtsSubmission {
    pub ots_proof: Vec<u8>,
    pub calendar_url: String,
    pub pending_commitment: Option<Vec<u8>>,
    pub bitcoin_block_height: Option<u64>,
    pub bitcoin_merkle_root: Option<[u8; 32]>,
}

/// Client interface for OpenTimestamps calendar submission and upgrade.
#[async_trait]
pub trait OtsCalendarClient: Send + Sync {
    /// Submit ONLY a 32-byte SHA-256 digest to an OTS calendar server (`POST /digest`).
    async fn submit_digest(&self, digest: &[u8; 32]) -> Result<OtsSubmission, String>;

    /// Query a calendar server (`GET /timestamp/{commitment_hex}`) for upgraded OTS ops
    /// containing a Bitcoin block header attestation. Returns `Ok(None)` if still pending.
    async fn upgrade_commitment(
        &self,
        calendar_url: &str,
        commitment: &[u8],
    ) -> Result<Option<Vec<u8>>, String>;
}

/// Default public OpenTimestamps calendar servers.
pub const DEFAULT_OTS_CALENDARS: &[&str] = &[
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
];

/// Limite padrão de concorrência para atualização de compromissos OpenTimestamps.
pub const DEFAULT_OTS_CONCURRENCY: usize = 8;

/// Tempo limite padrão por requisição de atualização OpenTimestamps.
pub const DEFAULT_OTS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(15);

/// Limite máximo de bytes aceito para respostas HTTP de calendários OpenTimestamps.
pub const MAX_OTS_RESPONSE_BYTES: usize = 256 * 1024;

/// Live HTTP client for public OpenTimestamps calendar servers.
///
/// Strictly transmits ONLY 32-byte digests (never query, answer, or chunk text).
#[derive(Clone)]
pub struct HttpOtsCalendarClient {
    client: reqwest::Client,
    calendars: Vec<String>,
    allow_loopback: bool,
}

impl HttpOtsCalendarClient {
    pub fn new(calendars: Vec<String>) -> Result<Self, String> {
        Self::new_with_policy(calendars, crate::allow_loopback_upstreams_from_env())
    }

    /// Constrói cliente OpenTimestamps validando todas as URLs e aplicando
    /// `SafeEgressResolver` + `Policy::none()`.
    pub fn new_with_policy(calendars: Vec<String>, allow_loopback: bool) -> Result<Self, String> {
        let mut cleaned = Vec::new();
        for raw in calendars {
            let trimmed = raw.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            crate::validate_outbound_url(trimmed, allow_loopback).map_err(|e| {
                format!("URL de calendário OpenTimestamps rejeitada ({trimmed}): {e}")
            })?;
            cleaned.push(trimmed.to_string());
        }
        if cleaned.is_empty() {
            return Err("at least one OpenTimestamps calendar URL is required".into());
        }
        let client = crate::build_egress_client(
            Duration::from_secs(15),
            allow_loopback,
            Some("arkhe-ask-ots/0.1"),
        )
        .map_err(|e| format!("failed to build OTS HTTP client: {e}"))?;
        Ok(Self {
            client,
            calendars: cleaned,
            allow_loopback,
        })
    }
}

#[async_trait]
impl OtsCalendarClient for HttpOtsCalendarClient {
    async fn submit_digest(&self, digest: &[u8; 32]) -> Result<OtsSubmission, String> {
        let mut last_err = String::from("no OpenTimestamps calendars configured");
        for calendar in &self.calendars {
            let url = format!("{calendar}/digest");
            let req = arkhe_telemetry::apply_w3c_trace_headers(
                self.client
                    .post(&url)
                    .header(reqwest::header::USER_AGENT, "arkhe-ask-ots/0.1")
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded",
                    )
                    .header(reqwest::header::ACCEPT, "application/vnd.opentimestamps.v1")
                    .body(digest.to_vec()),
                |builder, name| {
                    builder
                        .try_clone()
                        .and_then(|cloned| cloned.build().ok())
                        .is_some_and(|built| built.headers().contains_key(name))
                },
                |builder, name, value| builder.header(name, value),
            );
            let resp = match req.send().await {
                Ok(r) => r,
                Err(err) => {
                    last_err = format!("OTS calendar {calendar} request failed: {err}");
                    continue;
                }
            };
            if !resp.status().is_success() {
                last_err = format!("OTS calendar {calendar} returned HTTP {}", resp.status());
                continue;
            }
            let ops = match crate::custody_client::read_bounded_body(resp, MAX_OTS_RESPONSE_BYTES)
                .await
            {
                Ok(b) => b,
                Err(err) => {
                    last_err = format!("OTS calendar {calendar} body read failed: {err}");
                    continue;
                }
            };
            let ots_proof = build_ots_proof(digest, &ops);
            let verified = match verify_ots_proof(&ots_proof, digest) {
                Ok(v) => v,
                Err(err) => {
                    last_err = format!("OTS calendar {calendar} returned invalid proof: {err}");
                    continue;
                }
            };
            let (pending_uri, pending_commitment) = verified
                .first_pending()
                .map(|(u, c)| (u.to_string(), Some(c.to_vec())))
                .unwrap_or_else(|| (calendar.clone(), None));
            let (bitcoin_block_height, bitcoin_merkle_root) = verified
                .first_bitcoin()
                .map(|(h, r)| (Some(h), Some(r)))
                .unwrap_or((None, None));
            return Ok(OtsSubmission {
                ots_proof,
                calendar_url: pending_uri,
                pending_commitment,
                bitcoin_block_height,
                bitcoin_merkle_root,
            });
        }
        Err(last_err)
    }

    async fn upgrade_commitment(
        &self,
        calendar_url: &str,
        commitment: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        let base = calendar_url.trim().trim_end_matches('/');
        crate::validate_outbound_url(base, self.allow_loopback)
            .map_err(|e| format!("URL de calendário OpenTimestamps rejeitada ({base}): {e}"))?;
        let url = format!("{base}/timestamp/{}", hex::encode(commitment));
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            self.client
                .get(&url)
                .header(reqwest::header::USER_AGENT, "arkhe-ask-ots/0.1")
                .header(reqwest::header::ACCEPT, "application/vnd.opentimestamps.v1"),
            |builder, name| {
                builder
                    .try_clone()
                    .and_then(|cloned| cloned.build().ok())
                    .is_some_and(|built| built.headers().contains_key(name))
            },
            |builder, name, value| builder.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|e| format!("OTS upgrade request to {base} failed: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!(
                "OTS calendar {base} upgrade returned HTTP {}",
                resp.status()
            ));
        }
        let bytes = crate::custody_client::read_bounded_body(resp, MAX_OTS_RESPONSE_BYTES)
            .await
            .map_err(|e| format!("OTS upgrade response read failed: {e}"))?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Ok(Some(bytes))
    }
}

/// Pending receipt row read by the background batch sealer.
#[derive(Debug, Clone)]
pub struct PendingCustodyReceipt {
    pub receipt_id: String,
    pub tenant_id: String,
    pub event: VerifiedEvent,
}

/// Sealed batch record persisted in `ask_custody_batches`.
#[derive(Debug, Clone)]
pub struct CustodyBatchRecord {
    pub batch_id: String,
    pub status: ReceiptStatus,
    pub policy_digest_hex: String,
    pub leaf_count: usize,
    pub checkpoint: SignedCheckpoint,
    pub ots_proof_hex: Option<String>,
    pub ots_pending_commitment_hex: Option<String>,
    pub ots_calendar_url: Option<String>,
    pub ots_bitcoin_block_height: Option<u64>,
    pub ots_bitcoin_merkle_root_hex: Option<String>,
    pub rekor_witness: Option<arkhe_chain::RekorInclusionWitness>,
}

/// Per-receipt inclusion update committed atomically with a sealed batch.
#[derive(Debug, Clone)]
pub struct SealedReceiptUpdate {
    pub receipt_id: String,
    pub envelope: EvidenceEnvelope,
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub mmr_inclusion_steps: InclusionProof,
}

/// Sealed batch awaiting Bitcoin block attestation upgrade from an OTS calendar.
#[derive(Debug, Clone)]
pub struct PendingOtsBatch {
    pub batch_id: String,
    pub checkpoint_imprint: [u8; 32],
    pub ots_proof_hex: String,
    pub ots_pending_commitment_hex: String,
    pub ots_calendar_url: String,
}

/// Summary returned after sealing a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBatchSummary {
    pub batch_id: String,
    pub receipt_count: usize,
    pub status: ReceiptStatus,
}

/// Durable storage contract for custody receipts and sealed batches.
#[async_trait]
pub trait CustodyReceiptStore: Send + Sync {
    async fn get_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<CustodyReceiptResponse>, String>;

    async fn list_pending_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<PendingCustodyReceipt>, String>;

    async fn commit_sealed_batch(
        &self,
        batch: &CustodyBatchRecord,
        updates: &[SealedReceiptUpdate],
    ) -> Result<(), String>;

    /// Marca um lote de recibos pendentes como selados em uma única operação em conjunto.
    async fn mark_events_sealed_batch(
        &self,
        batch_id: &str,
        status: ReceiptStatus,
        updates: &[SealedReceiptUpdate],
    ) -> Result<u64, String>;

    async fn list_pending_ots_batches(&self, limit: usize) -> Result<Vec<PendingOtsBatch>, String>;

    async fn mark_batch_anchored(
        &self,
        batch_id: &str,
        ots_proof_hex: &str,
        block_height: u64,
        merkle_root_hex: &str,
    ) -> Result<(), String>;
}

/// Configuration for the supervised background batch sealer and OTS upgrader.
#[derive(Debug, Clone)]
pub struct BatchSealerConfig {
    pub batch_interval: Duration,
    pub batch_max_size: usize,
    pub ots_upgrade_interval: Duration,
    pub ots_concurrency: usize,
    pub ots_upgrade_timeout: Duration,
    pub ots_calendars: Vec<String>,
}

impl Default for BatchSealerConfig {
    fn default() -> Self {
        Self {
            batch_interval: Duration::from_secs(5),
            batch_max_size: 64,
            ots_upgrade_interval: Duration::from_secs(60),
            ots_concurrency: DEFAULT_OTS_CONCURRENCY,
            ots_upgrade_timeout: DEFAULT_OTS_UPGRADE_TIMEOUT,
            ots_calendars: DEFAULT_OTS_CALENDARS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl BatchSealerConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(ms) = std::env::var("ARKHE_ASK_BATCH_INTERVAL_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.batch_interval = Duration::from_millis(parsed);
                }
            }
        }
        if let Ok(max_sz) = std::env::var("ARKHE_ASK_BATCH_MAX_SIZE") {
            if let Ok(parsed) = max_sz.trim().parse::<usize>() {
                if parsed > 0 {
                    cfg.batch_max_size = parsed;
                }
            }
        }
        if let Ok(ms) = std::env::var("ARKHE_ASK_OTS_UPGRADE_INTERVAL_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.ots_upgrade_interval = Duration::from_millis(parsed);
                }
            }
        }
        if let Ok(concurrency) = std::env::var("ARKHE_ASK_OTS_CONCURRENCY") {
            if let Ok(parsed) = concurrency.trim().parse::<usize>() {
                if parsed > 0 {
                    cfg.ots_concurrency = parsed;
                }
            }
        }
        if let Ok(ms) = std::env::var("ARKHE_ASK_OTS_UPGRADE_TIMEOUT_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.ots_upgrade_timeout = Duration::from_millis(parsed);
                }
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_ASK_OTS_CALENDARS") {
            let parsed: Vec<String> = raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !parsed.is_empty() {
                cfg.ots_calendars = parsed;
            }
        }
        cfg
    }
}

/// Service contract for sealing pending custody receipts into local MMR checkpoints.
#[async_trait]
pub trait BatchSealerService: Send + Sync {
    async fn seal_pending_batches(
        &self,
        now_unix: u64,
    ) -> Result<Option<SealedBatchSummary>, String>;
}

/// Service contract for polling OpenTimestamps calendars and upgrading pending OTS proofs.
#[async_trait]
pub trait OtsProofUpgraderService: Send + Sync {
    async fn upgrade_pending_ots_proofs(&self) -> Result<usize, String>;
}

/// Dedicated background service that polls OpenTimestamps calendars and upgrades
/// pending sealed batches with Bitcoin block header attestations.
pub struct OtsProofUpgrader {
    store: Arc<dyn CustodyReceiptStore>,
    ots_client: Option<Arc<dyn OtsCalendarClient>>,
    ots_concurrency: usize,
    ots_upgrade_timeout: Duration,
}

impl OtsProofUpgrader {
    pub fn new(
        store: Arc<dyn CustodyReceiptStore>,
        ots_client: Option<Arc<dyn OtsCalendarClient>>,
    ) -> Self {
        Self {
            store,
            ots_client,
            ots_concurrency: DEFAULT_OTS_CONCURRENCY,
            ots_upgrade_timeout: DEFAULT_OTS_UPGRADE_TIMEOUT,
        }
    }

    /// Define o limite máximo de consultas OTS simultâneas durante a atualização de lotes.
    pub fn with_ots_concurrency(mut self, concurrency: usize) -> Self {
        self.ots_concurrency = concurrency.max(1);
        self
    }

    /// Define o tempo limite por requisição de atualização a um calendário OTS.
    pub fn with_ots_upgrade_timeout(mut self, timeout: Duration) -> Self {
        self.ots_upgrade_timeout = timeout;
        self
    }

    /// Poll pending sealed batches in parallel with bounded concurrency and per-request
    /// timeouts, upgrading OpenTimestamps proofs with Bitcoin block header attestations
    /// once confirmed by the calendar server.
    ///
    /// Per-batch errors and timeouts are logged and skipped so a single slow, failing,
    /// or unreachable calendar does not stall or abort upgrades for sibling batches.
    pub async fn upgrade_pending_ots_proofs(&self) -> Result<usize, String> {
        let Some(ref ots) = self.ots_client else {
            return Ok(0);
        };
        let batches = self.store.list_pending_ots_batches(32).await?;
        if batches.is_empty() {
            return Ok(0);
        }
        let concurrency = self.ots_concurrency.max(1);
        let request_timeout = self.ots_upgrade_timeout;
        let store = Arc::clone(&self.store);
        let ots = Arc::clone(ots);

        let upgraded_count = stream::iter(batches)
            .map(|batch| {
                let store = Arc::clone(&store);
                let ots = Arc::clone(&ots);
                async move {
                    let commitment = match hex::decode(&batch.ots_pending_commitment_hex) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            tracing::warn!(
                                worker = "custody_ots_upgrader",
                                batch_id = %batch.batch_id,
                                calendar_url = %batch.ots_calendar_url,
                                "ots_pending_commitment_hex armazenado inválido; ignorando lote"
                            );
                            return false;
                        }
                    };
                    let upgrade_res = match tokio::time::timeout(
                        request_timeout,
                        ots.upgrade_commitment(&batch.ots_calendar_url, &commitment),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => {
                            tracing::warn!(
                                worker = "custody_ots_upgrader",
                                batch_id = %batch.batch_id,
                                calendar_url = %batch.ots_calendar_url,
                                timeout_ms = request_timeout.as_millis() as u64,
                                "timeout na atualização OpenTimestamps do lote; lotes irmãos preservados"
                            );
                            return false;
                        }
                    };
                    let upgraded_ops = match upgrade_res {
                        Ok(Some(ops)) => ops,
                        Ok(None) => return false,
                        Err(err) => {
                            tracing::warn!(
                                worker = "custody_ots_upgrader",
                                batch_id = %batch.batch_id,
                                calendar_url = %batch.ots_calendar_url,
                                error = %err,
                                "falha na atualização OpenTimestamps do lote; lotes irmãos preservados"
                            );
                            return false;
                        }
                    };
                    let existing_ots = match hex::decode(&batch.ots_proof_hex) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            tracing::warn!(
                                worker = "custody_ots_upgrader",
                                batch_id = %batch.batch_id,
                                calendar_url = %batch.ots_calendar_url,
                                "ots_proof_hex armazenado inválido; ignorando lote"
                            );
                            return false;
                        }
                    };
                    let upgraded_ots =
                        match upgrade_ots_proof(&existing_ots, &commitment, &upgraded_ops) {
                            Ok(proof) => proof,
                            Err(err) => {
                                tracing::warn!(
                                    worker = "custody_ots_upgrader",
                                    batch_id = %batch.batch_id,
                                    calendar_url = %batch.ots_calendar_url,
                                    error = %err,
                                    "falha ao compor prova OpenTimestamps atualizada"
                                );
                                return false;
                            }
                        };
                    let verified = match verify_ots_proof(&upgraded_ots, &batch.checkpoint_imprint)
                    {
                        Ok(v) => v,
                        Err(err) => {
                            tracing::warn!(
                                worker = "custody_ots_upgrader",
                                batch_id = %batch.batch_id,
                                calendar_url = %batch.ots_calendar_url,
                                error = %err,
                                "prova OpenTimestamps atualizada falhou na verificação offline"
                            );
                            return false;
                        }
                    };
                    let Some((height, merkle_root)) = verified.first_bitcoin() else {
                        return false;
                    };
                    if let Err(err) = store
                        .mark_batch_anchored(
                            &batch.batch_id,
                            &hex::encode(&upgraded_ots),
                            height,
                            &hex::encode(merkle_root),
                        )
                        .await
                    {
                        tracing::warn!(
                            worker = "custody_ots_upgrader",
                            batch_id = %batch.batch_id,
                            error = %err,
                            "falha ao persistir lote ancorado após atualização OpenTimestamps"
                        );
                        return false;
                    }
                    true
                }
            })
            .buffer_unordered(concurrency)
            .fold(0usize, |acc, upgraded| async move {
                acc + usize::from(upgraded)
            })
            .await;

        Ok(upgraded_count)
    }
}

#[async_trait]
impl OtsProofUpgraderService for OtsProofUpgrader {
    async fn upgrade_pending_ots_proofs(&self) -> Result<usize, String> {
        OtsProofUpgrader::upgrade_pending_ots_proofs(self).await
    }
}

/// Background sealer that groups pending retrieval proofs into a single MMR checkpoint,
/// signs it through KMS, obtains one RFC 3161 CMS token per batch, and submits the 32-byte
/// imprint to OpenTimestamps calendars.
pub struct BatchSealer {
    store: Arc<dyn CustodyReceiptStore>,
    custody: Arc<AskCustodyConfig>,
    ots_client: Option<Arc<dyn OtsCalendarClient>>,
    rekor_submitter: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
    batch_max_size: usize,
    ots_concurrency: usize,
    ots_upgrade_timeout: Duration,
}

impl BatchSealer {
    pub fn new(
        store: Arc<dyn CustodyReceiptStore>,
        custody: Arc<AskCustodyConfig>,
        ots_client: Option<Arc<dyn OtsCalendarClient>>,
        batch_max_size: usize,
    ) -> Self {
        Self {
            store,
            custody,
            ots_client,
            rekor_submitter: None,
            batch_max_size: batch_max_size.max(1),
            ots_concurrency: DEFAULT_OTS_CONCURRENCY,
            ots_upgrade_timeout: DEFAULT_OTS_UPGRADE_TIMEOUT,
        }
    }

    pub fn with_rekor_submitter(mut self, rekor: Arc<dyn arkhe_chain::RekorSubmitter>) -> Self {
        self.rekor_submitter = Some(rekor);
        self
    }

    /// Define o limite máximo de consultas OTS simultâneas durante a atualização de lotes.
    pub fn with_ots_concurrency(mut self, concurrency: usize) -> Self {
        self.ots_concurrency = concurrency.max(1);
        self
    }

    /// Define o tempo limite por requisição de atualização a um calendário OTS.
    pub fn with_ots_upgrade_timeout(mut self, timeout: Duration) -> Self {
        self.ots_upgrade_timeout = timeout;
        self
    }

    /// Build a decoupled [`OtsProofUpgrader`] sharing this sealer's store, OTS client,
    /// concurrency limit, and per-request timeout.
    pub fn ots_upgrader(&self) -> OtsProofUpgrader {
        OtsProofUpgrader::new(Arc::clone(&self.store), self.ots_client.clone())
            .with_ots_concurrency(self.ots_concurrency)
            .with_ots_upgrade_timeout(self.ots_upgrade_timeout)
    }

    /// Seal up to `batch_max_size` pending receipts into a single KMS-signed,
    /// RFC 3161-timestamped, OpenTimestamps-submitted MMR checkpoint batch.
    pub async fn seal_pending_batch(
        &self,
        now_unix: u64,
    ) -> Result<Option<SealedBatchSummary>, String> {
        let pending = self
            .store
            .list_pending_receipts(self.batch_max_size)
            .await?;
        if pending.is_empty() {
            return Ok(None);
        }

        let mut envelopes = Vec::with_capacity(pending.len());
        let mut record_hashes = Vec::with_capacity(pending.len());
        let mut akg_mmr = Mmr::new();
        for item in &pending {
            let env = item
                .event
                .envelope_with_policy(Some(self.custody.policy_digest))?;
            record_hashes.push(env.record_hash);
            akg_mmr.append(env.record_hash.0);
            envelopes.push(env);
        }

        let mmr =
            rebuild(&record_hashes).map_err(|e| format!("batch MMR rebuild failed: {e:?}"))?;
        let profile_digest = Digest32(
            hex::decode(PROFILE_DIGEST_HEX)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "invalid MMR profile digest length".to_string())?,
        );
        let covered_up_to = *record_hashes.last().expect("non-empty batch");
        let binding = CheckpointBinding {
            tenant_id: self.custody.trust.tenant_id.clone(),
            stream_id: self.custody.trust.stream_id.clone(),
            leaf_count: mmr.leaf_count,
            mmr_size: mmr.mmr_size,
            root: mmr.root,
            peaks: mmr.peaks,
            profile_digest,
            covered_up_to,
        };

        let mut cp = SignedCheckpoint::from_binding(
            &binding,
            self.custody.trust.log_id,
            now_unix,
            String::new(),
        );
        cp.key_id = self.custody.signer.key_id().map(ToOwned::to_owned);
        cp.signature_hex = hex::encode(self.custody.signer.sign(&cp.signing_bytes()).await?);
        let ts_proof = self.custody.tsa_provider.timestamp_checkpoint(&cp).await?;
        cp.timestamp_proof = Some(ts_proof);
        cp.verify(&cp.binding(), &self.custody.trust)
            .map_err(|e| format!("batch checkpoint failed offline verification: {}", e.0))?;
        let checkpoint = cp;

        if akg_mmr.root() != checkpoint.root {
            return Err("batch MMR root mismatch between rebuild and inclusion builder".into());
        }
        let leaf_count = record_hashes.len();
        let mut updates = Vec::with_capacity(pending.len());
        for (idx, (item, env)) in pending.into_iter().zip(envelopes).enumerate() {
            let steps = akg_mmr
                .generate_proof(idx)
                .map_err(|e| format!("MMR inclusion proof build failed: {e:?}"))?;
            updates.push(SealedReceiptUpdate {
                receipt_id: item.receipt_id,
                envelope: env,
                leaf_index: idx,
                leaf_count,
                mmr_inclusion_steps: steps,
            });
        }

        // Submit ONLY the 32-byte SHA-256 checkpoint imprint to OpenTimestamps calendars.
        let mut status = ReceiptStatus::Sealed;
        let mut ots_proof_hex = None;
        let mut ots_pending_commitment_hex = None;
        let mut ots_calendar_url = None;
        let mut ots_bitcoin_block_height = None;
        let mut ots_bitcoin_merkle_root_hex = None;

        if let Some(ref ots) = self.ots_client {
            let imprint = checkpoint.timestamp_imprint();
            let sub = ots.submit_digest(&imprint).await?;
            ots_proof_hex = Some(hex::encode(&sub.ots_proof));
            ots_calendar_url = Some(sub.calendar_url);
            if let Some(pending_comm) = sub.pending_commitment {
                ots_pending_commitment_hex = Some(hex::encode(pending_comm));
            }
            if let (Some(height), Some(merkle_root)) =
                (sub.bitcoin_block_height, sub.bitcoin_merkle_root)
            {
                status = ReceiptStatus::Anchored;
                ots_bitcoin_block_height = Some(height);
                ots_bitcoin_merkle_root_hex = Some(hex::encode(merkle_root));
                ots_pending_commitment_hex = None;
            }
        }

        let mut rekor_witness = None;
        if let Some(ref rekor) = self.rekor_submitter {
            let digest = AskCustodyConfig::checkpoint_sha256(&checkpoint);
            let witness = rekor
                .submit_digest(&digest)
                .await
                .map_err(|e| format!("Rekor batch checkpoint submission failed: {e}"))?;
            rekor_witness = Some(witness);
        }

        let batch_id = uuid::Uuid::now_v7().to_string();
        let batch = CustodyBatchRecord {
            batch_id: batch_id.clone(),
            status,
            policy_digest_hex: self.custody.policy_digest.to_hex(),
            leaf_count,
            checkpoint,
            ots_proof_hex,
            ots_pending_commitment_hex,
            ots_calendar_url,
            ots_bitcoin_block_height,
            ots_bitcoin_merkle_root_hex,
            rekor_witness,
        };
        self.store.commit_sealed_batch(&batch, &updates).await?;

        Ok(Some(SealedBatchSummary {
            batch_id,
            receipt_count: updates.len(),
            status,
        }))
    }

    /// Consulta lotes selados pendentes em paralelo com concorrência limitada e timeout
    /// por requisição para atualizar provas OpenTimestamps com atestações de blocos Bitcoin.
    /// Falhas ou timeouts em um calendário são isolados e registrados sem travar lotes irmãos.
    pub async fn upgrade_pending_ots_once(&self) -> Result<usize, String> {
        self.ots_upgrader().upgrade_pending_ots_proofs().await
    }
}

#[async_trait]
impl BatchSealerService for BatchSealer {
    async fn seal_pending_batches(
        &self,
        now_unix: u64,
    ) -> Result<Option<SealedBatchSummary>, String> {
        self.seal_pending_batch(now_unix).await
    }
}

/// Run the background local batch sealer loop under [`arkhe_supervisor`].
///
/// OpenTimestamps upgrade polling is intentionally decoupled into
/// [`run_ots_upgrader_worker`] so external calendar latency or timeouts never
/// stall local batch sealing.
pub async fn run_batch_sealer_worker<S: BatchSealerService + ?Sized>(
    sealer: Arc<S>,
    config: BatchSealerConfig,
    backoff: arkhe_supervisor::BackoffPolicy,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let mut backoff_state = backoff.state();

    while !shutdown.is_cancelled() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1);
        match sealer.seal_pending_batches(now_unix).await {
            Ok(Some(summary)) => {
                backoff_state.reset();
                tracing::info!(
                    worker = "custody_batch_sealer",
                    batch_id = %summary.batch_id,
                    receipt_count = summary.receipt_count,
                    status = summary.status.as_str(),
                    "sealed custody batch checkpoint"
                );
            }
            Ok(None) => {
                backoff_state.reset();
            }
            Err(err) => {
                let delay = backoff_state.next_delay();
                tracing::warn!(
                    worker = "custody_batch_sealer",
                    attempt = backoff_state.attempts(),
                    backoff_ms = delay.as_millis() as u64,
                    error = %err,
                    "custody batch seal failed; retrying with backoff"
                );
                if backoff.sleep_or_shutdown(delay, &shutdown).await {
                    break;
                }
                continue;
            }
        }

        if backoff
            .sleep_or_shutdown(config.batch_interval, &shutdown)
            .await
        {
            break;
        }
    }

    tracing::info!(
        worker = "custody_batch_sealer",
        "custody batch sealer drained cleanly"
    );
}

/// Run the background OpenTimestamps proof upgrader loop as an independent
/// supervised task with its own interval and cancellation token.
pub async fn run_ots_upgrader_worker<U: OtsProofUpgraderService + ?Sized>(
    upgrader: Arc<U>,
    interval: Duration,
    backoff: arkhe_supervisor::BackoffPolicy,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let mut backoff_state = backoff.state();

    while !shutdown.is_cancelled() {
        let upgrade_res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            res = upgrader.upgrade_pending_ots_proofs() => res,
        };

        match upgrade_res {
            Ok(upgraded) => {
                backoff_state.reset();
                if upgraded > 0 {
                    tracing::info!(
                        worker = "custody_ots_upgrader",
                        upgraded_batches = upgraded,
                        "upgraded OpenTimestamps proofs with Bitcoin block attestations"
                    );
                }
            }
            Err(err) => {
                let delay = backoff_state.next_delay();
                tracing::warn!(
                    worker = "custody_ots_upgrader",
                    attempt = backoff_state.attempts(),
                    backoff_ms = delay.as_millis() as u64,
                    error = %err,
                    "OpenTimestamps upgrade poll failed; retrying with backoff"
                );
                if backoff.sleep_or_shutdown(delay, &shutdown).await {
                    break;
                }
                continue;
            }
        }

        if backoff.sleep_or_shutdown(interval, &shutdown).await {
            break;
        }
    }

    tracing::info!(
        worker = "custody_ots_upgrader",
        "OpenTimestamps proof upgrader drained cleanly"
    );
}

#[derive(Default)]
struct InMemoryCustodyState {
    receipts: BTreeMap<String, InMemoryReceiptRow>,
    order: Vec<String>,
    batches: BTreeMap<String, CustodyBatchRecord>,
}

struct InMemoryReceiptRow {
    receipt_id: String,
    tenant_id: String,
    status: ReceiptStatus,
    event: VerifiedEvent,
    envelope: EvidenceEnvelope,
    batch_id: Option<String>,
    leaf_index: Option<usize>,
    leaf_count: Option<usize>,
    mmr_inclusion_steps: Option<InclusionProof>,
}

/// In-memory [`ProofJournal`] + [`CustodyReceiptStore`] for deterministic tests
/// and single-process development without PostgreSQL.
pub struct InMemoryCustodyStore {
    policy_digest: Option<Digest32>,
    state: RwLock<InMemoryCustodyState>,
}

impl InMemoryCustodyStore {
    pub fn new(policy_digest: Option<Digest32>) -> Self {
        Self {
            policy_digest,
            state: RwLock::new(InMemoryCustodyState::default()),
        }
    }
}

#[async_trait]
impl ProofJournal for InMemoryCustodyStore {
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        let event = VerifiedEvent::deterministic(proof.clone());
        let envelope = event.envelope_with_policy(self.policy_digest)?;
        let receipt_id = event.event_id.clone();
        let mut guard = self
            .state
            .write()
            .map_err(|_| "custody store lock poisoned".to_string())?;
        if let Some(existing) = guard.receipts.get(&receipt_id) {
            if existing.event != event {
                return Err("receipt id bound to different payload".into());
            }
            return Ok(receipt_id);
        }
        guard.order.push(receipt_id.clone());
        guard.receipts.insert(
            receipt_id.clone(),
            InMemoryReceiptRow {
                receipt_id: receipt_id.clone(),
                tenant_id: proof.tenant_id.clone(),
                status: ReceiptStatus::Pending,
                event,
                envelope,
                batch_id: None,
                leaf_index: None,
                leaf_count: None,
                mmr_inclusion_steps: None,
            },
        );
        Ok(receipt_id)
    }
}

#[async_trait]
impl CustodyReceiptStore for InMemoryCustodyStore {
    async fn get_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<CustodyReceiptResponse>, String> {
        let guard = self
            .state
            .read()
            .map_err(|_| "custody store lock poisoned".to_string())?;
        let Some(row) = guard.receipts.get(receipt_id) else {
            return Ok(None);
        };
        if row.tenant_id != tenant_id {
            return Ok(None);
        }
        let bundle = match (
            &row.batch_id,
            row.leaf_index,
            row.leaf_count,
            &row.mmr_inclusion_steps,
        ) {
            (Some(batch_id), Some(leaf_index), Some(leaf_count), Some(steps)) => {
                guard.batches.get(batch_id).map(|b| CustodyBundle {
                    batch_id: b.batch_id.clone(),
                    policy_digest_hex: b.policy_digest_hex.clone(),
                    leaf_index,
                    leaf_count,
                    mmr_inclusion_steps: steps.clone(),
                    checkpoint: b.checkpoint.clone(),
                    ots_proof_hex: b.ots_proof_hex.clone(),
                    ots_bitcoin_block_height: b.ots_bitcoin_block_height,
                    ots_bitcoin_merkle_root_hex: b.ots_bitcoin_merkle_root_hex.clone(),
                    rekor_witness: b.rekor_witness.clone(),
                })
            }
            _ => None,
        };
        Ok(Some(CustodyReceiptResponse {
            receipt_id: row.receipt_id.clone(),
            tenant_id: row.tenant_id.clone(),
            status: row.status,
            record_digest: row.event.proof.record_digest,
            envelope: row.envelope.clone(),
            bundle,
        }))
    }

    async fn list_pending_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<PendingCustodyReceipt>, String> {
        let guard = self
            .state
            .read()
            .map_err(|_| "custody store lock poisoned".to_string())?;
        let mut out = Vec::new();
        for id in &guard.order {
            if out.len() >= limit {
                break;
            }
            if let Some(row) = guard.receipts.get(id) {
                if row.status == ReceiptStatus::Pending {
                    out.push(PendingCustodyReceipt {
                        receipt_id: row.receipt_id.clone(),
                        tenant_id: row.tenant_id.clone(),
                        event: row.event.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn commit_sealed_batch(
        &self,
        batch: &CustodyBatchRecord,
        updates: &[SealedReceiptUpdate],
    ) -> Result<(), String> {
        {
            let mut guard = self
                .state
                .write()
                .map_err(|_| "custody store lock poisoned".to_string())?;
            guard.batches.insert(batch.batch_id.clone(), batch.clone());
        }
        self.mark_events_sealed_batch(&batch.batch_id, batch.status, updates)
            .await?;
        Ok(())
    }

    async fn mark_events_sealed_batch(
        &self,
        batch_id: &str,
        status: ReceiptStatus,
        updates: &[SealedReceiptUpdate],
    ) -> Result<u64, String> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| "custody store lock poisoned".to_string())?;
        let mut updated = 0u64;
        for upd in updates {
            if let Some(row) = guard.receipts.get_mut(&upd.receipt_id) {
                if row.status == ReceiptStatus::Pending {
                    row.status = status;
                    row.envelope = upd.envelope.clone();
                    row.batch_id = Some(batch_id.to_string());
                    row.leaf_index = Some(upd.leaf_index);
                    row.leaf_count = Some(upd.leaf_count);
                    row.mmr_inclusion_steps = Some(upd.mmr_inclusion_steps.clone());
                    updated += 1;
                }
            }
        }
        Ok(updated)
    }

    async fn list_pending_ots_batches(&self, limit: usize) -> Result<Vec<PendingOtsBatch>, String> {
        let guard = self
            .state
            .read()
            .map_err(|_| "custody store lock poisoned".to_string())?;
        let mut out = Vec::new();
        for b in guard.batches.values() {
            if out.len() >= limit {
                break;
            }
            if b.status == ReceiptStatus::Sealed {
                if let (Some(ots_hex), Some(comm_hex), Some(cal_url)) = (
                    &b.ots_proof_hex,
                    &b.ots_pending_commitment_hex,
                    &b.ots_calendar_url,
                ) {
                    out.push(PendingOtsBatch {
                        batch_id: b.batch_id.clone(),
                        checkpoint_imprint: b.checkpoint.timestamp_imprint(),
                        ots_proof_hex: ots_hex.clone(),
                        ots_pending_commitment_hex: comm_hex.clone(),
                        ots_calendar_url: cal_url.clone(),
                    });
                }
            }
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
        let mut guard = self
            .state
            .write()
            .map_err(|_| "custody store lock poisoned".to_string())?;
        if let Some(batch) = guard.batches.get_mut(batch_id) {
            batch.status = ReceiptStatus::Anchored;
            batch.ots_proof_hex = Some(ots_proof_hex.to_string());
            batch.ots_pending_commitment_hex = None;
            batch.ots_bitcoin_block_height = Some(block_height);
            batch.ots_bitcoin_merkle_root_hex = Some(merkle_root_hex.to_string());
        }
        for row in guard.receipts.values_mut() {
            if row.batch_id.as_deref() == Some(batch_id) {
                row.status = ReceiptStatus::Anchored;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pending_calendar_ops(calendar_uri: &str) -> Vec<u8> {
        let uri_bytes = calendar_uri.as_bytes();
        let mut payload = Vec::with_capacity(uri_bytes.len() + 2);
        payload.push(uri_bytes.len() as u8);
        payload.extend_from_slice(uri_bytes);

        let mut ops = Vec::with_capacity(1 + 8 + 1 + payload.len());
        ops.push(0x00); // OP_ATTESTATION
        ops.extend_from_slice(&[0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e]);
        ops.push(payload.len() as u8);
        ops.extend_from_slice(&payload);
        ops
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_ots_calendar_client_propagates_w3c_trace_headers() {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tracing::Instrument;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-ask-ots-test", "info").await;
            })
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock OTS calendar");
        let addr = listener.local_addr().unwrap();
        let calendar_url = format!("http://{addr}");
        let calendar_ops = sample_pending_calendar_ops(&calendar_url);
        type CapturedRequests = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

        let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                let head = text.split("\r\n\r\n").next().unwrap_or("");
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                captured_clone
                    .lock()
                    .unwrap()
                    .push((request_line.clone(), headers));

                let body: &[u8] = if request_line.starts_with("POST /digest ") {
                    &calendar_ops
                } else {
                    b"upgraded-ots-bytes"
                };
                let resp_head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp_head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            }
        });

        let client = HttpOtsCalendarClient::new_with_policy(vec![calendar_url.clone()], true)
            .expect("construir HttpOtsCalendarClient");
        let expected_trace_id = "0123456789abcdef0123456789abcdef";
        let expected_tracestate = "arkhe=ots-calendar";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("arkhe_ask.ots.calendar");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let (submission, upgraded) = async {
            let sub = client
                .submit_digest(&[0x42; 32])
                .await
                .expect("submit_digest deve suceder");
            let upg = client
                .upgrade_commitment(&calendar_url, &[0x99; 16])
                .await
                .expect("upgrade_commitment deve suceder");
            (sub, upg)
        }
        .instrument(span)
        .await;

        assert_eq!(submission.calendar_url, calendar_url);
        assert_eq!(upgraded.as_deref(), Some(b"upgraded-ots-bytes".as_slice()));
        server.await.unwrap();

        let recorded = captured.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "esperadas 2 requisições OTS (submit + upgrade)"
        );
        for (req_line, headers) in recorded.iter() {
            let tp = headers.get("traceparent").cloned().unwrap_or_default();
            assert!(
                tp.starts_with(&format!("00-{expected_trace_id}-")),
                "HttpOtsCalendarClient ({req_line}) deve propagar traceparent W3C, obtido: {tp:?}"
            );
            assert_eq!(
                headers.get("tracestate").map(String::as_str),
                Some(expected_tracestate),
                "HttpOtsCalendarClient ({req_line}) deve propagar tracestate W3C"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_ots_calendar_client_rejects_oversized_response_fail_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (label, use_content_length) in [("content-length", true), ("chunked-stream", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock OTS calendar oversized");
            let addr = listener.local_addr().unwrap();
            let calendar_url = format!("http://{addr}");

            let server = tokio::spawn(async move {
                let oversized = vec![b'x'; MAX_OTS_RESPONSE_BYTES + 1];
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => raw.extend_from_slice(&buf[..n]),
                        }
                    }

                    if use_content_length {
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            oversized.len()
                        );
                        if stream.write_all(resp_head.as_bytes()).await.is_ok() {
                            let _ = stream.write_all(&oversized).await;
                        }
                    } else {
                        let resp_head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        if stream.write_all(resp_head.as_bytes()).await.is_ok() {
                            for chunk in oversized.chunks(32 * 1024) {
                                let header = format!("{:x}\r\n", chunk.len());
                                if stream.write_all(header.as_bytes()).await.is_err()
                                    || stream.write_all(chunk).await.is_err()
                                    || stream.write_all(b"\r\n").await.is_err()
                                {
                                    break;
                                }
                            }
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                        }
                    }
                }
            });

            let client = HttpOtsCalendarClient::new_with_policy(vec![calendar_url.clone()], true)
                .expect("construir HttpOtsCalendarClient");

            let submit_err = client
                .submit_digest(&[0x42; 32])
                .await
                .expect_err("submit_digest deve rejeitar resposta acima de MAX_OTS_RESPONSE_BYTES");
            assert!(
                submit_err.contains("exceeds maximum allowed size"),
                "submit_digest ({label}) deve falhar por excesso de tamanho, obtido: {submit_err}"
            );

            let upgrade_err = client
                .upgrade_commitment(&calendar_url, &[0x99; 16])
                .await
                .expect_err(
                    "upgrade_commitment deve rejeitar resposta acima de MAX_OTS_RESPONSE_BYTES",
                );
            assert!(
                upgrade_err.contains("exceeds maximum allowed size"),
                "upgrade_commitment ({label}) deve falhar por excesso de tamanho, obtido: {upgrade_err}"
            );

            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn seal_pending_batch_generates_uuidv7_batch_id() {
        use arkhe_runtime::portable_wer::{TimestampProvider, WerSigner};
        use arkhe_verify_core::rfc3161::{
            build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
        };
        use arkhe_wormgraph::anchor::{CheckpointTrust, TimestampAuthorityTrust, TimestampProof};
        use ed25519_dalek::{Signer as _, SigningKey};
        use std::collections::BTreeMap;
        use uuid::{Uuid, Variant, Version};

        struct StubSigner(SigningKey);
        #[async_trait]
        impl WerSigner for StubSigner {
            fn key_id(&self) -> Option<&str> {
                Some("kms/test-uuidv7@v1")
            }
            fn public_key(&self) -> [u8; 32] {
                self.0.verifying_key().to_bytes()
            }
            async fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
                Ok(self.0.sign(message).to_bytes())
            }
        }

        struct StubTsa {
            tsa_der: Vec<u8>,
            tsa_seed: [u8; 32],
        }
        #[async_trait]
        impl TimestampProvider for StubTsa {
            async fn timestamp_checkpoint(
                &self,
                checkpoint: &SignedCheckpoint,
            ) -> Result<TimestampProof, String> {
                let imprint = checkpoint.timestamp_imprint();
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    1,
                    checkpoint.issued_at,
                    &self.tsa_seed,
                    std::slice::from_ref(&self.tsa_der),
                )?;
                Ok(TimestampProof::Rfc3161CmsToken {
                    tsa_id: "stub-tsa@1".into(),
                    token_der_hex: hex::encode(token_der),
                    gen_time: checkpoint.issued_at,
                    message_imprint_hex: hex::encode(imprint),
                })
            }
        }

        let now_secs = 1_770_000_000u64;
        let root_seed = [0x51u8; 32];
        let tsa_seed = [0x62u8; 32];
        let (root_der, tsa_der) = build_p256_tsa_chain_from_seeds(
            &root_seed,
            &tsa_seed,
            now_secs.saturating_sub(3_600),
            now_secs.saturating_add(86_400),
        )
        .expect("cadeia TSA P-256 de teste");

        let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"uuidv7-batch");
        let log_id = Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0;
        let trust = CheckpointTrust {
            log_id,
            public_key: pk,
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
                pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
                max_skew_secs: 300,
                required: true,
                require_rfc3161_cms: true,
            }),
        };
        let cfg = Arc::new(AskCustodyConfig {
            policy_digest,
            signer: Arc::new(StubSigner(signing_key)),
            tsa_provider: Arc::new(StubTsa { tsa_der, tsa_seed }),
            trust,
            require_production_custody: true,
        });

        let store = Arc::new(InMemoryCustodyStore::new(Some(policy_digest)));
        store
            .record(&CitationProof {
                tenant_id: "tenant-batch-v7".into(),
                evidence_ids: vec!["ev-1".into()],
                record_digest: Digest32::blake3(b"AKG:TEST:REC:v1\0", b"rec-1"),
            })
            .await
            .expect("enfileirar prova pendente");

        let sealer = BatchSealer::new(store, cfg, None, 16);
        let summary = sealer
            .seal_pending_batch(now_secs)
            .await
            .expect("seal_pending_batch deve suceder")
            .expect("lote pendente deve ser selado");

        let batch_uuid =
            Uuid::parse_str(&summary.batch_id).expect("batch_id deve ser um UUID válido");
        assert_eq!(
            batch_uuid.get_version(),
            Some(Version::SortRand),
            "batch_id deve ser UUIDv7 (SortRand), obtido: {batch_uuid}"
        );
        assert_eq!(batch_uuid.get_version_num(), 7);
        assert_eq!(batch_uuid.get_variant(), Variant::RFC4122);
    }
}
