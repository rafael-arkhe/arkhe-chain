//! Portable signed WER custody: TEE remote attestation, k-of-n external witness
//! checkpoints, external trusted timestamps, and replicated WORM object storage
//! indexed by append-only PostgreSQL (`portable_wer_objects` with FORCE RLS).
//!
//! The legacy local JSONL `append` path is retained only for local development
//! backward compatibility; production custody must use `append_worm` with
//! `require_production_custody: Some(true)`.
use arkhe_core::{
    canonical::encode_value, work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode,
    Digest32,
};
use arkhe_verify_core::{
    hash::sha256,
    mmr::{
        build_append_root_and_proof_from_peaks, profile::PROFILE_DIGEST_HEX,
        verify_inclusion_proof_bytes_checked, InclusionProof, Mmr,
    },
    rfc3161::{build_timestamp_req_der, extract_rfc3161_cms_tst_info, parse_timestamp_resp_der},
    tee_attestation::{
        generate_tee_attestation, verify_tee_attestation, TeeAttestationReport, TeePlatform,
        TeeTrustPolicy,
    },
};
use arkhe_wormgraph::{
    anchor::{CheckpointTrust, SignedCheckpoint, TimestampProof, TrustedKey, WitnessCosignature},
    regenerate::{advance_peaks, rebuild, CheckpointBinding},
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::Duration,
};

type Result<T> = std::result::Result<T, String>;
const DOMAIN: &[u8] = b"AKG:WER:SIGNATURE:v1\0";
const ENCLAVE_KEYGEN_DOMAIN: &[u8] = b"AKG:TEE:EPHEMERAL-KEY:v1\0";
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LEAVES: usize = 100_000;
const MAX_ROTATED_KEYS: usize = 64;

/// Abstract signing boundary for WER and checkpoint keys.
/// Production deployments bind this to an external KMS or HSM rather than raw seed files.
#[async_trait]
pub trait WerSigner: Send + Sync {
    fn key_id(&self) -> Option<&str>;
    fn public_key(&self) -> [u8; 32];
    async fn sign(&self, payload: &[u8]) -> Result<[u8; 64]>;
}

/// In-memory Ed25519 signer for unit tests and ephemeral development fixtures.
pub struct InMemoryEd25519Signer {
    key_id: Option<String>,
    signing_key: SigningKey,
}

impl InMemoryEd25519Signer {
    pub fn new(signing_key: SigningKey) -> Self {
        Self {
            key_id: None,
            signing_key,
        }
    }

    pub fn with_key_id(key_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            key_id: Some(key_id.into()),
            signing_key,
        }
    }
}

#[async_trait]
impl WerSigner for InMemoryEd25519Signer {
    fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    async fn sign(&self, payload: &[u8]) -> Result<[u8; 64]> {
        Ok(self.signing_key.sign(payload).to_bytes())
    }
}

/// Low-level transport backend for KMS/HSM signing providers (Vault Transit, AWS/GCP KMS, PKCS#11).
#[async_trait]
pub trait KmsSigningBackend: Send + Sync {
    async fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64]>;
}

/// Production KMS/HSM signer that delegates Ed25519 signing to an external backend
/// and verifies every returned signature against its pinned public key before returning.
pub struct KmsHsmSigner {
    key_id: String,
    public_key: [u8; 32],
    backend: Arc<dyn KmsSigningBackend>,
}

impl KmsHsmSigner {
    pub fn new(
        key_id: impl Into<String>,
        public_key: [u8; 32],
        backend: Arc<dyn KmsSigningBackend>,
    ) -> Result<Self> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err("KMS key_id must not be empty".into());
        }
        let verifying = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| "invalid KMS public key".to_string())?;
        if verifying.is_weak() {
            return Err("weak KMS public key".into());
        }
        Ok(Self {
            key_id,
            public_key,
            backend,
        })
    }
}

#[async_trait]
impl WerSigner for KmsHsmSigner {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    async fn sign(&self, payload: &[u8]) -> Result<[u8; 64]> {
        let raw = self.backend.sign_payload(&self.key_id, payload).await?;
        let key = VerifyingKey::from_bytes(&self.public_key).map_err(|e| e.to_string())?;
        let sig = Signature::from_bytes(&raw);
        key.verify_strict(payload, &sig)
            .map_err(|_| "KMS backend returned invalid signature for pinned key".to_string())?;
        Ok(raw)
    }
}

fn validate_service_url(endpoint: &str) -> Result<()> {
    if endpoint.starts_with("https://")
        || endpoint.starts_with("http://127.0.0.1")
        || endpoint.starts_with("http://localhost")
        || endpoint.starts_with("http://[::1]")
    {
        return Ok(());
    }
    Err("external KMS/TSA endpoint must use https:// or loopback http://".into())
}

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_DRIVER_MAX_IN_FLIGHT: usize = 64;

type BoxHttpFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

struct InFlightLimiter {
    in_flight: Mutex<usize>,
    available: Condvar,
    limit: usize,
}

impl InFlightLimiter {
    fn new(limit: usize) -> Self {
        Self {
            in_flight: Mutex::new(0),
            available: Condvar::new(),
            limit,
        }
    }

    fn acquire(self: &Arc<Self>) -> InFlightPermit {
        let mut count = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        while *count >= self.limit {
            count = self
                .available
                .wait(count)
                .unwrap_or_else(|e| e.into_inner());
        }
        *count += 1;
        InFlightPermit {
            limiter: Arc::clone(self),
        }
    }
}

struct InFlightPermit {
    limiter: Arc<InFlightLimiter>,
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        let mut count = self
            .limiter
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        self.limiter.available.notify_one();
    }
}

/// Dedicated single-threaded HTTP driver executing pooled `reqwest::Client`
/// futures over a bounded channel without invoking `block_in_place`.
struct SyncHttpDriver {
    tx: Option<tokio::sync::mpsc::Sender<BoxHttpFuture>>,
    limiter: Arc<InFlightLimiter>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SyncHttpDriver {
    fn new(thread_name: &'static str) -> Result<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<BoxHttpFuture>(HTTP_DRIVER_MAX_IN_FLIGHT);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
        let thread = std::thread::Builder::new()
            .name(thread_name.to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        let _ = ready_tx.send(Ok(()));
                        rt
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!(
                            "failed to initialize HTTP driver runtime: {e}"
                        )));
                        return;
                    }
                };
                rt.block_on(async move {
                    while let Some(fut) = rx.recv().await {
                        tokio::spawn(fut);
                    }
                });
            })
            .map_err(|e| format!("failed to spawn HTTP driver thread: {e}"))?;

        ready_rx
            .recv()
            .map_err(|_| "HTTP driver thread exited during startup".to_string())??;

        Ok(Self {
            tx: Some(tx),
            limiter: Arc::new(InFlightLimiter::new(HTTP_DRIVER_MAX_IN_FLIGHT)),
            thread: Some(thread),
        })
    }

    fn execute<F, T>(&self, future: F) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.limiter.acquire();
        let (resp_tx, resp_rx) = std::sync::mpsc::sync_channel(1);
        let task: BoxHttpFuture = Box::pin(async move {
            let _permit = permit;
            let res = future.await;
            let _ = resp_tx.send(res);
        });
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| "HTTP driver has shut down".to_string())?;
        tx.try_send(task)
            .map_err(|_| "HTTP driver channel closed".to_string())?;
        resp_rx
            .recv()
            .map_err(|_| "HTTP driver dropped response before completion".to_string())?
    }
}

impl Drop for SyncHttpDriver {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// HTTP KMS/HSM signing backend. Never stores raw key material locally; authenticates
/// using an optional bearer token read from an environment variable.
pub struct HttpKmsBackend {
    endpoint_url: String,
    bearer_token_env: Option<String>,
    timeout: Duration,
    client: reqwest::Client,
    driver: SyncHttpDriver,
}

impl HttpKmsBackend {
    pub fn new(endpoint_url: impl Into<String>, bearer_token_env: Option<String>) -> Result<Self> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        let client = reqwest::Client::builder()
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        let driver = SyncHttpDriver::new("arkhe-runtime-kms-http")?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            timeout: DEFAULT_HTTP_TIMEOUT,
            client,
            driver,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .expect("failed building KMS HTTP client with timeout");
        self
    }
}

#[derive(Deserialize)]
struct HttpKmsSignResponse {
    signature_hex: String,
}

#[async_trait]
impl KmsSigningBackend for HttpKmsBackend {
    async fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64]> {
        let token = match &self.bearer_token_env {
            Some(var) => Some(
                std::env::var(var).map_err(|_| format!("missing KMS auth token env var {var}"))?,
            ),
            None => None,
        };
        let timeout = self.timeout;
        let client = self.client.clone();
        let body = json!({
            "key_id": key_id,
            "payload_hex": hex::encode(payload),
        });
        self.driver.execute(async move {
            let mut req = client.post(&url).timeout(timeout).json(&body);
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("KMS request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("KMS endpoint returned HTTP {}", resp.status()));
            }
            let parsed: HttpKmsSignResponse = resp
                .json()
                .await
                .map_err(|e| format!("invalid KMS response: {e}"))?;
            let bytes = hex::decode(&parsed.signature_hex)
                .map_err(|e| format!("invalid KMS signature hex: {e}"))?;
            bytes
                .try_into()
                .map_err(|_| "KMS signature must be 64 bytes".to_string())
        })
    }
}

/// External timestamping boundary for `SignedCheckpoint` anchors.
#[async_trait]
pub trait TimestampProvider: Send + Sync {
    async fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof>;
}

/// External RFC 3161 HTTP TSA client requesting DER-encoded CMS `SignedData`
/// `TimeStampToken` responses over `application/timestamp-query`.
///
/// Only the 32-byte SHA-256 checkpoint `timestamp_imprint()` (never raw
/// application payloads) is transmitted to the external TSA.
pub struct Rfc3161TsaProvider {
    tsa_id: String,
    endpoint_url: String,
    bearer_token_env: Option<String>,
    client: reqwest::Client,
    nonce_counter: AtomicU64,
    client: reqwest::Client,
    driver: SyncHttpDriver,
}

impl Rfc3161TsaProvider {
    pub fn new(
        tsa_id: impl Into<String>,
        endpoint_url: impl Into<String>,
        bearer_token_env: Option<String>,
    ) -> Result<Self> {
        let tsa_id = tsa_id.into();
        if tsa_id.trim().is_empty() {
            return Err("RFC 3161 tsa_id must not be empty".into());
        }
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        let client = reqwest::Client::builder()
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        let driver = SyncHttpDriver::new("arkhe-runtime-tsa-http")?;
        Ok(Self {
            tsa_id,
            endpoint_url,
            bearer_token_env,
            timeout: DEFAULT_HTTP_TIMEOUT,
            nonce_counter: AtomicU64::new(1),
            client,
            driver,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .expect("failed building RFC 3161 TSA HTTP client with timeout");
        self
    }
}

#[async_trait]
impl TimestampProvider for Rfc3161TsaProvider {
    async fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof> {
        let imprint = checkpoint.timestamp_imprint();
        let nonce = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let req_der = build_timestamp_req_der(&imprint, Some(nonce))?;
        let token = match &self.bearer_token_env {
            Some(var) => Some(
                std::env::var(var).map_err(|_| format!("missing TSA auth token env var {var}"))?,
            ),
            None => None,
        };
        let timeout = self.timeout;
        let client = self.client.clone();
        let tsa_id = self.tsa_id.clone();

        let resp_bytes = self.driver.execute(async move {
            let mut req = client
                .post(&url)
                .timeout(timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/timestamp-query")
                .header(reqwest::header::ACCEPT, "application/timestamp-reply")
                .body(req_der);
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("RFC 3161 TSA request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!(
                    "RFC 3161 TSA endpoint returned HTTP {}",
                    resp.status()
                ));
            }
            resp.bytes()
                .await
                .map(|b| b.to_vec())
                .map_err(|e| format!("failed to read RFC 3161 TSA response body: {e}"))
        })?;

        let cms_token_der = parse_timestamp_resp_der(&resp_bytes)?;
        let (parsed_imprint, gen_time, _serial) = extract_rfc3161_cms_tst_info(&cms_token_der)?;
        if parsed_imprint != imprint {
            return Err("RFC 3161 TSA response messageImprint does not match request".into());
        }
        Ok(TimestampProof::Rfc3161CmsToken {
            tsa_id,
            token_der_hex: hex::encode(&cms_token_der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
        })
    }
}

/// Environment variables carrying raw hex Ed25519 private seeds that are
/// strictly forbidden when sealing production custody artifacts (`SealTee`).
pub const FORBIDDEN_PRODUCTION_SEAL_TEE_ENV_VARS: &[&str] = &[
    "ARKHE_TEE_ENDORSEMENT_KEY_HEX",
    "ARKHE_LOG_KEY_HEX",
    "ARKHE_TSA_KEY_HEX",
    "ARKHE_WITNESS_KEYS_HEX",
];

/// Refuse raw `ARKHE_*_KEY_HEX` private-key seed environment variables when
/// production custody is required.
pub fn validate_seal_tee_production_env<F>(
    env_lookup: F,
    require_production_custody: bool,
) -> Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    if !require_production_custody {
        return Ok(());
    }
    let mut present = Vec::new();
    for var in FORBIDDEN_PRODUCTION_SEAL_TEE_ENV_VARS {
        if let Some(val) = env_lookup(var) {
            if !val.trim().is_empty() {
                present.push(*var);
            }
        }
    }
    if !present.is_empty() {
        return Err(format!(
            "production SealTee refuses raw private-key seed env vars ({}); use KMS/HSM, external RFC 3161 TSA, and hardware TEE quotes",
            present.join(", ")
        ));
    }
    Ok(())
}

/// Independent witness cosignature provider backed by any `WerSigner`.
pub struct WitnessTimestampProvider {
    witness_id: String,
    signer: Arc<dyn WerSigner>,
}

impl WitnessTimestampProvider {
    pub fn new(witness_id: impl Into<String>, signer: Arc<dyn WerSigner>) -> Self {
        Self {
            witness_id: witness_id.into(),
            signer,
        }
    }
}

#[async_trait]
impl TimestampProvider for WitnessTimestampProvider {
    async fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof> {
        let ts = checkpoint.issued_at;
        let sig = self
            .signer
            .sign(&checkpoint.witness_signing_bytes(ts))
            .await?;
        Ok(TimestampProof::WitnessCosignature {
            witness_id: self.witness_id.clone(),
            timestamp: ts,
            signature_hex: hex::encode(sig),
        })
    }
}

/// HTTP external TSA / witness timestamp provider.
pub struct HttpTimestampProvider {
    endpoint_url: String,
    bearer_token_env: Option<String>,
    client: reqwest::Client,
    driver: SyncHttpDriver,
}

impl HttpTimestampProvider {
    pub fn new(endpoint_url: impl Into<String>, bearer_token_env: Option<String>) -> Result<Self> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        let client = reqwest::Client::builder()
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        let driver = SyncHttpDriver::new("arkhe-runtime-http-tsa")?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            client,
            driver,
        })
    }
}

#[async_trait]
impl TimestampProvider for HttpTimestampProvider {
    async fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof> {
        let token = match &self.bearer_token_env {
            Some(var) => Some(
                std::env::var(var).map_err(|_| format!("missing TSA auth token env var {var}"))?,
            ),
            None => None,
        };
        let client = self.client.clone();
        let body = json!({
            "root_hex": hex::encode(checkpoint.root),
            "log_id_hex": hex::encode(checkpoint.log_id),
            "leaf_count": checkpoint.leaf_count,
            "issued_at": checkpoint.issued_at,
            "timestamp_imprint_hex": hex::encode(checkpoint.timestamp_imprint()),
        });
        self.driver.execute(async move {
            let mut req = client.post(&url).json(&body);
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("timestamp authority request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("TSA endpoint returned HTTP {}", resp.status()));
            }
            resp.json::<TimestampProof>()
                .await
                .map_err(|e| format!("invalid TSA response: {e}"))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WerTrust {
    pub worker_public_key: [u8; 32],
    /// Optional multi-key worker trust set supporting key rotation and time-bounded revocation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_keys: Vec<TrustedKey>,
    pub checkpoint: CheckpointTrust,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_policy: Option<TeeTrustPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_production_custody: Option<bool>,
}

impl WerTrust {
    fn verify_worker_signer_pinned(&self, signer: &dyn WerSigner, issued_at: u64) -> Result<()> {
        let pub_key = signer.public_key();
        if !self.worker_keys.is_empty() {
            let matched = self.worker_keys.iter().find(|k| {
                k.public_key == pub_key && signer.key_id().is_none_or(|kid| kid == k.key_id)
            });
            let Some(entry) = matched else {
                return Err("worker signer is not pinned in supplied trust policy".into());
            };
            entry.validate().map_err(|e| e.0)?;
            if !entry.is_active_at(issued_at) {
                return Err("worker signer key is expired or revoked".into());
            }
            return Ok(());
        }
        if pub_key != self.worker_public_key {
            return Err("signer is not pinned in supplied trust policy".into());
        }
        Ok(())
    }

    fn verify_log_signer_pinned(&self, signer: &dyn WerSigner, issued_at: u64) -> Result<()> {
        let pub_key = signer.public_key();
        if !self.checkpoint.rotated_keys.is_empty() {
            let matched = self.checkpoint.rotated_keys.iter().find(|k| {
                k.public_key == pub_key && signer.key_id().is_none_or(|kid| kid == k.key_id)
            });
            let Some(entry) = matched else {
                return Err("log signer is not pinned in supplied trust policy".into());
            };
            entry.validate().map_err(|e| e.0)?;
            if !entry.is_active_at(issued_at) {
                return Err("log signer key is expired or revoked".into());
            }
            return Ok(());
        }
        if pub_key != self.checkpoint.public_key {
            return Err("signer is not pinned in supplied trust policy".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWer {
    pub intent: WorkIntent,
    pub worker: WorkerExecutionRecord,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

impl SignedWer {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(self.worker.canonical_bytes());
        bytes
    }

    pub fn record_hash(&self) -> Digest32 {
        Digest32::blake3(
            b"AKG:WER:SIGNED-RECORD:v1\0",
            &encode_value(&json!({
                "intent_digest": self.intent.digest(), "worker_digest": self.worker.digest(),
                "worker_signature_hex": self.signature_hex,
            })),
        )
    }

    pub fn verify(&self, public_key: &[u8; 32]) -> Result<()> {
        if self.worker.input_digest != self.intent.digest() || self.worker.execution_id.is_empty() {
            return Err("WER/intent binding rejected".into());
        }
        let key = VerifyingKey::from_bytes(public_key).map_err(|e| e.to_string())?;
        if key.is_weak() {
            return Err("weak worker key".into());
        }
        let raw = hex::decode(&self.signature_hex).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(&raw).map_err(|e| e.to_string())?;
        key.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|e| e.to_string())
    }

    pub fn verify_with_trust(&self, trust: &WerTrust, issued_at: u64) -> Result<()> {
        if self.worker.input_digest != self.intent.digest() || self.worker.execution_id.is_empty() {
            return Err("WER/intent binding rejected".into());
        }
        if trust.worker_keys.is_empty() {
            return self.verify(&trust.worker_public_key);
        }
        if trust.worker_keys.len() > MAX_ROTATED_KEYS {
            return Err("worker rotated keyset exceeds bounds".into());
        }
        let mut seen_ids = HashSet::with_capacity(trust.worker_keys.len());
        for entry in &trust.worker_keys {
            entry.validate().map_err(|e| e.0)?;
            if !seen_ids.insert(entry.key_id.as_str()) {
                return Err("duplicate key_id in worker_keys".into());
            }
        }
        let raw = hex::decode(&self.signature_hex).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(&raw).map_err(|e| e.to_string())?;
        let payload = self.signing_bytes();

        if let Some(ref kid) = self.key_id {
            let entry = trust
                .worker_keys
                .iter()
                .find(|k| k.key_id == *kid)
                .ok_or_else(|| "unknown worker key_id".to_string())?;
            if !entry.is_active_at(issued_at) {
                return Err("worker signing key expired or revoked".into());
            }
            let key = entry.validate().map_err(|e| e.0)?;
            return key.verify_strict(&payload, &sig).map_err(|e| e.to_string());
        }

        for entry in &trust.worker_keys {
            if !entry.is_active_at(issued_at) {
                continue;
            }
            let key = entry.validate().map_err(|e| e.0)?;
            if key.verify_strict(&payload, &sig).is_ok() {
                return Ok(());
            }
        }
        Err("worker signature rejected or key expired/revoked".into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableWer {
    pub signed_wer: SignedWer,
    pub record_hash: Digest32,
    pub leaf_index: usize,
    pub proof: InclusionProof,
    pub checkpoint: SignedCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_attestation: Option<TeeAttestationReport>,
}

impl PortableWer {
    pub fn verify(&self, trust: &WerTrust) -> Result<()> {
        if trust.require_production_custody == Some(true) {
            let tee_policy = trust.tee_policy.as_ref().ok_or_else(|| {
                "production custody requires pinned TEE policy, witness quorum, and RFC 3161 CMS timestamp trust"
                    .to_string()
            })?;
            if !tee_policy.require_hardware_quote
                || tee_policy.pinned_vendor_root_certs_der_hex.is_empty()
            {
                return Err(
                    "production custody requires hardware TEE quote verification against pinned vendor X.509 roots"
                        .into(),
                );
            }
            if trust.checkpoint.witness_quorum.is_none() {
                return Err("production custody requires pinned witness quorum".into());
            }
            let tsa = trust
                .checkpoint
                .timestamp_authority
                .as_ref()
                .ok_or_else(|| {
                    "production custody requires RFC 3161 CMS timestamp_authority trust".to_string()
                })?;
            if !tsa.require_rfc3161_cms || tsa.pinned_tsa_root_certs_der_hex.is_empty() {
                return Err(
                    "production custody requires RFC 3161 CMS timestamp verification against pinned TSA X.509 roots"
                        .into(),
                );
            }
        }

        if let Some(tee_policy) = &trust.tee_policy {
            let report = self
                .tee_attestation
                .as_ref()
                .ok_or_else(|| "missing TEE remote attestation report".to_string())?;
            if trust.worker_public_key != [0u8; 32]
                && report.worker_public_key != trust.worker_public_key
            {
                return Err("TEE attested worker key does not match pinned worker key".into());
            }
            verify_tee_attestation(report, &report.worker_public_key, tee_policy)
                .map_err(str::to_string)?;
            self.signed_wer.verify(&report.worker_public_key)?;
        } else {
            self.signed_wer
                .verify_with_trust(trust, self.checkpoint.issued_at)?;
        }
        if self.record_hash != self.signed_wer.record_hash() {
            return Err("signed record hash mismatch".into());
        }
        self.checkpoint
            .verify(&self.checkpoint.binding(), &trust.checkpoint)
            .map_err(|e| e.0)?;
        let count = usize::try_from(self.checkpoint.leaf_count).map_err(|e| e.to_string())?;
        if count > MAX_LEAVES {
            return Err("journal leaf limit exceeded".into());
        }
        if self.proof.total_leaves != self.checkpoint.leaf_count
            || self.proof.leaf_index != self.leaf_index as u64
        {
            return Err("MMR inclusion rejected".into());
        }
        verify_inclusion_proof_bytes_checked(
            &self.record_hash.0,
            &self.proof,
            &self.checkpoint.root,
        )
        .map_err(|_| "MMR inclusion rejected".to_string())?;
        Ok(())
    }
}

/// Ephemeral enclave-held Ed25519 worker signer bound to a verified TEE
/// remote attestation report. The signing key is generated in memory and never
/// written to host disk.
pub struct TeeEnclaveSigner {
    signing_key: SigningKey,
    attestation: TeeAttestationReport,
}

impl TeeEnclaveSigner {
    pub fn provision(
        platform: TeePlatform,
        measurement_pcr: impl Into<Vec<u8>>,
        model_digest: [u8; 32],
        nonce: [u8; 32],
        issued_at: u64,
        tcb_version: String,
        endorsement_key: &SigningKey,
    ) -> Self {
        let measurement_pcr = measurement_pcr.into();
        let mut entropy = Vec::with_capacity(64 + measurement_pcr.len());
        entropy.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
        entropy.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
        entropy.extend_from_slice(&measurement_pcr);
        entropy.extend_from_slice(&nonce);
        let seed = Digest32::blake3(ENCLAVE_KEYGEN_DOMAIN, &entropy).0;
        let signing_key = SigningKey::from_bytes(&seed);
        let worker_public_key = signing_key.verifying_key().to_bytes();
        let attestation = generate_tee_attestation(
            platform,
            measurement_pcr,
            model_digest,
            worker_public_key,
            nonce,
            issued_at,
            tcb_version,
            endorsement_key,
        );
        Self {
            signing_key,
            attestation,
        }
    }

    /// Construct an enclave signer bound to a pre-generated hardware TEE
    /// attestation report (AMD SEV-SNP VCEK or Intel TDX DCAP).
    pub fn provision_with_hardware_quote(
        signing_key: SigningKey,
        attestation: TeeAttestationReport,
    ) -> Result<Self> {
        let worker_public_key = signing_key.verifying_key().to_bytes();
        if attestation.worker_public_key != worker_public_key {
            return Err("hardware TEE attestation worker_public_key mismatch".into());
        }
        if attestation.hardware_quote.is_none() {
            return Err("production enclave signer requires a hardware TEE quote".into());
        }
        Ok(Self {
            signing_key,
            attestation,
        })
    }

    pub fn worker_public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn attestation(&self) -> &TeeAttestationReport {
        &self.attestation
    }

    pub fn sign_wer(&self, intent: WorkIntent, worker: WorkerExecutionRecord) -> SignedWer {
        let mut signed = SignedWer {
            intent,
            worker,
            signature_hex: String::new(),
            key_id: None,
        };
        let sig = self.signing_key.sign(&signed.signing_bytes());
        signed.signature_hex = hex::encode(sig.to_bytes());
        signed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormObjectReceipt {
    pub primary_uri: String,
    pub replica_uris: Vec<String>,
    pub sha256: [u8; 32],
    pub byte_len: usize,
}

#[async_trait]
pub trait WormObjectStore: Send + Sync {
    async fn put_immutable(&self, object_key: &str, bytes: &[u8]) -> Result<WormObjectReceipt>;
    async fn get_verified(&self, object_key: &str, expected_sha256: &[u8; 32]) -> Result<Vec<u8>>;
}

/// Multi-replica write-once read-many (WORM) object store.
/// Every object is replicated across >= 2 independent roots using `create_new`
/// and read-only permissions so existing objects cannot be overwritten.
#[derive(Debug, Clone)]
pub struct ReplicatedWormObjectStore {
    replica_roots: Vec<PathBuf>,
}

impl ReplicatedWormObjectStore {
    pub fn new(replica_roots: Vec<PathBuf>) -> Result<Self> {
        if replica_roots.len() < 2 {
            return Err("replicated WORM storage requires at least 2 replica roots".into());
        }
        for root in &replica_roots {
            fs::create_dir_all(root).map_err(|e| format!("create WORM replica dir: {e}"))?;
        }
        Ok(Self { replica_roots })
    }

    fn safe_object_path(root: &Path, object_key: &str) -> Result<PathBuf> {
        if object_key.is_empty()
            || object_key.contains("..")
            || object_key.starts_with('/')
            || object_key.contains('\\')
        {
            return Err("invalid WORM object key".into());
        }
        Ok(root.join(object_key))
    }
}

#[async_trait]
impl WormObjectStore for ReplicatedWormObjectStore {
    async fn put_immutable(&self, object_key: &str, bytes: &[u8]) -> Result<WormObjectReceipt> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_LOG_BYTES {
            return Err("WORM object outside allowed size bounds".into());
        }
        let digest = sha256(bytes);
        let mut uris = Vec::with_capacity(self.replica_roots.len());
        for root in &self.replica_roots {
            let path = Self::safe_object_path(root, object_key)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            if path.exists() {
                let existing = fs::read(&path).map_err(|e| e.to_string())?;
                if sha256(&existing) != digest {
                    return Err(
                        "WORM immutability violation: object already exists with different content"
                            .into(),
                    );
                }
            } else {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| format!("WORM write failed: {e}"))?;
                file.write_all(bytes)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| format!("WORM sync failed: {e}"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = fs::Permissions::from_mode(0o444);
                    fs::set_permissions(&path, perms)
                        .map_err(|e| format!("WORM chmod read-only failed: {e}"))?;
                }
            }
            uris.push(format!("worm://{}", path.display()));
        }
        Ok(WormObjectReceipt {
            primary_uri: uris[0].clone(),
            replica_uris: uris,
            sha256: digest,
            byte_len: bytes.len(),
        })
    }

    async fn get_verified(&self, object_key: &str, expected_sha256: &[u8; 32]) -> Result<Vec<u8>> {
        let mut last_err = "no WORM replicas configured".to_string();
        for root in &self.replica_roots {
            let path = Self::safe_object_path(root, object_key)?;
            match fs::read(&path) {
                Ok(bytes) => {
                    if &sha256(&bytes) == expected_sha256 {
                        return Ok(bytes);
                    }
                    last_err = "WORM replica SHA-256 verification failed".into();
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        Err(last_err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableWerIndexEntry {
    pub tenant_id: String,
    pub stream_id: String,
    pub leaf_index: usize,
    pub execution_id: String,
    pub record_hash: Digest32,
    pub worm_object_uri: String,
    pub worm_object_sha256: [u8; 32],
    pub checkpoint_root: [u8; 32],
    pub checkpoint_leaf_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_peaks: Option<Vec<[u8; 32]>>,
    pub issued_at: u64,
    pub tee_measurement_pcr: Option<Vec<u8>>,
    pub witness_count: usize,
    pub external_timestamp_secs: Option<u64>,
}

#[async_trait]
pub trait PortableWerIndex: Send + Sync {
    async fn list_entries(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Vec<PortableWerIndexEntry>>;
    async fn latest_entry(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Option<PortableWerIndexEntry>>;
    async fn has_execution_id(
        &self,
        tenant_id: &str,
        stream_id: &str,
        execution_id: &str,
    ) -> Result<bool>;
    async fn insert_entry(&self, entry: &PortableWerIndexEntry) -> Result<()>;
}

/// In-memory append-only index used in offline tests and embedded runs.
#[derive(Default)]
pub struct InMemoryPortableWerIndex {
    entries: Mutex<Vec<PortableWerIndexEntry>>,
}

#[async_trait]
impl PortableWerIndex for InMemoryPortableWerIndex {
    async fn list_entries(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Vec<PortableWerIndexEntry>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| "index lock poisoned".to_string())?;
        Ok(guard
            .iter()
            .filter(|e| e.tenant_id == tenant_id && e.stream_id == stream_id)
            .cloned()
            .collect())
    }

    async fn latest_entry(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Option<PortableWerIndexEntry>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| "index lock poisoned".to_string())?;
        Ok(guard
            .iter()
            .filter(|e| e.tenant_id == tenant_id && e.stream_id == stream_id)
            .max_by_key(|e| e.leaf_index)
            .cloned())
    }

    async fn has_execution_id(
        &self,
        tenant_id: &str,
        stream_id: &str,
        execution_id: &str,
    ) -> Result<bool> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| "index lock poisoned".to_string())?;
        Ok(guard.iter().any(|e| {
            e.tenant_id == tenant_id && e.stream_id == stream_id && e.execution_id == execution_id
        }))
    }

    async fn insert_entry(&self, entry: &PortableWerIndexEntry) -> Result<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "index lock poisoned".to_string())?;
        if guard.iter().any(|e| {
            e.tenant_id == entry.tenant_id
                && e.stream_id == entry.stream_id
                && (e.leaf_index == entry.leaf_index
                    || e.execution_id == entry.execution_id
                    || e.record_hash == entry.record_hash)
        }) {
            return Err("duplicate portable WER index entry".into());
        }
        guard.push(entry.clone());
        Ok(())
    }
}

/// Append-only PostgreSQL index backed by `portable_wer_objects` with
/// `FORCE ROW LEVEL SECURITY` and `arkhe_reject_mutation()` triggers.
pub struct PgPortableWerIndex {
    pool: PgPool,
}

impl PgPortableWerIndex {
    pub async fn new(pool: PgPool) -> Result<Self> {
        let privileged: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .map_err(|e| e.to_string())?;
        if privileged {
            return Err(
                "runtime database role must not have administrative or RLS-bypass privileges"
                    .into(),
            );
        }
        Ok(Self { pool })
    }

    fn entry_from_row(row: &sqlx::postgres::PgRow) -> Result<PortableWerIndexEntry> {
        let record_hash_bytes: Vec<u8> = row.get("record_hash");
        let sha_bytes: Vec<u8> = row.get("worm_object_sha256");
        let root_bytes: Vec<u8> = row.get("checkpoint_root");
        let peaks_raw: Option<Vec<Vec<u8>>> = row.get("checkpoint_peaks");
        let pcr_bytes: Option<Vec<u8>> = row.get("tee_measurement_pcr");
        let ext_ts: Option<i64> = row.get("external_timestamp_secs");
        let checkpoint_peaks = match peaks_raw {
            Some(list) => Some(
                list.into_iter()
                    .map(|p| {
                        p.try_into()
                            .map_err(|_| "invalid checkpoint_peaks element length".to_string())
                    })
                    .collect::<Result<Vec<[u8; 32]>>>()?,
            ),
            None => None,
        };
        Ok(PortableWerIndexEntry {
            tenant_id: row.get("tenant_id"),
            stream_id: row.get("stream_id"),
            leaf_index: usize::try_from(row.get::<i64, _>("leaf_index"))
                .map_err(|e| e.to_string())?,
            execution_id: row.get("execution_id"),
            record_hash: Digest32(
                record_hash_bytes
                    .try_into()
                    .map_err(|_| "invalid record_hash length")?,
            ),
            worm_object_uri: row.get("worm_object_uri"),
            worm_object_sha256: sha_bytes
                .try_into()
                .map_err(|_| "invalid worm_object_sha256 length")?,
            checkpoint_root: root_bytes
                .try_into()
                .map_err(|_| "invalid checkpoint_root length")?,
            checkpoint_leaf_count: u64::try_from(row.get::<i64, _>("checkpoint_leaf_count"))
                .map_err(|e| e.to_string())?,
            checkpoint_peaks,
            issued_at: ext_ts.and_then(|v| u64::try_from(v).ok()).unwrap_or(0),
            tee_measurement_pcr: pcr_bytes,
            witness_count: usize::try_from(row.get::<i32, _>("witness_count"))
                .map_err(|e| e.to_string())?,
            external_timestamp_secs: ext_ts.and_then(|v| u64::try_from(v).ok()),
        })
    }
}

#[async_trait]
impl PortableWerIndex for PgPortableWerIndex {
    async fn list_entries(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Vec<PortableWerIndexEntry>> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let rows = sqlx::query(
            "SELECT tenant_id, stream_id, leaf_index, execution_id, record_hash, \
             worm_object_uri, worm_object_sha256, checkpoint_root, checkpoint_leaf_count, \
             checkpoint_peaks, tee_measurement_pcr, witness_count, external_timestamp_secs \
             FROM portable_wer_objects \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index ASC",
        )
        .bind(tenant_id)
        .bind(stream_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter().map(Self::entry_from_row).collect()
    }

    async fn latest_entry(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Option<PortableWerIndexEntry>> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let row = sqlx::query(
            "SELECT tenant_id, stream_id, leaf_index, execution_id, record_hash, \
             worm_object_uri, worm_object_sha256, checkpoint_root, checkpoint_leaf_count, \
             checkpoint_peaks, tee_measurement_pcr, witness_count, external_timestamp_secs \
             FROM portable_wer_objects \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index DESC \
             LIMIT 1",
        )
        .bind(tenant_id)
        .bind(stream_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        row.as_ref().map(Self::entry_from_row).transpose()
    }

    async fn has_execution_id(
        &self,
        tenant_id: &str,
        stream_id: &str,
        execution_id: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(\
                SELECT 1 FROM portable_wer_objects \
                WHERE tenant_id = $1 AND stream_id = $2 AND execution_id = $3\
             )",
        )
        .bind(tenant_id)
        .bind(stream_id)
        .bind(execution_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(exists)
    }

    async fn insert_entry(&self, entry: &PortableWerIndexEntry) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &entry.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let peaks_param: Option<Vec<Vec<u8>>> = entry
            .checkpoint_peaks
            .as_ref()
            .map(|peaks| peaks.iter().map(|p| p.to_vec()).collect());
        sqlx::query(
            "INSERT INTO portable_wer_objects (\
                tenant_id, stream_id, leaf_index, execution_id, record_hash, \
                worm_object_uri, worm_object_sha256, checkpoint_root, checkpoint_leaf_count, \
                checkpoint_peaks, tee_measurement_pcr, witness_count, external_timestamp_secs\
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(&entry.tenant_id)
        .bind(&entry.stream_id)
        .bind(i64::try_from(entry.leaf_index).map_err(|e| e.to_string())?)
        .bind(&entry.execution_id)
        .bind(entry.record_hash.0.as_slice())
        .bind(&entry.worm_object_uri)
        .bind(entry.worm_object_sha256.as_slice())
        .bind(entry.checkpoint_root.as_slice())
        .bind(i64::try_from(entry.checkpoint_leaf_count).map_err(|e| e.to_string())?)
        .bind(&peaks_param)
        .bind(entry.tee_measurement_pcr.as_ref().map(|p| p.as_slice()))
        .bind(i32::try_from(entry.witness_count).map_err(|e| e.to_string())?)
        .bind(
            entry
                .external_timestamp_secs
                .map(|v| i64::try_from(v).map_err(|e| e.to_string()))
                .transpose()?,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Parameters for sealing a TEE-attested `PortableWer` into replicated WORM
/// object storage with k-of-n external witness cosignatures and external TSA
/// timestamping.
pub struct WormSealContext<'a> {
    pub enclave_signer: &'a TeeEnclaveSigner,
    pub log_key: &'a SigningKey,
    pub witness_keys: &'a [&'a SigningKey],
    pub tsa_id: String,
    pub tsa_key: &'a SigningKey,
    pub tsa_nonce: [u8; 32],
    pub issued_at: u64,
    pub tsa_timestamp_secs: u64,
}

async fn resolve_worm_index_tail(
    index: &dyn PortableWerIndex,
    tenant_id: &str,
    stream_id: &str,
    execution_id: &str,
    issued_at: u64,
    minimum_leaf_count: u64,
) -> Result<(usize, Vec<[u8; 32]>)> {
    if index
        .has_execution_id(tenant_id, stream_id, execution_id)
        .await?
    {
        return Err("duplicate execution ID or full WORM stream".into());
    }
    let Some(latest) = index.latest_entry(tenant_id, stream_id).await? else {
        if minimum_leaf_count > 1 {
            return Err("WORM index below retained floor".into());
        }
        return Ok((0, Vec::new()));
    };
    let prev_leaf_count = usize::try_from(latest.checkpoint_leaf_count)
        .map_err(|_| "invalid checkpoint_leaf_count".to_string())?;
    if prev_leaf_count >= MAX_LEAVES {
        return Err("duplicate execution ID or full WORM stream".into());
    }
    if latest.leaf_index + 1 != prev_leaf_count {
        return Err("WORM index sequence gap detected".into());
    }
    if issued_at < latest.issued_at {
        return Err("checkpoint time regression".into());
    }
    if let Some(peaks) = latest.checkpoint_peaks {
        if peaks.len() != prev_leaf_count.count_ones() as usize {
            return Err("invalid persisted WORM checkpoint peaks".into());
        }
        return Ok((prev_leaf_count, peaks));
    }
    // Bounded legacy fallback only for pre-migration rows without persisted checkpoint_peaks.
    let existing = index.list_entries(tenant_id, stream_id).await?;
    if existing.len() >= MAX_LEAVES {
        return Err("duplicate execution ID or full WORM stream".into());
    }
    let hashes: Vec<Digest32> = existing.iter().map(|e| e.record_hash).collect();
    let prev_mmr = rebuild(&hashes).map_err(|e| format!("{e:?}"))?;
    let peaks = prev_mmr.peaks.into_iter().map(|p| p.0).collect();
    Ok((existing.len(), peaks))
}

/// Append a TEE-attested `PortableWer` to replicated WORM object storage and
/// index it in an append-only `PortableWerIndex` (PostgreSQL with FORCE RLS).
pub async fn append_worm(
    store: &dyn WormObjectStore,
    index: &dyn PortableWerIndex,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    ctx: &WormSealContext<'_>,
    trust: &WerTrust,
) -> Result<(PortableWer, WormObjectReceipt)> {
    if ctx.log_key.verifying_key().to_bytes() != trust.checkpoint.public_key {
        return Err("log signer is not pinned in supplied trust policy".into());
    }
    let (prev_leaf_count, prev_peaks) = resolve_worm_index_tail(
        index,
        &trust.checkpoint.tenant_id,
        &trust.checkpoint.stream_id,
        &worker.execution_id,
        ctx.issued_at,
        trust.checkpoint.minimum_leaf_count,
    )
    .await?;

    let signed_wer = ctx.enclave_signer.sign_wer(intent, worker);
    let record_hash = signed_wer.record_hash();
    let prev_peaks_digest: Vec<Digest32> = prev_peaks.iter().copied().map(Digest32).collect();
    let mmr = advance_peaks(prev_leaf_count as u64, &prev_peaks_digest, record_hash)
        .map_err(|e| format!("{e:?}"))?;
    let binding = CheckpointBinding {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_count: mmr.leaf_count,
        mmr_size: mmr.mmr_size,
        root: mmr.root,
        peaks: mmr.peaks,
        profile_digest: Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap()),
        covered_up_to: record_hash,
    };

    let mut checkpoint = SignedCheckpoint::from_binding(
        &binding,
        trust.checkpoint.log_id,
        ctx.issued_at,
        String::new(),
    );
    checkpoint.signature_hex =
        hex::encode(ctx.log_key.sign(&checkpoint.signing_bytes()).to_bytes());
    checkpoint.witness_signatures = ctx
        .witness_keys
        .iter()
        .map(|k| checkpoint.sign_witness(k))
        .collect();
    checkpoint.external_timestamp = Some(checkpoint.sign_timestamp(
        ctx.tsa_id.clone(),
        ctx.tsa_timestamp_secs,
        ctx.tsa_nonce,
        ctx.tsa_key,
    ));

    let (root, proof) =
        build_append_root_and_proof_from_peaks(prev_leaf_count, &prev_peaks, &record_hash.0)
            .map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }

    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: prev_leaf_count,
        proof,
        checkpoint,
        tee_attestation: Some(ctx.enclave_signer.attestation().clone()),
    };
    bundle.verify(trust)?;

    let bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    let object_key = format!(
        "{}/{}/{:08}-{}.json",
        trust.checkpoint.tenant_id,
        trust.checkpoint.stream_id,
        bundle.leaf_index,
        bundle.record_hash.to_hex()
    );
    let receipt = store.put_immutable(&object_key, &bytes).await?;
    // Verify readback from replicated WORM storage before indexing.
    let readback = store.get_verified(&object_key, &receipt.sha256).await?;
    let decoded: PortableWer = serde_json::from_slice(&readback).map_err(|e| e.to_string())?;
    decoded.verify(trust)?;

    let index_entry = PortableWerIndexEntry {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_index: bundle.leaf_index,
        execution_id: bundle.signed_wer.worker.execution_id.clone(),
        record_hash: bundle.record_hash,
        worm_object_uri: receipt.primary_uri.clone(),
        worm_object_sha256: receipt.sha256,
        checkpoint_root: bundle.checkpoint.root,
        checkpoint_leaf_count: bundle.checkpoint.leaf_count,
        checkpoint_peaks: Some(bundle.checkpoint.peaks.clone()),
        issued_at: bundle.checkpoint.issued_at,
        tee_measurement_pcr: bundle
            .tee_attestation
            .as_ref()
            .map(|a| a.measurement_pcr.clone()),
        witness_count: bundle.checkpoint.witness_signatures.len(),
        external_timestamp_secs: bundle
            .checkpoint
            .external_timestamp
            .as_ref()
            .map(|t| t.timestamp_secs),
    };
    index.insert_entry(&index_entry).await?;
    Ok((bundle, receipt))
}

/// Production parameters for sealing a hardware-TEE-attested `PortableWer` into
/// replicated WORM storage using KMS/HSM signers and an external RFC 3161 CMS TSA.
pub struct WormProductionSealContext<'a> {
    pub enclave_signer: &'a TeeEnclaveSigner,
    pub log_signer: &'a dyn WerSigner,
    pub witness_signers: &'a [&'a dyn WerSigner],
    pub tsa_provider: &'a dyn TimestampProvider,
    pub issued_at: u64,
}

/// Append a production TEE-attested `PortableWer` using KMS/HSM log & witness
/// signers, an external RFC 3161 CMS TSA, and replicated WORM storage.
pub async fn append_worm_production(
    store: &dyn WormObjectStore,
    index: &dyn PortableWerIndex,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    ctx: &WormProductionSealContext<'_>,
    trust: &WerTrust,
) -> Result<(PortableWer, WormObjectReceipt)> {
    trust.verify_log_signer_pinned(ctx.log_signer, ctx.issued_at)?;
    let (prev_leaf_count, prev_peaks) = resolve_worm_index_tail(
        index,
        &trust.checkpoint.tenant_id,
        &trust.checkpoint.stream_id,
        &worker.execution_id,
        ctx.issued_at,
        trust.checkpoint.minimum_leaf_count,
    )
    .await?;

    let signed_wer = ctx.enclave_signer.sign_wer(intent, worker);
    let record_hash = signed_wer.record_hash();
    let prev_peaks_digest: Vec<Digest32> = prev_peaks.iter().copied().map(Digest32).collect();
    let mmr = advance_peaks(prev_leaf_count as u64, &prev_peaks_digest, record_hash)
        .map_err(|e| format!("{e:?}"))?;
    let binding = CheckpointBinding {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_count: mmr.leaf_count,
        mmr_size: mmr.mmr_size,
        root: mmr.root,
        peaks: mmr.peaks,
        profile_digest: Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap()),
        covered_up_to: record_hash,
    };

    let mut checkpoint = SignedCheckpoint::from_binding(
        &binding,
        trust.checkpoint.log_id,
        ctx.issued_at,
        String::new(),
    );
    checkpoint.key_id = ctx.log_signer.key_id().map(ToOwned::to_owned);
    checkpoint.signature_hex = hex::encode(ctx.log_signer.sign(&checkpoint.signing_bytes()).await?);
    let witness_payload = checkpoint.witness_cosign_payload();
    let mut witness_sigs = Vec::with_capacity(ctx.witness_signers.len());
    for ws in ctx.witness_signers {
        let sig = ws.sign(&witness_payload).await?;
        witness_sigs.push(WitnessCosignature {
            public_key: ws.public_key(),
            signature_hex: hex::encode(sig),
        });
    }
    checkpoint.witness_signatures = witness_sigs;
    let ts_proof = ctx.tsa_provider.timestamp_checkpoint(&checkpoint).await?;
    let external_ts_secs = match &ts_proof {
        TimestampProof::Rfc3161CmsToken { gen_time, .. }
        | TimestampProof::Rfc3161Token { gen_time, .. } => Some(*gen_time),
        TimestampProof::WitnessCosignature { timestamp, .. } => Some(*timestamp),
    };
    checkpoint.timestamp_proof = Some(ts_proof);

    let (root, proof) =
        build_append_root_and_proof_from_peaks(prev_leaf_count, &prev_peaks, &record_hash.0)
            .map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }

    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: prev_leaf_count,
        proof,
        checkpoint,
        tee_attestation: Some(ctx.enclave_signer.attestation().clone()),
    };
    bundle.verify(trust)?;

    let bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    let object_key = format!(
        "{}/{}/{:08}-{}.json",
        trust.checkpoint.tenant_id,
        trust.checkpoint.stream_id,
        bundle.leaf_index,
        bundle.record_hash.to_hex()
    );
    let receipt = store.put_immutable(&object_key, &bytes).await?;
    let readback = store.get_verified(&object_key, &receipt.sha256).await?;
    let decoded: PortableWer = serde_json::from_slice(&readback).map_err(|e| e.to_string())?;
    decoded.verify(trust)?;

    let index_entry = PortableWerIndexEntry {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_index: bundle.leaf_index,
        execution_id: bundle.signed_wer.worker.execution_id.clone(),
        record_hash: bundle.record_hash,
        worm_object_uri: receipt.primary_uri.clone(),
        worm_object_sha256: receipt.sha256,
        checkpoint_root: bundle.checkpoint.root,
        checkpoint_leaf_count: bundle.checkpoint.leaf_count,
        checkpoint_peaks: Some(bundle.checkpoint.peaks.clone()),
        issued_at: bundle.checkpoint.issued_at,
        tee_measurement_pcr: bundle
            .tee_attestation
            .as_ref()
            .map(|a| a.measurement_pcr.clone()),
        witness_count: bundle.checkpoint.witness_signatures.len(),
        external_timestamp_secs: external_ts_secs,
    };
    index.insert_entry(&index_entry).await?;
    Ok((bundle, receipt))
}

/// Parâmetros de selagem em produção com signatários e provedor TSA em `Arc`,
/// permitindo descarregar chamadas síncronas de KMS/TSA para `tokio::task::spawn_blocking`.
pub struct OwnedWormProductionSealContext {
    pub enclave_signer: Arc<TeeEnclaveSigner>,
    pub log_signer: Arc<dyn WerSigner>,
    pub witness_signers: Vec<Arc<dyn WerSigner>>,
    pub tsa_provider: Arc<dyn TimestampProvider>,
    pub issued_at: u64,
}

/// Anexa um `PortableWer` atestado por TEE usando signatários KMS/HSM e TSA externo
/// em `Arc`, executando as chamadas síncronas de assinatura e carimbo de tempo em
/// `tokio::task::spawn_blocking`.
pub async fn append_worm_production_with_arcs(
    store: &dyn WormObjectStore,
    index: &dyn PortableWerIndex,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    ctx: &OwnedWormProductionSealContext,
    trust: &WerTrust,
) -> Result<(PortableWer, WormObjectReceipt)> {
    trust.verify_log_signer_pinned(ctx.log_signer.as_ref(), ctx.issued_at)?;
    let (prev_leaf_count, prev_peaks) = resolve_worm_index_tail(
        index,
        &trust.checkpoint.tenant_id,
        &trust.checkpoint.stream_id,
        &worker.execution_id,
        ctx.issued_at,
        trust.checkpoint.minimum_leaf_count,
    )
    .await?;

    let signed_wer = ctx.enclave_signer.sign_wer(intent, worker);
    let record_hash = signed_wer.record_hash();
    let prev_peaks_digest: Vec<Digest32> = prev_peaks.iter().copied().map(Digest32).collect();
    let mmr = advance_peaks(prev_leaf_count as u64, &prev_peaks_digest, record_hash)
        .map_err(|e| format!("{e:?}"))?;
    let binding = CheckpointBinding {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_count: mmr.leaf_count,
        mmr_size: mmr.mmr_size,
        root: mmr.root,
        peaks: mmr.peaks,
        profile_digest: Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap()),
        covered_up_to: record_hash,
    };

    let mut checkpoint = SignedCheckpoint::from_binding(
        &binding,
        trust.checkpoint.log_id,
        ctx.issued_at,
        String::new(),
    );
    checkpoint.key_id = ctx.log_signer.key_id().map(ToOwned::to_owned);
    let log_signer = Arc::clone(&ctx.log_signer);
    let cp_signing_bytes = checkpoint.signing_bytes();
    let log_sig = tokio::task::spawn_blocking(move || log_signer.sign(&cp_signing_bytes))
        .await
        .map_err(|e| format!("checkpoint log signing blocking task failed: {e}"))??;
    checkpoint.signature_hex = hex::encode(log_sig);

    let witness_payload = checkpoint.witness_cosign_payload();
    let mut witness_sigs = Vec::with_capacity(ctx.witness_signers.len());
    for ws in &ctx.witness_signers {
        let ws_clone = Arc::clone(ws);
        let payload = witness_payload.clone();
        let pk = ws_clone.public_key();
        let sig = tokio::task::spawn_blocking(move || ws_clone.sign(&payload))
            .await
            .map_err(|e| format!("witness signing blocking task failed: {e}"))??;
        witness_sigs.push(WitnessCosignature {
            public_key: pk,
            signature_hex: hex::encode(sig),
        });
    }
    checkpoint.witness_signatures = witness_sigs;

    let tsa_provider = Arc::clone(&ctx.tsa_provider);
    let cp_for_tsa = checkpoint.clone();
    let ts_proof =
        tokio::task::spawn_blocking(move || tsa_provider.timestamp_checkpoint(&cp_for_tsa))
            .await
            .map_err(|e| format!("TSA timestamp blocking task failed: {e}"))??;
    let external_ts_secs = match &ts_proof {
        TimestampProof::Rfc3161CmsToken { gen_time, .. }
        | TimestampProof::Rfc3161Token { gen_time, .. } => Some(*gen_time),
        TimestampProof::WitnessCosignature { timestamp, .. } => Some(*timestamp),
    };
    checkpoint.timestamp_proof = Some(ts_proof);

    let (root, proof) =
        build_append_root_and_proof_from_peaks(prev_leaf_count, &prev_peaks, &record_hash.0)
            .map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }

    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: prev_leaf_count,
        proof,
        checkpoint,
        tee_attestation: Some(ctx.enclave_signer.attestation().clone()),
    };
    bundle.verify(trust)?;

    let bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    let object_key = format!(
        "{}/{}/{:08}-{}.json",
        trust.checkpoint.tenant_id,
        trust.checkpoint.stream_id,
        bundle.leaf_index,
        bundle.record_hash.to_hex()
    );
    let receipt = store.put_immutable(&object_key, &bytes).await?;
    let readback = store.get_verified(&object_key, &receipt.sha256).await?;
    let decoded: PortableWer = serde_json::from_slice(&readback).map_err(|e| e.to_string())?;
    decoded.verify(trust)?;

    let index_entry = PortableWerIndexEntry {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_index: bundle.leaf_index,
        execution_id: bundle.signed_wer.worker.execution_id.clone(),
        record_hash: bundle.record_hash,
        worm_object_uri: receipt.primary_uri.clone(),
        worm_object_sha256: receipt.sha256,
        checkpoint_root: bundle.checkpoint.root,
        checkpoint_leaf_count: bundle.checkpoint.leaf_count,
        checkpoint_peaks: Some(bundle.checkpoint.peaks.clone()),
        issued_at: bundle.checkpoint.issued_at,
        tee_measurement_pcr: bundle
            .tee_attestation
            .as_ref()
            .map(|a| a.measurement_pcr.clone()),
        witness_count: bundle.checkpoint.witness_signatures.len(),
        external_timestamp_secs: external_ts_secs,
    };
    index.insert_entry(&index_entry).await?;
    Ok((bundle, receipt))
}

struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn verify_sequence(rows: &[PortableWer], trust: &WerTrust) -> Result<()> {
    let mut hashes = Vec::with_capacity(rows.len());
    let mut historical_trust = trust.clone();
    historical_trust.checkpoint.minimum_leaf_count = 1;
    let mut seen_exec_ids = HashSet::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        row.verify(&historical_trust)?;
        if row.leaf_index != idx || row.checkpoint.leaf_count != idx as u64 + 1 {
            return Err("journal sequence mismatch".into());
        }
        if !seen_exec_ids.insert(row.signed_wer.worker.execution_id.as_str()) {
            return Err("duplicate execution ID".into());
        }
        if idx > 0 && rows[idx - 1].checkpoint.issued_at > row.checkpoint.issued_at {
            return Err("checkpoint time regression".into());
        }
        hashes.push(row.record_hash);
        let mmr = rebuild(&hashes).map_err(|e| format!("{e:?}"))?;
        if row.checkpoint.root != mmr.root.0
            || row.checkpoint.peaks != mmr.peaks.iter().map(|p| p.0).collect::<Vec<_>>()
            || row.checkpoint.covered_up_to != row.record_hash.0
        {
            return Err("journal prefix mismatch".into());
        }
    }
    if let Some(last) = rows.last() {
        last.verify(trust)?;
    } else if trust.checkpoint.minimum_leaf_count > 1 {
        return Err("journal below retained floor".into());
    }
    Ok(())
}

/// Read and verify a local JSONL offline verification export.
pub fn read_log(path: &Path, trust: &WerTrust) -> Result<Vec<PortableWer>> {
    if !path.exists() {
        return Ok(vec![]);
    }
    if fs::metadata(path).map_err(|e| e.to_string())?.len() > MAX_LOG_BYTES {
        return Err("journal too large".into());
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err("partial journal tail; manual recovery required".into());
    }
    let mut rows: Vec<PortableWer> = Vec::new();
    for line in raw.lines() {
        if rows.len() >= MAX_LEAVES {
            return Err("journal leaf limit exceeded".into());
        }
        let row: PortableWer = serde_json::from_str(line).map_err(|e| e.to_string())?;
        rows.push(row);
    }
    verify_sequence(&rows, trust)?;
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
async fn build_signed_bundle_from_peaks(
    prev_leaf_count: usize,
    prev_peaks: &[[u8; 32]],
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    trust: &WerTrust,
    issued_at: u64,
    timestamp_provider: Option<&dyn TimestampProvider>,
) -> Result<PortableWer> {
    trust.verify_worker_signer_pinned(worker_signer, issued_at)?;
    trust.verify_log_signer_pinned(log_signer, issued_at)?;

    let mut signed_wer = SignedWer {
        intent,
        worker,
        signature_hex: String::new(),
        key_id: worker_signer.key_id().map(ToOwned::to_owned),
    };
    signed_wer.signature_hex = hex::encode(worker_signer.sign(&signed_wer.signing_bytes()).await?);
    signed_wer.verify_with_trust(trust, issued_at)?;

    let record_hash = signed_wer.record_hash();
    let prev_peaks_digest: Vec<Digest32> = prev_peaks.iter().copied().map(Digest32).collect();
    let mmr = advance_peaks(prev_leaf_count as u64, &prev_peaks_digest, record_hash)
        .map_err(|e| format!("{e:?}"))?;
    let binding = CheckpointBinding {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_count: mmr.leaf_count,
        mmr_size: mmr.mmr_size,
        root: mmr.root,
        peaks: mmr.peaks,
        profile_digest: Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap()),
        covered_up_to: record_hash,
    };
    let mut checkpoint =
        SignedCheckpoint::from_binding(&binding, trust.checkpoint.log_id, issued_at, String::new());
    checkpoint.key_id = log_signer.key_id().map(ToOwned::to_owned);
    checkpoint.signature_hex = hex::encode(log_signer.sign(&checkpoint.signing_bytes()).await?);
    if let Some(tsa) = timestamp_provider {
        checkpoint.timestamp_proof = Some(tsa.timestamp_checkpoint(&checkpoint).await?);
    }

    let (root, proof) =
        build_append_root_and_proof_from_peaks(prev_leaf_count, prev_peaks, &record_hash.0)
            .map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }
    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: prev_leaf_count,
        proof,
        checkpoint,
        tee_attestation: None,
    };
    bundle.verify(trust)?;
    Ok(bundle)
}

/// Legacy local JSONL append for local development fixtures only.
/// Production custody must use `append_worm` with replicated WORM storage,
/// TEE remote attestation, k-of-n external witnesses, and external timestamps.
#[allow(clippy::too_many_arguments)]
async fn build_signed_bundle(
    existing_hashes: &[Digest32],
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    trust: &WerTrust,
    issued_at: u64,
    timestamp_provider: Option<&dyn TimestampProvider>,
) -> Result<PortableWer> {
    trust.verify_worker_signer_pinned(worker_signer, issued_at)?;
    trust.verify_log_signer_pinned(log_signer, issued_at)?;

    let mut signed_wer = SignedWer {
        intent,
        worker,
        signature_hex: String::new(),
        key_id: worker_signer.key_id().map(ToOwned::to_owned),
    };
    signed_wer.signature_hex = hex::encode(worker_signer.sign(&signed_wer.signing_bytes()).await?);
    signed_wer.verify_with_trust(trust, issued_at)?;

    let record_hash = signed_wer.record_hash();
    let mut hashes = Vec::with_capacity(existing_hashes.len() + 1);
    hashes.extend_from_slice(existing_hashes);
    hashes.push(record_hash);
    let mmr = rebuild(&hashes).map_err(|e| format!("{e:?}"))?;
    let binding = CheckpointBinding {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_count: mmr.leaf_count,
        mmr_size: mmr.mmr_size,
        root: mmr.root,
        peaks: mmr.peaks,
        profile_digest: Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap()),
        covered_up_to: record_hash,
    };
    let mut checkpoint =
        SignedCheckpoint::from_binding(&binding, trust.checkpoint.log_id, issued_at, String::new());
    checkpoint.key_id = log_signer.key_id().map(ToOwned::to_owned);
    checkpoint.signature_hex = hex::encode(log_signer.sign(&checkpoint.signing_bytes()).await?);
    if let Some(tsa) = timestamp_provider {
        checkpoint.timestamp_proof = Some(tsa.timestamp_checkpoint(&checkpoint).await?);
    }

    let mut mmr_v2 = Mmr::new();
    for h in &hashes {
        mmr_v2.append(&h.0);
    }
    let (root, proof) = mmr_v2
        .root_and_proof(existing_hashes.len())
        .map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }
    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: existing_hashes.len(),
        proof,
        checkpoint,
        tee_attestation: None,
    };
    bundle.verify(trust)?;
    Ok(bundle)
}

#[allow(clippy::too_many_arguments)]
pub async fn append_with_signer(
    path: &Path,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    trust: &WerTrust,
    issued_at: u64,
    timestamp_provider: Option<&dyn TimestampProvider>,
) -> Result<PortableWer> {
    trust.verify_worker_signer_pinned(worker_signer, issued_at)?;
    trust.verify_log_signer_pinned(log_signer, issued_at)?;

    let lock_path = path.with_extension("lock");
    let _handle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .map_err(|e| format!("journal lock: {e}"))?;
    let _lock = Lock(lock_path);
    let old = read_log(path, trust)?;
    if old.len() >= MAX_LEAVES
        || old
            .iter()
            .any(|r| r.signed_wer.worker.execution_id == worker.execution_id)
    {
        return Err("duplicate execution ID or full journal".into());
    }
    if old
        .last()
        .is_some_and(|r| issued_at < r.checkpoint.issued_at)
    {
        return Err("checkpoint time regression".into());
    }
    let existing_hashes: Vec<Digest32> = old.iter().map(|r| r.record_hash).collect();
    let bundle = build_signed_bundle(
        &existing_hashes,
        intent,
        worker,
        worker_signer,
        log_signer,
        trust,
        issued_at,
        timestamp_provider,
    )
    .await?;
    let mut bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    let existing_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if existing_len + bytes.len() as u64 > MAX_LOG_BYTES {
        return Err("journal too large".into());
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| e.to_string())?;
    let rows = read_log(path, trust)?;
    if rows.last().map(|r| r.record_hash) != Some(bundle.record_hash) {
        return Err("journal readback mismatch".into());
    }
    Ok(bundle)
}

/// Append only after host-side validation. Local-only synchronous wrapper over
/// `append_with_signer` using in-memory `SigningKey` signers and no network I/O.
pub fn append(
    path: &Path,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_key: &SigningKey,
    log_key: &SigningKey,
    trust: &WerTrust,
    issued_at: u64,
) -> Result<PortableWer> {
    use std::future::Future;
    let ws = InMemoryEd25519Signer::new(worker_key.clone());
    let ls = InMemoryEd25519Signer::new(log_key.clone());
    let fut = std::pin::pin!(append_with_signer(
        path, intent, worker, &ws, &ls, trust, issued_at, None
    ));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.poll(&mut cx) {
        std::task::Poll::Ready(res) => res,
        std::task::Poll::Pending => Err("local-only append unexpectedly yielded Pending".into()),
    }
}

/// Append-only PostgreSQL custody store for `PortableWer` bundles and `SignedCheckpoint` entries.
/// Protected by `FORCE ROW LEVEL SECURITY` (`arkhe_assert_tenant()`) and append-only triggers.
pub struct PgPortableWerStore {
    pool: PgPool,
    set_append_role: bool,
}

impl PgPortableWerStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            set_append_role: false,
        }
    }

    pub fn with_append_role(mut self, enabled: bool) -> Self {
        self.set_append_role = enabled;
        self
    }

    fn advisory_lock_key(tenant_id: &str, stream_id: &str) -> i64 {
        let digest = Digest32::blake3(
            b"AKG:WER:PG-STREAM-LOCK:v1\0",
            format!("{tenant_id}\0{stream_id}").as_bytes(),
        );
        i64::from_be_bytes(digest.0[0..8].try_into().expect("8 bytes"))
    }

    /// Sign, timestamp, verify, and durably persist a `PortableWer` and `SignedCheckpoint`
    /// inside an RLS-scoped PostgreSQL transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn append(
        &self,
        intent: WorkIntent,
        worker: WorkerExecutionRecord,
        worker_signer: &dyn WerSigner,
        log_signer: &dyn WerSigner,
        trust: &WerTrust,
        issued_at: u64,
        timestamp_provider: Option<&dyn TimestampProvider>,
    ) -> Result<PortableWer> {
        trust.verify_worker_signer_pinned(worker_signer, issued_at)?;
        trust.verify_log_signer_pinned(log_signer, issued_at)?;

        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        if self.set_append_role {
            sqlx::query("SET LOCAL ROLE arkhe_append")
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        }
        arkhe_sql::tenant::set_tenant(&mut tx, &trust.checkpoint.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let lock_key =
            Self::advisory_lock_key(&trust.checkpoint.tenant_id, &trust.checkpoint.stream_id);
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        // O(1) indexed point queries under the stream advisory lock.
        let duplicate_exec: Option<i32> = sqlx::query_scalar(
            "SELECT 1 \
             FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 AND execution_id = $3 \
             LIMIT 1",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(&worker.execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if duplicate_exec.is_some() {
            return Err("duplicate execution ID".into());
        }

        let latest_record = sqlx::query(
            "SELECT leaf_index, record_hash, issued_at \
             FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index DESC \
             LIMIT 1",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let latest_checkpoint = sqlx::query(
            "SELECT leaf_count, root, covered_up_to, issued_at, checkpoint \
             FROM portable_wer_checkpoints \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_count DESC \
             LIMIT 1",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let (prev_leaf_count, prev_peaks, last_issued_at) = match (latest_record, latest_checkpoint)
        {
            (None, None) => (0usize, Vec::new(), None),
            (Some(rec_row), Some(cp_row)) => {
                let rec_leaf_index: i64 =
                    rec_row.try_get("leaf_index").map_err(|e| e.to_string())?;
                let rec_leaf_u64 = u64::try_from(rec_leaf_index).map_err(|e| e.to_string())?;
                let rec_hash_bytes: Vec<u8> =
                    rec_row.try_get("record_hash").map_err(|e| e.to_string())?;
                let rec_hash: [u8; 32] = rec_hash_bytes
                    .try_into()
                    .map_err(|_| "invalid record_hash length in SQL".to_string())?;
                let rec_issued: i64 = rec_row.try_get("issued_at").map_err(|e| e.to_string())?;
                let rec_issued_u64 = u64::try_from(rec_issued).map_err(|e| e.to_string())?;

                let cp_leaf_count: i64 = cp_row.try_get("leaf_count").map_err(|e| e.to_string())?;
                let cp_leaf_u64 = u64::try_from(cp_leaf_count).map_err(|e| e.to_string())?;
                let cp_root_bytes: Vec<u8> = cp_row.try_get("root").map_err(|e| e.to_string())?;
                let cp_root: [u8; 32] = cp_root_bytes
                    .try_into()
                    .map_err(|_| "invalid checkpoint root length in SQL".to_string())?;
                let cp_covered_bytes: Vec<u8> =
                    cp_row.try_get("covered_up_to").map_err(|e| e.to_string())?;
                let cp_covered: [u8; 32] = cp_covered_bytes
                    .try_into()
                    .map_err(|_| "invalid covered_up_to length in SQL".to_string())?;
                let cp_issued: i64 = cp_row.try_get("issued_at").map_err(|e| e.to_string())?;
                let cp_issued_u64 = u64::try_from(cp_issued).map_err(|e| e.to_string())?;
                let cp_json: serde_json::Value =
                    cp_row.try_get("checkpoint").map_err(|e| e.to_string())?;
                let cp_decoded: SignedCheckpoint =
                    serde_json::from_value(cp_json).map_err(|e| e.to_string())?;

                if rec_leaf_u64 + 1 != cp_leaf_u64
                    || cp_covered != rec_hash
                    || cp_decoded.leaf_count != cp_leaf_u64
                    || cp_decoded.root != cp_root
                    || cp_decoded.peaks.len() != cp_leaf_u64.count_ones() as usize
                {
                    return Err("SQL stream sequence gap detected".into());
                }
                let prev_lc = usize::try_from(cp_leaf_u64).map_err(|e| e.to_string())?;
                (
                    prev_lc,
                    cp_decoded.peaks,
                    Some(rec_issued_u64.max(cp_issued_u64)),
                )
            }
            _ => return Err("SQL stream sequence gap detected".into()),
        };

        if prev_leaf_count >= MAX_LEAVES {
            return Err("journal leaf limit exceeded".into());
        }
        if last_issued_at.is_some_and(|prev| issued_at < prev) {
            return Err("checkpoint time regression".into());
        }
        if (prev_leaf_count as u64 + 1) < trust.checkpoint.minimum_leaf_count {
            return Err("SQL stream below retained floor".into());
        }

        let bundle = build_signed_bundle_from_peaks(
            prev_leaf_count,
            &prev_peaks,
            intent,
            worker,
            worker_signer,
            log_signer,
            trust,
            issued_at,
            timestamp_provider,
        )
        .await?;

        let bundle_json = serde_json::to_value(&bundle).map_err(|e| e.to_string())?;
        let checkpoint_json =
            serde_json::to_value(&bundle.checkpoint).map_err(|e| e.to_string())?;
        let ts_proof_json = bundle
            .checkpoint
            .timestamp_proof
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;

        sqlx::query(
            "INSERT INTO portable_wer_records (\
                tenant_id, stream_id, leaf_index, execution_id, record_hash, \
                intent_digest, worker_digest, worker_key_id, checkpoint_root, issued_at, bundle\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(bundle.leaf_index as i64)
        .bind(&bundle.signed_wer.worker.execution_id)
        .bind(&bundle.record_hash.0[..])
        .bind(&bundle.signed_wer.intent.digest().0[..])
        .bind(&bundle.signed_wer.worker.digest().0[..])
        .bind(&bundle.signed_wer.key_id)
        .bind(&bundle.checkpoint.root[..])
        .bind(bundle.checkpoint.issued_at as i64)
        .bind(&bundle_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        sqlx::query(
            "INSERT INTO portable_wer_checkpoints (\
                tenant_id, stream_id, leaf_count, mmr_size, root, covered_up_to, \
                log_id, log_key_id, issued_at, checkpoint, timestamp_proof\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(bundle.checkpoint.leaf_count as i64)
        .bind(bundle.checkpoint.mmr_size as i64)
        .bind(&bundle.checkpoint.root[..])
        .bind(&bundle.checkpoint.covered_up_to[..])
        .bind(&bundle.checkpoint.log_id[..])
        .bind(&bundle.checkpoint.key_id)
        .bind(bundle.checkpoint.issued_at as i64)
        .bind(&checkpoint_json)
        .bind(&ts_proof_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(bundle)
    }

    /// Assina, solicita carimbo de tempo externo e persiste um `PortableWer` em
    /// PostgreSQL descarregando as chamadas síncronas de KMS/TSA para
    /// `tokio::task::spawn_blocking`.
    #[allow(clippy::too_many_arguments)]
    pub async fn append_with_arcs(
        &self,
        intent: WorkIntent,
        worker: WorkerExecutionRecord,
        worker_signer: Arc<dyn WerSigner>,
        log_signer: Arc<dyn WerSigner>,
        trust: &WerTrust,
        issued_at: u64,
        timestamp_provider: Option<Arc<dyn TimestampProvider>>,
    ) -> Result<PortableWer> {
        trust.verify_worker_signer_pinned(worker_signer.as_ref(), issued_at)?;
        trust.verify_log_signer_pinned(log_signer.as_ref(), issued_at)?;

        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        if self.set_append_role {
            sqlx::query("SET LOCAL ROLE arkhe_append")
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        }
        arkhe_sql::tenant::set_tenant(&mut tx, &trust.checkpoint.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let lock_key =
            Self::advisory_lock_key(&trust.checkpoint.tenant_id, &trust.checkpoint.stream_id);
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        let duplicate_exec: Option<i32> = sqlx::query_scalar(
            "SELECT 1 \
             FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 AND execution_id = $3 \
             LIMIT 1",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(&worker.execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if duplicate_exec.is_some() {
            return Err("duplicate execution ID".into());
        }

        let latest_record = sqlx::query(
            "SELECT leaf_index, record_hash, issued_at \
             FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index DESC \
             LIMIT 1",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let latest_checkpoint = sqlx::query(
            "SELECT leaf_count, root, covered_up_to, issued_at, checkpoint \
             FROM portable_wer_checkpoints \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_count DESC \
             LIMIT 1",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let (prev_leaf_count, prev_peaks, last_issued_at) = match (latest_record, latest_checkpoint)
        {
            (None, None) => (0usize, Vec::new(), None),
            (Some(rec_row), Some(cp_row)) => {
                let rec_leaf_index: i64 =
                    rec_row.try_get("leaf_index").map_err(|e| e.to_string())?;
                let rec_leaf_u64 = u64::try_from(rec_leaf_index).map_err(|e| e.to_string())?;
                let rec_hash_bytes: Vec<u8> =
                    rec_row.try_get("record_hash").map_err(|e| e.to_string())?;
                let rec_hash: [u8; 32] = rec_hash_bytes
                    .try_into()
                    .map_err(|_| "invalid record_hash length in SQL".to_string())?;
                let rec_issued: i64 = rec_row.try_get("issued_at").map_err(|e| e.to_string())?;
                let rec_issued_u64 = u64::try_from(rec_issued).map_err(|e| e.to_string())?;

                let cp_leaf_count: i64 = cp_row.try_get("leaf_count").map_err(|e| e.to_string())?;
                let cp_leaf_u64 = u64::try_from(cp_leaf_count).map_err(|e| e.to_string())?;
                let cp_root_bytes: Vec<u8> = cp_row.try_get("root").map_err(|e| e.to_string())?;
                let cp_root: [u8; 32] = cp_root_bytes
                    .try_into()
                    .map_err(|_| "invalid checkpoint root length in SQL".to_string())?;
                let cp_covered_bytes: Vec<u8> =
                    cp_row.try_get("covered_up_to").map_err(|e| e.to_string())?;
                let cp_covered: [u8; 32] = cp_covered_bytes
                    .try_into()
                    .map_err(|_| "invalid covered_up_to length in SQL".to_string())?;
                let cp_issued: i64 = cp_row.try_get("issued_at").map_err(|e| e.to_string())?;
                let cp_issued_u64 = u64::try_from(cp_issued).map_err(|e| e.to_string())?;
                let cp_json: serde_json::Value =
                    cp_row.try_get("checkpoint").map_err(|e| e.to_string())?;
                let cp_decoded: SignedCheckpoint =
                    serde_json::from_value(cp_json).map_err(|e| e.to_string())?;

                if rec_leaf_u64 + 1 != cp_leaf_u64
                    || cp_covered != rec_hash
                    || cp_decoded.leaf_count != cp_leaf_u64
                    || cp_decoded.root != cp_root
                    || cp_decoded.peaks.len() != cp_leaf_u64.count_ones() as usize
                {
                    return Err("SQL stream sequence gap detected".into());
                }
                let prev_lc = usize::try_from(cp_leaf_u64).map_err(|e| e.to_string())?;
                (
                    prev_lc,
                    cp_decoded.peaks,
                    Some(rec_issued_u64.max(cp_issued_u64)),
                )
            }
            _ => return Err("SQL stream sequence gap detected".into()),
        };

        if prev_leaf_count >= MAX_LEAVES {
            return Err("journal leaf limit exceeded".into());
        }
        if last_issued_at.is_some_and(|prev| issued_at < prev) {
            return Err("checkpoint time regression".into());
        }
        if (prev_leaf_count as u64 + 1) < trust.checkpoint.minimum_leaf_count {
            return Err("SQL stream below retained floor".into());
        }

        let trust_owned = trust.clone();
        let bundle = tokio::task::spawn_blocking(move || {
            build_signed_bundle_from_peaks(
                prev_leaf_count,
                &prev_peaks,
                intent,
                worker,
                worker_signer.as_ref(),
                log_signer.as_ref(),
                &trust_owned,
                issued_at,
                timestamp_provider.as_deref(),
            )
        })
        .await
        .map_err(|e| format!("portable WER signing blocking task failed: {e}"))??;

        let bundle_json = serde_json::to_value(&bundle).map_err(|e| e.to_string())?;
        let checkpoint_json =
            serde_json::to_value(&bundle.checkpoint).map_err(|e| e.to_string())?;
        let ts_proof_json = bundle
            .checkpoint
            .timestamp_proof
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;

        sqlx::query(
            "INSERT INTO portable_wer_records (\
                tenant_id, stream_id, leaf_index, execution_id, record_hash, \
                intent_digest, worker_digest, worker_key_id, checkpoint_root, issued_at, bundle\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(bundle.leaf_index as i64)
        .bind(&bundle.signed_wer.worker.execution_id)
        .bind(&bundle.record_hash.0[..])
        .bind(&bundle.signed_wer.intent.digest().0[..])
        .bind(&bundle.signed_wer.worker.digest().0[..])
        .bind(&bundle.signed_wer.key_id)
        .bind(&bundle.checkpoint.root[..])
        .bind(bundle.checkpoint.issued_at as i64)
        .bind(&bundle_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        sqlx::query(
            "INSERT INTO portable_wer_checkpoints (\
                tenant_id, stream_id, leaf_count, mmr_size, root, covered_up_to, \
                log_id, log_key_id, issued_at, checkpoint, timestamp_proof\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(bundle.checkpoint.leaf_count as i64)
        .bind(bundle.checkpoint.mmr_size as i64)
        .bind(&bundle.checkpoint.root[..])
        .bind(&bundle.checkpoint.covered_up_to[..])
        .bind(&bundle.checkpoint.log_id[..])
        .bind(&bundle.checkpoint.key_id)
        .bind(bundle.checkpoint.issued_at as i64)
        .bind(&checkpoint_json)
        .bind(&ts_proof_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(bundle)
    }

    /// Load and cryptographically verify every `PortableWer` record in the tenant/stream.
    pub async fn load_stream(&self, trust: &WerTrust) -> Result<Vec<PortableWer>> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &trust.checkpoint.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let rows = sqlx::query(
            "SELECT bundle FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index ASC",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        let mut bundles = Vec::with_capacity(rows.len());
        for row in rows {
            let value: serde_json::Value = row.try_get("bundle").map_err(|e| e.to_string())?;
            let bundle: PortableWer = serde_json::from_value(value).map_err(|e| e.to_string())?;
            bundles.push(bundle);
        }
        verify_sequence(&bundles, trust)?;
        Ok(bundles)
    }

    /// Export verified PostgreSQL custody records to a local JSONL file for offline verification only.
    pub async fn export_jsonl(&self, trust: &WerTrust, output_path: &Path) -> Result<usize> {
        let bundles = self.load_stream(trust).await?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)
            .map_err(|e| e.to_string())?;
        for bundle in &bundles {
            let mut line = serde_json::to_vec(bundle).map_err(|e| e.to_string())?;
            line.push(b'\n');
            file.write_all(&line).map_err(|e| e.to_string())?;
        }
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(bundles.len())
    }
}
