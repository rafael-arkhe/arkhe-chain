//! Signed WER custody with abstract KMS/HSM signing, multi-key rotation/revocation,
//! external RFC 3161 / witness timestamping, and append-only PostgreSQL persistence.
//! Local JSONL export is retained strictly for offline verification.
use arkhe_core::{
    canonical::encode_value, work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode,
    Digest32,
};
use arkhe_verify_core::mmr::{
    inclusion::{build_root_and_proof, verify_proof_at, ProofStep},
    profile::PROFILE_DIGEST_HEX,
};
use arkhe_wormgraph::{
    anchor::{
        build_rfc3161_tst_info_der, CheckpointTrust, SignedCheckpoint, TimestampProof, TrustedKey,
    },
    regenerate::{rebuild, CheckpointBinding},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

type Result<T> = std::result::Result<T, String>;
const DOMAIN: &[u8] = b"AKG:WER:SIGNATURE:v1\0";
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LEAVES: usize = 100_000;
const MAX_ROTATED_KEYS: usize = 64;

/// Abstract signing boundary for WER and checkpoint keys.
/// Production deployments bind this to an external KMS or HSM rather than raw seed files.
pub trait WerSigner: Send + Sync {
    fn key_id(&self) -> Option<&str>;
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64]>;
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

impl WerSigner for InMemoryEd25519Signer {
    fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn sign(&self, payload: &[u8]) -> Result<[u8; 64]> {
        Ok(self.signing_key.sign(payload).to_bytes())
    }
}

/// Low-level transport backend for KMS/HSM signing providers (Vault Transit, AWS/GCP KMS, PKCS#11).
pub trait KmsSigningBackend: Send + Sync {
    fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64]>;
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

impl WerSigner for KmsHsmSigner {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, payload: &[u8]) -> Result<[u8; 64]> {
        let raw = self.backend.sign_payload(&self.key_id, payload)?;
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

fn run_http_future<F, T>(future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(future))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(future)
    }
}

/// HTTP KMS/HSM signing backend. Never stores raw key material locally; authenticates
/// using an optional bearer token read from an environment variable.
pub struct HttpKmsBackend {
    endpoint_url: String,
    bearer_token_env: Option<String>,
    timeout: Duration,
}

impl HttpKmsBackend {
    pub fn new(endpoint_url: impl Into<String>, bearer_token_env: Option<String>) -> Result<Self> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            timeout: Duration::from_secs(15),
        })
    }
}

#[derive(Deserialize)]
struct HttpKmsSignResponse {
    signature_hex: String,
}

impl KmsSigningBackend for HttpKmsBackend {
    fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64]> {
        let url = self.endpoint_url.clone();
        let token = match &self.bearer_token_env {
            Some(var) => Some(
                std::env::var(var).map_err(|_| format!("missing KMS auth token env var {var}"))?,
            ),
            None => None,
        };
        let timeout = self.timeout;
        let body = json!({
            "key_id": key_id,
            "payload_hex": hex::encode(payload),
        });
        run_http_future(async move {
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .map_err(|e| e.to_string())?;
            let mut req = client.post(&url).json(&body);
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
pub trait TimestampProvider: Send + Sync {
    fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof>;
}

/// RFC 3161 TSA timestamp provider backed by any `WerSigner` (e.g., KMS/HSM TSA key).
pub struct Rfc3161TsaProvider {
    tsa_id: String,
    signer: Arc<dyn WerSigner>,
    serial: AtomicU64,
    clock_offset_secs: i64,
}

impl Rfc3161TsaProvider {
    pub fn new(tsa_id: impl Into<String>, signer: Arc<dyn WerSigner>) -> Self {
        Self {
            tsa_id: tsa_id.into(),
            signer,
            serial: AtomicU64::new(1),
            clock_offset_secs: 0,
        }
    }

    pub fn with_clock_offset(mut self, offset_secs: i64) -> Self {
        self.clock_offset_secs = offset_secs;
        self
    }
}

impl TimestampProvider for Rfc3161TsaProvider {
    fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof> {
        let gen_time = if self.clock_offset_secs >= 0 {
            checkpoint
                .issued_at
                .saturating_add(self.clock_offset_secs as u64)
        } else {
            checkpoint
                .issued_at
                .saturating_sub(self.clock_offset_secs.unsigned_abs())
        };
        let imprint = checkpoint.timestamp_imprint();
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let der = build_rfc3161_tst_info_der(&imprint, serial, gen_time);
        let sig = self
            .signer
            .sign(&SignedCheckpoint::rfc3161_signing_bytes(&der))?;
        Ok(TimestampProof::Rfc3161Token {
            tsa_id: self.tsa_id.clone(),
            token_der_hex: hex::encode(&der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
            tsa_signature_hex: hex::encode(sig),
        })
    }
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

impl TimestampProvider for WitnessTimestampProvider {
    fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof> {
        let ts = checkpoint.issued_at;
        let sig = self.signer.sign(&checkpoint.witness_signing_bytes(ts))?;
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
    timeout: Duration,
}

impl HttpTimestampProvider {
    pub fn new(endpoint_url: impl Into<String>, bearer_token_env: Option<String>) -> Result<Self> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            timeout: Duration::from_secs(15),
        })
    }
}

impl TimestampProvider for HttpTimestampProvider {
    fn timestamp_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<TimestampProof> {
        let url = self.endpoint_url.clone();
        let token = match &self.bearer_token_env {
            Some(var) => Some(
                std::env::var(var).map_err(|_| format!("missing TSA auth token env var {var}"))?,
            ),
            None => None,
        };
        let timeout = self.timeout;
        let body = json!({
            "root_hex": hex::encode(checkpoint.root),
            "log_id_hex": hex::encode(checkpoint.log_id),
            "leaf_count": checkpoint.leaf_count,
            "issued_at": checkpoint.issued_at,
            "timestamp_imprint_hex": hex::encode(checkpoint.timestamp_imprint()),
        });
        run_http_future(async move {
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .map_err(|e| e.to_string())?;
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
    pub checkpoint: CheckpointTrust,
    /// Optional multi-key worker trust set supporting key rotation and time-bounded revocation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_keys: Vec<TrustedKey>,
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
    pub proof: Vec<ProofStep>,
    pub checkpoint: SignedCheckpoint,
}

impl PortableWer {
    pub fn verify(&self, trust: &WerTrust) -> Result<()> {
        self.signed_wer
            .verify_with_trust(trust, self.checkpoint.issued_at)?;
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
        if !verify_proof_at(
            &self.record_hash.0,
            count,
            self.leaf_index,
            &self.proof,
            &self.checkpoint.root,
        )
        .map_err(|e| e.to_string())?
        {
            return Err("MMR inclusion rejected".into());
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn build_signed_bundle(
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
    signed_wer.signature_hex = hex::encode(worker_signer.sign(&signed_wer.signing_bytes())?);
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
    checkpoint.signature_hex = hex::encode(log_signer.sign(&checkpoint.signing_bytes())?);
    if let Some(tsa) = timestamp_provider {
        checkpoint.timestamp_proof = Some(tsa.timestamp_checkpoint(&checkpoint)?);
    }

    let leaves: Vec<Vec<u8>> = hashes.iter().map(|h| h.0.to_vec()).collect();
    let (root, proof) =
        build_root_and_proof(&leaves, existing_hashes.len()).map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }
    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: existing_hashes.len(),
        proof,
        checkpoint,
    };
    bundle.verify(trust)?;
    Ok(bundle)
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

/// Append a signed WER using abstract `WerSigner` implementations and optional external timestamping
/// to a local JSONL file (for offline verification or local development).
#[allow(clippy::too_many_arguments)]
pub fn append_with_signer(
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
    )?;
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

/// Append only after host-side validation. Backwards-compatible wrapper over `append_with_signer`.
pub fn append(
    path: &Path,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_key: &SigningKey,
    log_key: &SigningKey,
    trust: &WerTrust,
    issued_at: u64,
) -> Result<PortableWer> {
    let ws = InMemoryEd25519Signer::new(worker_key.clone());
    let ls = InMemoryEd25519Signer::new(log_key.clone());
    append_with_signer(path, intent, worker, &ws, &ls, trust, issued_at, None)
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

        let existing_rows = sqlx::query(
            "SELECT leaf_index, execution_id, record_hash, issued_at \
             FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index ASC",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if existing_rows.len() >= MAX_LEAVES {
            return Err("journal leaf limit exceeded".into());
        }
        let mut existing_hashes = Vec::with_capacity(existing_rows.len());
        let mut last_issued_at: Option<u64> = None;
        for (expected_idx, row) in existing_rows.iter().enumerate() {
            let leaf_index: i64 = row.try_get("leaf_index").map_err(|e| e.to_string())?;
            if leaf_index != expected_idx as i64 {
                return Err("SQL stream sequence gap detected".into());
            }
            let exec_id: String = row.try_get("execution_id").map_err(|e| e.to_string())?;
            if exec_id == worker.execution_id {
                return Err("duplicate execution ID".into());
            }
            let raw_hash: Vec<u8> = row.try_get("record_hash").map_err(|e| e.to_string())?;
            let hash_arr: [u8; 32] = raw_hash
                .try_into()
                .map_err(|_| "invalid record_hash length in SQL".to_string())?;
            existing_hashes.push(Digest32(hash_arr));
            let row_issued: i64 = row.try_get("issued_at").map_err(|e| e.to_string())?;
            let row_issued_u64 = u64::try_from(row_issued).map_err(|e| e.to_string())?;
            if last_issued_at.is_some_and(|prev| prev > row_issued_u64) {
                return Err("SQL checkpoint time regression".into());
            }
            last_issued_at = Some(row_issued_u64);
        }
        if last_issued_at.is_some_and(|prev| issued_at < prev) {
            return Err("checkpoint time regression".into());
        }
        if (existing_hashes.len() as u64 + 1) < trust.checkpoint.minimum_leaf_count {
            return Err("SQL stream below retained floor".into());
        }

        let bundle = build_signed_bundle(
            &existing_hashes,
            intent,
            worker,
            worker_signer,
            log_signer,
            trust,
            issued_at,
            timestamp_provider,
        )?;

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
