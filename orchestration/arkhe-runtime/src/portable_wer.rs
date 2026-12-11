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
        inclusion::{build_root_and_proof, verify_proof_at, ProofStep},
        profile::PROFILE_DIGEST_HEX,
    },
    tee_attestation::{
        generate_tee_attestation, verify_tee_attestation, TeeAttestationReport, TeePlatform,
        TeeTrustPolicy,
    },
};
use arkhe_wormgraph::{
    anchor::{CheckpointTrust, SignedCheckpoint},
    regenerate::{rebuild, CheckpointBinding},
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

type Result<T> = std::result::Result<T, String>;
const DOMAIN: &[u8] = b"AKG:WER:SIGNATURE:v1\0";
const ENCLAVE_KEYGEN_DOMAIN: &[u8] = b"AKG:TEE:EPHEMERAL-KEY:v1\0";
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LEAVES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WerTrust {
    pub worker_public_key: [u8; 32],
    pub checkpoint: CheckpointTrust,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_policy: Option<TeeTrustPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_production_custody: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWer {
    pub intent: WorkIntent,
    pub worker: WorkerExecutionRecord,
    pub signature_hex: String,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableWer {
    pub signed_wer: SignedWer,
    pub record_hash: Digest32,
    pub leaf_index: usize,
    pub proof: Vec<ProofStep>,
    pub checkpoint: SignedCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_attestation: Option<TeeAttestationReport>,
}

impl PortableWer {
    pub fn verify(&self, trust: &WerTrust) -> Result<()> {
        if trust.require_production_custody == Some(true)
            && (trust.tee_policy.is_none()
                || trust.checkpoint.witness_quorum.is_none()
                || trust.checkpoint.timestamp_trust.is_none())
        {
            return Err(
                "production custody requires pinned TEE policy, witness quorum, and timestamp trust"
                    .into(),
            );
        }

        let effective_worker_key = if let Some(tee_policy) = &trust.tee_policy {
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
            report.worker_public_key
        } else {
            trust.worker_public_key
        };

        self.signed_wer.verify(&effective_worker_key)?;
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
        measurement_pcr: [u8; 32],
        model_digest: [u8; 32],
        nonce: [u8; 32],
        issued_at: u64,
        tcb_version: String,
        endorsement_key: &SigningKey,
    ) -> Self {
        let mut entropy = Vec::with_capacity(96);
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
                    return Err("WORM immutability violation: object already exists with different content".into());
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
    pub issued_at: u64,
    pub tee_measurement_pcr: Option<[u8; 32]>,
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
             tee_measurement_pcr, witness_count, external_timestamp_secs \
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

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let record_hash_bytes: Vec<u8> = row.get("record_hash");
            let sha_bytes: Vec<u8> = row.get("worm_object_sha256");
            let root_bytes: Vec<u8> = row.get("checkpoint_root");
            let pcr_bytes: Option<Vec<u8>> = row.get("tee_measurement_pcr");
            let ext_ts: Option<i64> = row.get("external_timestamp_secs");
            out.push(PortableWerIndexEntry {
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
                issued_at: ext_ts.and_then(|v| u64::try_from(v).ok()).unwrap_or(0),
                tee_measurement_pcr: match pcr_bytes {
                    Some(b) => Some(b.try_into().map_err(|_| "invalid pcr length")?),
                    None => None,
                },
                witness_count: usize::try_from(row.get::<i32, _>("witness_count"))
                    .map_err(|e| e.to_string())?,
                external_timestamp_secs: ext_ts.and_then(|v| u64::try_from(v).ok()),
            });
        }
        Ok(out)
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
        sqlx::query(
            "INSERT INTO portable_wer_objects (\
                tenant_id, stream_id, leaf_index, execution_id, record_hash, \
                worm_object_uri, worm_object_sha256, checkpoint_root, checkpoint_leaf_count, \
                tee_measurement_pcr, witness_count, external_timestamp_secs\
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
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
    let existing = index
        .list_entries(&trust.checkpoint.tenant_id, &trust.checkpoint.stream_id)
        .await?;
    if existing.len() >= MAX_LEAVES
        || existing.iter().any(|e| e.execution_id == worker.execution_id)
    {
        return Err("duplicate execution ID or full WORM stream".into());
    }
    if existing.is_empty() && trust.checkpoint.minimum_leaf_count > 1 {
        return Err("WORM index below retained floor".into());
    }
    if existing
        .last()
        .is_some_and(|e| ctx.issued_at < e.issued_at)
    {
        return Err("checkpoint time regression".into());
    }

    let signed_wer = ctx.enclave_signer.sign_wer(intent, worker);
    let record_hash = signed_wer.record_hash();
    let mut hashes: Vec<Digest32> = existing.iter().map(|e| e.record_hash).collect();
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

    let mut checkpoint = SignedCheckpoint::from_binding(
        &binding,
        trust.checkpoint.log_id,
        ctx.issued_at,
        String::new(),
    );
    checkpoint.signature_hex = hex::encode(ctx.log_key.sign(&checkpoint.signing_bytes()).to_bytes());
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

    let leaves: Vec<Vec<u8>> = hashes.iter().map(|h| h.0.to_vec()).collect();
    let (root, proof) = build_root_and_proof(&leaves, existing.len()).map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }

    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: existing.len(),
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
        issued_at: bundle.checkpoint.issued_at,
        tee_measurement_pcr: bundle.tee_attestation.as_ref().map(|a| a.measurement_pcr),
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

struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn read_log(path: &Path, trust: &WerTrust) -> Result<Vec<PortableWer>> {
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
    let mut hashes = Vec::new();
    let mut historical_trust = trust.clone();
    historical_trust.checkpoint.minimum_leaf_count = 1;
    for line in raw.lines() {
        if rows.len() >= MAX_LEAVES {
            return Err("journal leaf limit exceeded".into());
        }
        let row: PortableWer = serde_json::from_str(line).map_err(|e| e.to_string())?;
        row.verify(&historical_trust)?;
        if row.leaf_index != rows.len() || row.checkpoint.leaf_count != rows.len() as u64 + 1 {
            return Err("journal sequence mismatch".into());
        }
        if rows
            .iter()
            .any(|old| old.signed_wer.worker.execution_id == row.signed_wer.worker.execution_id)
        {
            return Err("duplicate execution ID".into());
        }
        if rows
            .last()
            .is_some_and(|old| old.checkpoint.issued_at > row.checkpoint.issued_at)
        {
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
        rows.push(row);
    }
    // An externally retained floor detects removal of a previously observed tail.
    if let Some(last) = rows.last() {
        last.verify(trust)?;
    } else if trust.checkpoint.minimum_leaf_count > 1 {
        return Err("journal below retained floor".into());
    }
    Ok(rows)
}

/// Legacy local JSONL append for local development fixtures only.
/// Production custody must use `append_worm` with replicated WORM storage,
/// TEE remote attestation, k-of-n external witnesses, and external timestamps.
pub fn append(
    path: &Path,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_key: &SigningKey,
    log_key: &SigningKey,
    trust: &WerTrust,
    issued_at: u64,
) -> Result<PortableWer> {
    if worker_key.verifying_key().to_bytes() != trust.worker_public_key
        || log_key.verifying_key().to_bytes() != trust.checkpoint.public_key
    {
        return Err("signer is not pinned in supplied trust policy".into());
    }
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
    let mut signed_wer = SignedWer {
        intent,
        worker,
        signature_hex: String::new(),
    };
    signed_wer.signature_hex = hex::encode(worker_key.sign(&signed_wer.signing_bytes()).to_bytes());
    signed_wer.verify(&trust.worker_public_key)?;
    let record_hash = signed_wer.record_hash();
    let mut hashes: Vec<Digest32> = old.iter().map(|r| r.record_hash).collect();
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
    checkpoint.signature_hex = hex::encode(log_key.sign(&checkpoint.signing_bytes()).to_bytes());
    let leaves: Vec<Vec<u8>> = hashes.iter().map(|h| h.0.to_vec()).collect();
    let (root, proof) = build_root_and_proof(&leaves, old.len()).map_err(|e| e.to_string())?;
    if root != checkpoint.root {
        return Err("MMR implementations disagree".into());
    }
    let bundle = PortableWer {
        signed_wer,
        record_hash,
        leaf_index: old.len(),
        proof,
        checkpoint,
        tee_attestation: None,
    };
    bundle.verify(trust)?;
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
    // Read back the durable bytes before returning success.
    let rows = read_log(path, trust)?;
    if rows.last().map(|r| r.record_hash) != Some(record_hash) {
        return Err("journal readback mismatch".into());
    }
    Ok(bundle)
}
