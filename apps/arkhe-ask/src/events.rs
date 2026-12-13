//! At-least-once outbox transport with a durable idempotent proof projection.
//! No answer, query or claim text is sent to Kafka.
use crate::pipeline::CitationProof;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    Digest32,
};
use arkhe_runtime::portable_wer::{
    HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider, TimestampProvider, WerSigner,
};
use arkhe_wormgraph::regenerate::PROFILE_DIGEST_HEX;
use arkhe_wormgraph::{
    anchor::{CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust},
    regenerate::{rebuild, CheckpointBinding},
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
use sqlx::PgPool;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::Instrument;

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
        let hash = Digest32::blake3(b"AKG:ASK:EVENT:v1\0", &bytes);
        Ok(EvidenceEnvelope {
            record_hash: hash,
            kind: "ask.citation.verified.v1".into(),
            subject: self.proof.record_digest,
            payload_digest: hash,
            policy_digest,
            causal_parents: vec![],
        })
    }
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
        let kms_backend = Arc::new(HttpKmsBackend::new(kms_url, kms_token_env)?);
        let signer: Arc<dyn WerSigner> =
            Arc::new(KmsHsmSigner::new(kms_key_id, kms_pk, kms_backend)?);

        let tsa_url = std::env::var("ARKHE_ASK_TSA_URL")
            .map_err(|_| "ARKHE_ASK_TSA_URL is required for production custody")?;
        let tsa_id = std::env::var("ARKHE_ASK_TSA_ID").unwrap_or_else(|_| "arkhe-ask-tsa@1".into());
        let tsa_token_env = std::env::var("ARKHE_ASK_TSA_TOKEN_ENV")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let tsa_provider: Arc<dyn TimestampProvider> =
            Arc::new(Rfc3161TsaProvider::new(tsa_id, tsa_url, tsa_token_env)?);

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
    /// RFC 3161 CMS-timestamped retrieval checkpoint over `existing_hashes + [envelope.record_hash]`.
    ///
    /// Fails closed if KMS signing, RFC 3161 TSA timestamping, or offline verification fails.
    /// Never transmits raw query, answer, or claim text outside `arkhe-ask`.
    pub fn seal_event(
        &self,
        event: &VerifiedEvent,
        existing_hashes: &[Digest32],
        issued_at: u64,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        let envelope = event.envelope_with_policy(Some(self.policy_digest))?;
        let mut hashes = Vec::with_capacity(existing_hashes.len() + 1);
        hashes.extend_from_slice(existing_hashes);
        hashes.push(envelope.record_hash);

        let mmr = rebuild(&hashes).map_err(|e| format!("MMR rebuild failed: {e:?}"))?;
        let profile_digest = Digest32(
            hex::decode(PROFILE_DIGEST_HEX)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "invalid MMR profile digest length".to_string())?,
        );
        let binding = CheckpointBinding {
            tenant_id: self.trust.tenant_id.clone(),
            stream_id: self.trust.stream_id.clone(),
            leaf_count: mmr.leaf_count,
            mmr_size: mmr.mmr_size,
            root: mmr.root,
            peaks: mmr.peaks,
            profile_digest,
            covered_up_to: envelope.record_hash,
        };
        let mut checkpoint =
            SignedCheckpoint::from_binding(&binding, self.trust.log_id, issued_at, String::new());
        checkpoint.key_id = self.signer.key_id().map(ToOwned::to_owned);
        checkpoint.signature_hex = hex::encode(self.signer.sign(&checkpoint.signing_bytes())?);
        let ts_proof = self.tsa_provider.timestamp_checkpoint(&checkpoint)?;
        checkpoint.timestamp_proof = Some(ts_proof);

        checkpoint
            .verify(&checkpoint.binding(), &self.trust)
            .map_err(|e| {
                format!(
                    "sealed checkpoint failed offline custody verification: {}",
                    e.0
                )
            })?;

        let custody_proof = AskAnchorCustodyProof {
            policy_digest_hex: self.policy_digest.to_hex(),
            envelope_hash_hex: envelope.record_hash.to_hex(),
            checkpoint,
            rekor_witness: None,
        };
        Ok((envelope, custody_proof))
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
    /// invalid KMS signatures, invalid/non-CMS RFC 3161 timestamps, or invalid Rekor witnesses.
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
        if proof.envelope_hash_hex != envelope.record_hash.to_hex()
            || proof.checkpoint.covered_up_to != envelope.record_hash.0
        {
            return Err("replayed anchor rejected: custody_proof envelope hash mismatch".into());
        }
        proof
            .checkpoint
            .verify(&proof.checkpoint.binding(), &self.trust)
            .map_err(|e| format!("replayed anchor custody verification failed: {}", e.0))?;
        if let Some(ref witness) = proof.rekor_witness {
            let digest = Self::checkpoint_sha256(&proof.checkpoint);
            arkhe_chain::verify_live_witness_rekor_log(&digest, witness)
                .map_err(|e| format!("replayed anchor Rekor witness verification failed: {e}"))?;
        }
        Ok(())
    }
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
}

/// In-memory synchronous custody journal backed by [`AskCustodyConfig`] and an optional
/// [`arkhe_chain::RekorSubmitter`]. Seals custody proofs synchronously during `/v1/ask`
/// without requiring Kafka or an external database daemon.
pub struct InMemoryCustodyJournal {
    custody: Arc<AskCustodyConfig>,
    rekor: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
    hashes: tokio::sync::Mutex<Vec<Digest32>>,
}

impl InMemoryCustodyJournal {
    pub fn new(custody: Arc<AskCustodyConfig>) -> Self {
        Self {
            custody,
            rekor: None,
            hashes: tokio::sync::Mutex::new(Vec::new()),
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
        let mut hashes = self.hashes.lock().await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        let (envelope, mut custody_proof) = self.custody.seal_event(&event, &hashes, now)?;
        if let Some(ref rekor) = self.rekor {
            let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
            let witness = rekor
                .submit_digest(&digest)
                .await
                .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
            custody_proof.rekor_witness = Some(witness);
        }
        hashes.push(envelope.record_hash);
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
}

#[async_trait]
pub trait EventPublisher: Send + Sync {
    async fn publish(&self, event: &VerifiedEvent) -> Result<(), String>;
}

pub struct PgProofJournal {
    pool: PgPool,
    pub graph: Arc<WormGraph>,
    custody: Option<Arc<AskCustodyConfig>>,
    rekor: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
}
impl PgProofJournal {
    pub async fn connect(pool: PgPool) -> Result<Self, String> {
        Self::connect_with_custody(pool, None).await
    }

    pub async fn connect_with_custody(
        pool: PgPool,
        custody: Option<Arc<AskCustodyConfig>>,
    ) -> Result<Self, String> {
        crate::providers::pgvector::run_migrations_if_privileged(&pool).await?;
        let graph = Arc::new(WormGraph::new());
        let rows: Vec<(serde_json::Value, Option<String>, Option<serde_json::Value>)> =
            sqlx::query_as(
                "SELECT envelope, policy_digest, custody_proof \
                 FROM ask_proof_anchors \
                 ORDER BY anchored_at ASC, event_id ASC",
            )
            .fetch_all(&pool)
            .await
            .map_err(|e| e.to_string())?;
        for (value, policy_col, proof_val) in rows {
            let envelope: EvidenceEnvelope =
                serde_json::from_value(value).map_err(|e| e.to_string())?;
            if let Some(ref cfg) = custody {
                let parsed_proof: Option<AskAnchorCustodyProof> = proof_val
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("malformed custody_proof JSON on replay: {e}"))?;
                cfg.verify_replayed_anchor(
                    &envelope,
                    policy_col.as_deref(),
                    parsed_proof.as_ref(),
                )?;
            }
            graph.append_verified(envelope).await?;
        }
        Ok(Self {
            pool,
            graph,
            custody,
            rekor: None,
        })
    }

    pub fn with_rekor_submitter(mut self, rekor: Arc<dyn arkhe_chain::RekorSubmitter>) -> Self {
        self.rekor = Some(rekor);
        self
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Count unpublished rows currently pending in `ask_verified_outbox`.
    pub async fn pending_outbox_count(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM ask_verified_outbox WHERE published_at IS NULL")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(count.max(0) as u64)
    }

    /// Deprecated: synchronous sealing on the `/v1/ask` request path holds open PostgreSQL
    /// transactions across KMS, TSA, and Rekor I/O. Use [`Self::enqueue_with_receipt`]
    /// together with the background [`crate::custody::BatchSealer`] instead.
    #[deprecated(
        note = "synchronous sealing on the request path is deprecated; use enqueue_with_receipt and BatchSealer instead"
    )]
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

        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(&event.proof.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let outbox_res = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context)
            VALUES($1,$2,$3,$4) ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
            WHERE ask_verified_outbox.payload=EXCLUDED.payload
                AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(&payload)
        .bind(&trace_ctx)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if outbox_res.rows_affected() != 1 {
            return Err("event id bound to different payload".into());
        }

        if let Some(ref cfg) = self.custody {
            let existing: Vec<(serde_json::Value,)> = sqlx::query_as(
                "SELECT envelope FROM ask_proof_anchors \
                 WHERE event_id <> $1 \
                 ORDER BY anchored_at ASC, event_id ASC",
            )
            .bind(&event.event_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            let mut existing_hashes = Vec::with_capacity(existing.len());
            for (env_val,) in existing {
                let env: EvidenceEnvelope =
                    serde_json::from_value(env_val).map_err(|e| e.to_string())?;
                existing_hashes.push(env.record_hash);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "system clock before unix epoch".to_string())?
                .as_secs();
            let (envelope, mut custody_proof) = cfg.seal_event(&event, &existing_hashes, now)?;
            if let Some(ref rekor) = self.rekor {
                let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
                let witness = rekor
                    .submit_digest(&digest)
                    .await
                    .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
                custody_proof.rekor_witness = Some(witness);
            }
            let policy_hex = cfg.policy_digest.to_hex();
            let env_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
            let proof_json = serde_json::to_value(&custody_proof).map_err(|e| e.to_string())?;
            let anchor_res = sqlx::query(
                "INSERT INTO ask_proof_anchors(event_id,payload,envelope,policy_digest,custody_proof) \
                 VALUES($1,$2,$3,$4,$5) \
                 ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
                 WHERE ask_proof_anchors.payload=EXCLUDED.payload \
                   AND ask_proof_anchors.envelope=EXCLUDED.envelope \
                   AND ask_proof_anchors.policy_digest=EXCLUDED.policy_digest",
            )
            .bind(&event.event_id)
            .bind(&payload)
            .bind(&env_json)
            .bind(&policy_hex)
            .bind(&proof_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if anchor_res.rows_affected() != 1 {
                return Err("anchor id collision".into());
            }
            tx.commit().await.map_err(|e| e.to_string())?;
            self.graph.append_verified(envelope).await?;
            return Ok(Some(custody_proof));
        }

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(None)
    }

    pub async fn enqueue(&self, event: &VerifiedEvent) -> Result<(), String> {
        event.envelope()?;
        if event.proof.tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let payload = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let trace_context =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(&event.proof.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let result = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context)
            VALUES($1,$2,$3,$4) ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
            WHERE ask_verified_outbox.payload=EXCLUDED.payload
                AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(payload)
        .bind(trace_context)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if result.rows_affected() != 1 {
            return Err("event id bound to different payload".into());
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically enqueue a verified event in `ask_verified_outbox` and persist
    /// its initial `pending` custody receipt row in `ask_custody_receipts`.
    /// Commits only local PostgreSQL writes and never waits on external KMS/TSA/Rekor RPCs.
    pub async fn enqueue_with_receipt(&self, event: &VerifiedEvent) -> Result<(), String> {
        let policy_digest = self.custody.as_ref().map(|c| c.policy_digest);
        let envelope = event.envelope_with_policy(policy_digest)?;
        if event.proof.tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let payload = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let envelope_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
        let trace_ctx =
            serde_json::to_value(crate::telemetry::capture_context()).map_err(|e| e.to_string())?;

        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(&event.proof.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let outbox_res = sqlx::query(
            "INSERT INTO ask_verified_outbox(event_id,tenant_id,payload,trace_context)
             VALUES($1,$2,$3,$4) ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id
             WHERE ask_verified_outbox.payload=EXCLUDED.payload
               AND ask_verified_outbox.tenant_id=EXCLUDED.tenant_id",
        )
        .bind(&event.event_id)
        .bind(&event.proof.tenant_id)
        .bind(&payload)
        .bind(trace_ctx)
        .execute(&mut *tx)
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
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if receipt_res.rows_affected() != 1 {
            return Err("custody receipt id bound to different payload".into());
        }

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Claim one pending outbox row with a short lease, publish to Kafka completely
    /// outside any PostgreSQL transaction, then finalize `published_at` (or release
    /// the lease on transient failure) in a second short transaction.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.relay")]
    pub async fn relay_once(&self, publisher: &dyn EventPublisher) -> Result<bool, String> {
        const LEASE_DURATION_SECS: f64 = 30.0;
        let lease_owner = uuid::Uuid::new_v4().to_string();

        // Phase 1: Short transaction to claim a single unleased/expired outbox row.
        let claimed: Option<(String, serde_json::Value, serde_json::Value)> = {
            let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
            sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
            let row: Option<(String, serde_json::Value, serde_json::Value)> = sqlx::query_as(
                "WITH claim AS ( \
                    SELECT event_id \
                    FROM ask_verified_outbox \
                    WHERE published_at IS NULL \
                      AND (lease_expires_at IS NULL OR lease_expires_at <= now()) \
                    ORDER BY created_at ASC, event_id ASC \
                    FOR UPDATE SKIP LOCKED \
                    LIMIT 1 \
                 ) \
                 UPDATE ask_verified_outbox o \
                 SET lease_expires_at = now() + make_interval(secs => $1), \
                     lease_owner = $2 \
                 FROM claim \
                 WHERE o.event_id = claim.event_id \
                 RETURNING o.event_id, o.payload, o.trace_context",
            )
            .bind(LEASE_DURATION_SECS)
            .bind(&lease_owner)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            row
        };

        let Some((id, value, context)) = claimed else {
            return Ok(false);
        };

        // Phase 2: Publish to Kafka with ZERO PostgreSQL transactions open.
        let publish_result: Result<(), String> = async {
            let event: VerifiedEvent = serde_json::from_value(value).map_err(|e| e.to_string())?;
            let context: HashMap<String, String> =
                serde_json::from_value(context).map_err(|e| e.to_string())?;
            let span = tracing::info_span!(
                "arkhe.ask.proof.publish",
                otel.kind = "producer",
                messaging.system = "kafka"
            );
            crate::telemetry::restore_parent(&span, &context);
            tokio::time::timeout(
                Duration::from_secs(10),
                publisher.publish(&event).instrument(span),
            )
            .await
            .map_err(|_| "Kafka publish timed out".to_string())??;
            Ok(())
        }
        .await;

        // Phase 3: Short transaction to mark published or release lease on failure.
        match publish_result {
            Ok(()) => {
                let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
                sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                sqlx::query(
                    "UPDATE ask_verified_outbox \
                     SET published_at = now(), lease_expires_at = NULL, lease_owner = NULL \
                     WHERE event_id = $1 AND lease_owner = $2",
                )
                .bind(&id)
                .bind(&lease_owner)
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(true)
            }
            Err(err) => {
                if let Ok(mut tx) = self.pool.begin().await {
                    let _ = sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
                        .execute(&mut *tx)
                        .await;
                    let _ = sqlx::query(
                        "UPDATE ask_verified_outbox \
                         SET lease_expires_at = NULL, lease_owner = NULL \
                         WHERE event_id = $1 AND lease_owner = $2 AND published_at IS NULL",
                    )
                    .bind(&id)
                    .bind(&lease_owner)
                    .execute(&mut *tx)
                    .await;
                    let _ = tx.commit().await;
                }
                Err(err)
            }
        }
    }

    /// Verify whether `event` is admitted by `ask_verified_outbox` using a short,
    /// tenant-scoped read transaction. Returns `Ok(true)` if admitted, `Ok(false)` if not.
    async fn is_outbox_admitted(&self, event: &VerifiedEvent) -> Result<bool, String> {
        let value = serde_json::to_value(event).map_err(|e| e.to_string())?;
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(&event.proof.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let expected: Option<(String, serde_json::Value)> =
            sqlx::query_as("SELECT tenant_id,payload FROM ask_verified_outbox WHERE event_id=$1")
                .bind(&event.event_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(expected == Some((event.proof.tenant_id.clone(), value)))
    }

    /// Advance the durable per-partition Kafka cursor in a short transaction.
    async fn advance_cursor(
        &self,
        topic: &str,
        partition: i32,
        next_offset: i64,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query(
            "UPDATE ask_kafka_cursors \
             SET next_offset = GREATEST(next_offset, $3) \
             WHERE topic = $1 AND partition = $2",
        )
        .bind(topic)
        .bind(partition)
        .bind(next_offset)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Seal (if custody is enabled) completely outside any PostgreSQL transaction,
    /// then commit the proof anchor and durable partition cursor in a short transaction.
    async fn anchor_and_advance_cursor(
        &self,
        topic: &str,
        partition: i32,
        next_offset: i64,
        event: &VerifiedEvent,
    ) -> Result<EvidenceEnvelope, String> {
        let value = serde_json::to_value(event).map_err(|e| e.to_string())?;

        if let Some(ref cfg) = self.custody {
            // Short read to check if already anchored or fetch existing hashes.
            let already_anchored: Option<(serde_json::Value, serde_json::Value, Option<String>)> =
                sqlx::query_as(
                    "SELECT payload, envelope, policy_digest \
                     FROM ask_proof_anchors WHERE event_id=$1",
                )
                .bind(&event.event_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| e.to_string())?;

            if let Some((stored_payload, stored_env, stored_policy)) = already_anchored {
                let policy_hex = cfg.policy_digest.to_hex();
                if stored_payload != value || stored_policy.as_deref() != Some(policy_hex.as_str())
                {
                    return Err("anchor id collision".into());
                }
                let envelope: EvidenceEnvelope =
                    serde_json::from_value(stored_env).map_err(|e| e.to_string())?;
                self.advance_cursor(topic, partition, next_offset).await?;
                return Ok(envelope);
            }

            let existing: Vec<(serde_json::Value,)> = sqlx::query_as(
                "SELECT envelope FROM ask_proof_anchors \
                 WHERE event_id <> $1 \
                 ORDER BY anchored_at ASC, event_id ASC",
            )
            .bind(&event.event_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
            let mut existing_hashes = Vec::with_capacity(existing.len());
            for (env_val,) in existing {
                let env: EvidenceEnvelope =
                    serde_json::from_value(env_val).map_err(|e| e.to_string())?;
                existing_hashes.push(env.record_hash);
            }

            // Execute KMS + RFC 3161 TSA + optional Rekor completely outside any DB transaction.
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "system clock before unix epoch".to_string())?
                .as_secs();
            let cfg_clone = Arc::clone(cfg);
            let event_clone = event.clone();
            let (envelope, mut custody_proof) = tokio::task::spawn_blocking(move || {
                cfg_clone.seal_event(&event_clone, &existing_hashes, now)
            })
            .await
            .map_err(|e| format!("custody seal task failed: {e}"))??;

            if let Some(ref rekor) = self.rekor {
                let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
                let witness = rekor
                    .submit_digest(&digest)
                    .await
                    .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
                custody_proof.rekor_witness = Some(witness);
            }

            let policy_hex = cfg.policy_digest.to_hex();
            let env_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
            let proof_json = serde_json::to_value(&custody_proof).map_err(|e| e.to_string())?;

            let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
            let result = sqlx::query(
                "INSERT INTO ask_proof_anchors(event_id,payload,envelope,policy_digest,custody_proof) \
                 VALUES($1,$2,$3,$4,$5) \
                 ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
                 WHERE ask_proof_anchors.payload=EXCLUDED.payload \
                   AND ask_proof_anchors.envelope=EXCLUDED.envelope \
                   AND ask_proof_anchors.policy_digest=EXCLUDED.policy_digest",
            )
            .bind(&event.event_id)
            .bind(value)
            .bind(env_json)
            .bind(policy_hex)
            .bind(proof_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if result.rows_affected() != 1 {
                return Err("anchor id collision".into());
            }
            sqlx::query(
                "UPDATE ask_kafka_cursors \
                 SET next_offset = GREATEST(next_offset, $3) \
                 WHERE topic = $1 AND partition = $2",
            )
            .bind(topic)
            .bind(partition)
            .bind(next_offset)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            return Ok(envelope);
        }

        let envelope = event.envelope()?;
        let env_json = serde_json::to_value(&envelope).map_err(|e| e.to_string())?;
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let result = sqlx::query(
            "INSERT INTO ask_proof_anchors(event_id,payload,envelope) VALUES($1,$2,$3) \
             ON CONFLICT(event_id) DO UPDATE SET event_id=EXCLUDED.event_id \
             WHERE ask_proof_anchors.payload=EXCLUDED.payload AND ask_proof_anchors.envelope=EXCLUDED.envelope",
        )
        .bind(&event.event_id)
        .bind(value)
        .bind(env_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if result.rows_affected() != 1 {
            return Err("anchor id collision".into());
        }
        sqlx::query(
            "UPDATE ask_kafka_cursors \
             SET next_offset = GREATEST(next_offset, $3) \
             WHERE topic = $1 AND partition = $2",
        )
        .bind(topic)
        .bind(partition)
        .bind(next_offset)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(envelope)
    }

    /// Consume records across all partitions of `bus` without holding open PostgreSQL
    /// transactions during Kafka RPCs, DLQ writes, or custody sealing.
    ///
    /// Permanent poison-pill records (tombstone, malformed JSON, key mismatch, invalid event,
    /// or unadmitted outbox event) are published to `<topic>.dlq` with diagnostic headers
    /// (`x-dlq-reason`, `x-source-partition`, `x-source-offset`) before advancing the durable
    /// partition cursor. DLQ publication failures return `Err` without advancing the cursor.
    #[tracing::instrument(skip_all, name = "arkhe.ask.proof.poll")]
    pub async fn consume_once(&self, bus: &KafkaBus) -> Result<usize, String> {
        self.consume_once_with_dlq(bus, bus).await
    }

    /// Same as [`Self::consume_once`] with an injectable [`DlqPublisher`] for deterministic
    /// testing of DLQ publication failure semantics.
    pub async fn consume_once_with_dlq(
        &self,
        bus: &KafkaBus,
        dlq: &dyn DlqPublisher,
    ) -> Result<usize, String> {
        let mut total_processed = 0usize;
        let mut total_lag = 0u64;

        for (&partition_id, partition_client) in &bus.partitions {
            // Phase 1: Short cursor read (no long-held FOR UPDATE lock).
            sqlx::query(
                "INSERT INTO ask_kafka_cursors(topic, partition, next_offset) \
                 VALUES($1, $2, 0) ON CONFLICT DO NOTHING",
            )
            .bind(&bus.topic)
            .bind(partition_id)
            .execute(&self.pool)
            .await
            .map_err(|e| e.to_string())?;

            let (offset,): (i64,) = sqlx::query_as(
                "SELECT next_offset FROM ask_kafka_cursors WHERE topic=$1 AND partition=$2",
            )
            .bind(&bus.topic)
            .bind(partition_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| e.to_string())?;

            // Phase 2: Kafka offset & record fetch completely outside any DB transaction.
            let earliest = tokio::time::timeout(
                Duration::from_secs(10),
                partition_client.get_offset(OffsetAt::Earliest),
            )
            .await
            .map_err(|_| "Kafka offset timed out")?
            .map_err(|e| e.to_string())?;
            if offset < earliest {
                return Err(format!(
                    "Kafka retention gap on partition {partition_id}; manual replay required"
                ));
            }
            let (records, high_watermark) = tokio::time::timeout(
                Duration::from_secs(10),
                partition_client.fetch_records(offset, 1..1_048_576, 100),
            )
            .await
            .map_err(|_| "Kafka fetch timed out")?
            .map_err(|e| e.to_string())?;

            let mut next = offset;
            for record in &records {
                let record_next = record
                    .offset
                    .checked_add(1)
                    .ok_or("Kafka offset overflow")?;

                // Classify permanent poison pills before touching ask_proof_anchors.
                let parsed: Result<VerifiedEvent, &'static str> = match record.record.value.as_ref()
                {
                    None => Err("tombstone"),
                    Some(raw) => match serde_json::from_slice::<VerifiedEvent>(raw) {
                        Err(_) => Err("malformed_json"),
                        Ok(event) => {
                            if record.record.key.as_deref() != Some(event.event_id.as_bytes()) {
                                Err("key_mismatch")
                            } else if event.envelope().is_err() {
                                Err("invalid_event")
                            } else {
                                Ok(event)
                            }
                        }
                    },
                };

                let event = match parsed {
                    Ok(ev) => ev,
                    Err(reason) => {
                        // Publish to DLQ outside any DB transaction; only advance cursor after ACK.
                        dlq.publish_dlq(
                            partition_id,
                            record.offset,
                            reason,
                            record.record.key.clone(),
                            record.record.value.clone(),
                        )
                        .await?;
                        crate::telemetry::record_kafka_dlq_published(reason);
                        self.advance_cursor(&bus.topic, partition_id, record_next)
                            .await?;
                        next = record_next;
                        total_processed += 1;
                        continue;
                    }
                };

                // Check outbox admission in a short tenant-scoped read tx.
                if !self.is_outbox_admitted(&event).await? {
                    let reason = "unadmitted_outbox";
                    dlq.publish_dlq(
                        partition_id,
                        record.offset,
                        reason,
                        record.record.key.clone(),
                        record.record.value.clone(),
                    )
                    .await?;
                    crate::telemetry::record_kafka_dlq_published(reason);
                    self.advance_cursor(&bus.topic, partition_id, record_next)
                        .await?;
                    next = record_next;
                    total_processed += 1;
                    continue;
                }

                let context: HashMap<String, String> = record
                    .record
                    .headers
                    .iter()
                    .filter(|(k, v)| {
                        matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512
                    })
                    .filter_map(|(k, v)| String::from_utf8(v.clone()).ok().map(|v| (k.clone(), v)))
                    .collect();
                let consumer = tracing::info_span!(
                    "arkhe.ask.proof.consume",
                    otel.kind = "consumer",
                    messaging.system = "kafka"
                );
                crate::telemetry::restore_parent(&consumer, &context);
                let anchor = tracing::info_span!(parent: &consumer, "arkhe.ask.proof.anchor");
                let envelope = self
                    .anchor_and_advance_cursor(&bus.topic, partition_id, record_next, &event)
                    .instrument(anchor)
                    .await?;
                self.graph.append_verified(envelope).await?;
                next = record_next;
                total_processed += 1;
            }

            let partition_lag = high_watermark.saturating_sub(next).max(0) as u64;
            crate::telemetry::record_kafka_partition_offset_lag(partition_id, partition_lag);
            total_lag = total_lag.saturating_add(partition_lag);
        }

        crate::telemetry::record_kafka_consumer_offset_lag(total_lag);
        Ok(total_processed)
    }

    /// Compute aggregate and per-partition non-negative offset lag across all partitions.
    pub async fn kafka_offset_lag(&self, bus: &KafkaBus) -> Result<u64, String> {
        let mut total_lag = 0u64;
        for (&partition_id, partition_client) in &bus.partitions {
            let cursor: Option<(i64,)> = sqlx::query_as(
                "SELECT next_offset FROM ask_kafka_cursors WHERE topic=$1 AND partition=$2",
            )
            .bind(&bus.topic)
            .bind(partition_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
            let next_offset = cursor.map(|(offset,)| offset).unwrap_or(0);
            let latest = tokio::time::timeout(
                Duration::from_secs(10),
                partition_client.get_offset(OffsetAt::Latest),
            )
            .await
            .map_err(|_| "Kafka latest offset timed out")?
            .map_err(|e| e.to_string())?;
            let lag = latest.saturating_sub(next_offset).max(0) as u64;
            crate::telemetry::record_kafka_partition_offset_lag(partition_id, lag);
            total_lag = total_lag.saturating_add(lag);
        }
        Ok(total_lag)
    }
}

/// Low-cardinality lag snapshot emitted after each successful outbox worker tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboxTickMetrics {
    pub pending_outbox_rows: u64,
    pub kafka_offset_lag: u64,
}

/// Abstract driver for the supervised proof outbox relay/consumer loop.
#[async_trait]
pub trait OutboxWorkerDriver: Send + Sync {
    type Session: Send + Sync;

    async fn connect(&self) -> Result<Self::Session, String>;
    async fn tick(&self, session: &Self::Session) -> Result<OutboxTickMetrics, String>;
}

/// Production driver backed by [`PgProofJournal`] and [`KafkaBus`].
pub struct PgKafkaOutboxDriver {
    journal: Arc<PgProofJournal>,
    brokers: Vec<String>,
    topic: String,
    readiness_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl PgKafkaOutboxDriver {
    pub fn new(journal: Arc<PgProofJournal>, brokers: Vec<String>, topic: String) -> Self {
        Self {
            journal,
            brokers,
            topic,
            readiness_flag: None,
        }
    }

    pub fn with_readiness_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.readiness_flag = Some(flag);
        self
    }

    fn set_ready(&self, ready: bool) {
        if let Some(flag) = &self.readiness_flag {
            flag.store(ready, std::sync::atomic::Ordering::Release);
        }
    }
}

#[async_trait]
impl OutboxWorkerDriver for PgKafkaOutboxDriver {
    type Session = KafkaBus;

    async fn connect(&self) -> Result<Self::Session, String> {
        match KafkaBus::connect(self.brokers.clone(), self.topic.clone()).await {
            Ok(bus) => {
                self.set_ready(true);
                Ok(bus)
            }
            Err(err) => {
                self.set_ready(false);
                Err(err)
            }
        }
    }

    async fn tick(&self, bus: &Self::Session) -> Result<OutboxTickMetrics, String> {
        let res = async {
            self.journal.relay_once(bus).await?;
            self.journal.consume_once(bus).await?;
            let pending_outbox_rows = self.journal.pending_outbox_count().await?;
            let kafka_offset_lag = self.journal.kafka_offset_lag(bus).await?;
            Ok(OutboxTickMetrics {
                pending_outbox_rows,
                kafka_offset_lag,
            })
        }
        .await;
        self.set_ready(res.is_ok());
        res
    }
}

/// Run the proof outbox relay and consumer loop under [`arkhe_supervisor`] with
/// capped exponential backoff, structured `tracing` events, low-cardinality
/// Prometheus lag/retry metrics, and graceful shutdown drain.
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
                while !shutdown.is_cancelled() {
                    match driver.tick(&bus).await {
                        Ok(snapshot) => {
                            backoff_state.reset();
                            crate::telemetry::record_outbox_pending_rows(
                                snapshot.pending_outbox_rows,
                            );
                            crate::telemetry::record_kafka_consumer_offset_lag(
                                snapshot.kafka_offset_lag,
                            );
                            if backoff.sleep_or_shutdown(poll_interval, &shutdown).await {
                                break;
                            }
                        }
                        Err(err) => {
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
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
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
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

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
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
            "SELECT receipt_id, tenant_id, payload \
             FROM ask_custody_receipts \
             WHERE status = 'pending' \
             ORDER BY created_at ASC, receipt_id ASC \
             LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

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
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let checkpoint_json = serde_json::to_value(&batch.checkpoint).map_err(|e| e.to_string())?;
        let rekor_json = batch
            .rekor_witness
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        sqlx::query(
            "INSERT INTO ask_custody_batches( \
                batch_id, status, policy_digest, leaf_count, checkpoint, \
                ots_proof_hex, ots_pending_commitment_hex, ots_calendar_url, \
                ots_bitcoin_block_height, ots_bitcoin_merkle_root_hex, rekor_witness, anchored_at \
             ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                CASE WHEN $2 = 'anchored' THEN now() ELSE NULL END)",
        )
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
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        for update in updates {
            let env_json = serde_json::to_value(&update.envelope).map_err(|e| e.to_string())?;
            let steps_json =
                serde_json::to_value(&update.mmr_inclusion_steps).map_err(|e| e.to_string())?;
            sqlx::query(
                "UPDATE ask_custody_receipts \
                 SET status = $2, envelope = $3, batch_id = $4, \
                     leaf_index = $5, leaf_count = $6, mmr_inclusion_steps = $7, \
                     sealed_at = now() \
                 WHERE receipt_id = $1 AND status = 'pending'",
            )
            .bind(&update.receipt_id)
            .bind(batch.status.as_str())
            .bind(env_json)
            .bind(&batch.batch_id)
            .bind(update.leaf_index as i64)
            .bind(update.leaf_count as i64)
            .bind(steps_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        }

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn list_pending_ots_batches(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::custody::PendingOtsBatch>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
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
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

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
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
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
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        sqlx::query("UPDATE ask_custody_receipts SET status = 'anchored' WHERE batch_id = $1")
            .bind(batch_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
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
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            idle_poll: Duration::from_millis(250),
            drain_timeout: Duration::from_secs(10),
        }
    }
}

impl OutboxWorkerConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(ms) = std::env::var("ARKHE_OUTBOX_DRAIN_TIMEOUT_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.drain_timeout = Duration::from_millis(parsed);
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
}

#[async_trait]
pub trait OutboxWorkerBackend: Send + Sync + 'static {
    type Connection: Send;

    async fn connect(&self) -> Result<Self::Connection, String>;
    async fn run_cycle(&self, conn: &Self::Connection) -> Result<OutboxCycleMetrics, String>;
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
        let res: Result<OutboxCycleMetrics, String> = async {
            self.journal.relay_once(bus).await?;
            self.journal.consume_once(bus).await?;
            let pending = self.journal.pending_outbox_count().await?;
            Ok(OutboxCycleMetrics {
                pending_rows: Some(pending),
                consumer_lag: None,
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
                    match backend.run_cycle(&conn).await {
                        Ok(cycle_metrics) => {
                            attempt = 0;
                            if let Some(pending) = cycle_metrics.pending_rows {
                                crate::telemetry::record_outbox_pending_rows(pending);
                            }
                            if let Some(lag) = cycle_metrics.consumer_lag {
                                crate::telemetry::record_kafka_consumer_offset_lag(lag);
                            }
                            if sleep_or_shutdown(config.idle_poll, &mut shutdown).await {
                                tracing::info!("proof outbox worker stopped during idle poll");
                                return;
                            }
                        }
                        Err(err) => {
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
