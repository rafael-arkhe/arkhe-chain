//! Domínio puro de custódia, cabeças de âncora e provas MMR para `arkhe-ask`.

use crate::events::external_client_timeout;
use crate::pipeline::CitationProof;
use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use arkhe_runtime::portable_wer::{
    HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider, TimestampProvider, WerSigner,
};
use arkhe_wormgraph::{
    akg_mmr::{verify_inclusion_proof_checked, InclusionProof, PROFILE_ID},
    anchor::{CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust},
    regenerate::{advance_peaks, CheckpointBinding, MmrSnapshot, PROFILE_DIGEST_HEX},
    WormGraph,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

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
#[derive(Clone)]
pub struct AskCustodyConfig {
    pub policy_digest: Digest32,
    pub signer: Arc<dyn WerSigner>,
    pub tsa_provider: Arc<dyn TimestampProvider>,
    pub trust: CheckpointTrust,
    pub require_production_custody: bool,
}

pub(crate) fn parse_hex32(label: &str, raw: &str) -> Result<[u8; 32], String> {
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

    /// Async variant of [`Self::seal_event`] that builds a policy-bound `EvidenceEnvelope`
    /// and seals a KMS-signed, RFC 3161 CMS-timestamped retrieval checkpoint without blocking
    /// the calling Tokio worker thread.
    pub async fn seal_event_async(
        &self,
        event: &VerifiedEvent,
        head: &AnchorHead,
        issued_at: u64,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        self.seal_event_with_timeout_async(
            event,
            head,
            issued_at,
            external_client_timeout("ARKHE_ASK_EXTERNAL_TIMEOUT_MS"),
        )
        .await
    }

    /// Bounded-timeout async variant of [`Self::seal_event_async`].
    pub async fn seal_event_with_timeout_async(
        &self,
        event: &VerifiedEvent,
        head: &AnchorHead,
        issued_at: u64,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        head.validate()?;
        self.seal_event_from_peaks_async(event, head.leaf_count, &head.peaks, issued_at, timeout)
            .await
    }

    /// Async variant of [`Self::seal_event_from_peaks`] advancing `(prev_leaf_count, prev_peaks)`
    /// in `O(log N)` without blocking the async runtime.
    pub async fn seal_event_from_peaks_async(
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
        self.seal_event_from_head_async(event, &head, issued_at, timeout)
            .await
    }

    /// Incrementally seal a single event asynchronously against a persisted [`MmrHead`].
    pub async fn seal_event_from_head_async(
        &self,
        event: &VerifiedEvent,
        head: &MmrHead,
        issued_at: u64,
        timeout: Duration,
    ) -> Result<(EvidenceEnvelope, AskAnchorCustodyProof), String> {
        let mut sealed = self
            .seal_batch_from_head_async(std::slice::from_ref(event), head, issued_at, timeout)
            .await?;
        sealed
            .pop()
            .ok_or_else(|| "single-event epoch sealing returned no proof".to_string())
    }

    /// Seal a non-empty batch of verified events asynchronously against a persisted [`MmrHead`]
    /// into a single KMS-signed, RFC 3161 CMS-timestamped epoch `SignedCheckpoint`,
    /// attaching a per-event `AKG-MMR-v2` inclusion proof (`EpochCustodyProof`).
    ///
    /// Fails closed if KMS signing, RFC 3161 TSA timestamping, or offline verification fails.
    /// Never transmits raw query, answer, or claim text outside `arkhe-ask`.
    pub async fn seal_batch_from_head_async(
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
        let sig_bytes = tokio::time::timeout(timeout, self.signer.sign(&signing_bytes))
            .await
            .map_err(|_| format!("KMS signing timed out after {}ms", timeout.as_millis()))??;
        checkpoint.signature_hex = hex::encode(sig_bytes);

        let ts_proof =
            tokio::time::timeout(timeout, self.tsa_provider.timestamp_checkpoint(&checkpoint))
                .await
                .map_err(|_| {
                    format!(
                        "RFC 3161 TSA timestamping timed out after {}ms",
                        timeout.as_millis()
                    )
                })??;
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
        let cfg = self.clone();
        let events_owned = events.to_vec();
        let head_owned = head.clone();
        let outer_timeout = timeout.saturating_mul(2);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    return tokio::task::block_in_place(|| {
                        handle.block_on(async move {
                            let mut task = tokio::spawn(async move {
                                cfg.seal_batch_from_head_async(
                                    &events_owned,
                                    &head_owned,
                                    issued_at,
                                    timeout,
                                )
                                .await
                            });
                            match tokio::time::timeout(outer_timeout, &mut task).await {
                                Ok(Ok(res)) => res,
                                Ok(Err(e)) => Err(format!("custody sealing task failed: {e}")),
                                Err(_) => {
                                    task.abort();
                                    Err(format!(
                                        "custody sealing timed out after {}ms",
                                        outer_timeout.as_millis()
                                    ))
                                }
                            }
                        })
                    });
                }
                _ => {
                    return Err(
                        "synchronous custody sealing cannot run on a current_thread Tokio runtime; use seal_batch_from_head_async().await"
                            .to_string(),
                    );
                }
            }
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| {
                format!("failed to create runtime for synchronous custody sealing: {e}")
            })?;
        let res = rt.block_on(async move {
            let mut task = tokio::spawn(async move {
                cfg.seal_batch_from_head_async(&events_owned, &head_owned, issued_at, timeout)
                    .await
            });
            match tokio::time::timeout(outer_timeout, &mut task).await {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => Err(format!("custody sealing task failed: {e}")),
                Err(_) => {
                    task.abort();
                    Err(format!(
                        "custody sealing timed out after {}ms",
                        outer_timeout.as_millis()
                    ))
                }
            }
        });
        rt.shutdown_background();
        res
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::TimestampProof;
    use ed25519_dalek::{Signer as _, SigningKey};
    use uuid::{Uuid, Variant, Version};

    struct StubSigner(SigningKey);
    #[async_trait::async_trait]
    impl WerSigner for StubSigner {
        fn key_id(&self) -> Option<&str> {
            Some("kms/test-epoch-uuidv7@v1")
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
    #[async_trait::async_trait]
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
                tsa_id: "stub-epoch-tsa@1".into(),
                token_der_hex: hex::encode(token_der),
                gen_time: checkpoint.issued_at,
                message_imprint_hex: hex::encode(imprint),
            })
        }
    }

    #[tokio::test]
    async fn verified_event_new_and_epoch_batch_generate_uuidv7_ids() {
        let proof1 = CitationProof {
            tenant_id: "tenant-epoch-v7".into(),
            evidence_ids: vec!["ev-1".into()],
            record_digest: Digest32::blake3(b"AKG:TEST:EV:v1\0", b"ev-1"),
        };
        let proof2 = CitationProof {
            tenant_id: "tenant-epoch-v7".into(),
            evidence_ids: vec!["ev-2".into()],
            record_digest: Digest32::blake3(b"AKG:TEST:EV:v1\0", b"ev-2"),
        };

        let ev1 = VerifiedEvent::new(proof1);
        tokio::time::sleep(Duration::from_millis(2)).await;
        let ev2 = VerifiedEvent::new(proof2);

        let ev_id1 = Uuid::parse_str(&ev1.event_id).expect("event_id 1 deve ser UUID válido");
        let ev_id2 = Uuid::parse_str(&ev2.event_id).expect("event_id 2 deve ser UUID válido");
        for id in [ev_id1, ev_id2] {
            assert_eq!(
                id.get_version(),
                Some(Version::SortRand),
                "VerifiedEvent::new deve gerar UUIDv7 (SortRand), obtido: {id}"
            );
            assert_eq!(id.get_version_num(), 7);
            assert_eq!(id.get_variant(), Variant::RFC4122);
        }
        assert!(
            ev_id2 > ev_id1,
            "event_id UUIDv7 deve ordenar cronologicamente: {ev_id1} < {ev_id2}"
        );

        let now_secs = 1_770_000_000u64;
        let root_seed = [0x81u8; 32];
        let tsa_seed = [0x92u8; 32];
        let (root_der, tsa_der) = build_p256_tsa_chain_from_seeds(
            &root_seed,
            &tsa_seed,
            now_secs.saturating_sub(3_600),
            now_secs.saturating_add(86_400),
        )
        .expect("cadeia TSA P-256 de teste");

        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"uuidv7-epoch");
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
        let cfg = AskCustodyConfig {
            policy_digest,
            signer: Arc::new(StubSigner(signing_key)),
            tsa_provider: Arc::new(StubTsa { tsa_der, tsa_seed }),
            trust,
            require_production_custody: true,
        };

        let sealed = cfg
            .seal_batch_from_head_async(
                &[ev1, ev2],
                &MmrHead::default(),
                now_secs,
                Duration::from_secs(5),
            )
            .await
            .expect("seal_batch_from_head_async deve suceder");
        assert_eq!(sealed.len(), 2);

        let batch_ckpt_id = &sealed[0]
            .1
            .epoch_proof
            .as_ref()
            .expect("epoch_proof presente")
            .batch_checkpoint_id;
        let ckpt_uuid =
            Uuid::parse_str(batch_ckpt_id).expect("batch_checkpoint_id deve ser UUID válido");
        assert_eq!(
            ckpt_uuid.get_version(),
            Some(Version::SortRand),
            "batch_checkpoint_id deve ser UUIDv7 (SortRand), obtido: {ckpt_uuid}"
        );
        assert_eq!(ckpt_uuid.get_version_num(), 7);
        assert_eq!(ckpt_uuid.get_variant(), Variant::RFC4122);
    }
}
