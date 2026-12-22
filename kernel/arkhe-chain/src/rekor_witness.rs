//! Recorded Rekor (RFC 6962) inclusion witnesses for audit bundle digests.
//!
//! Verifies Merkle inclusion, checkpoint binding, and (when present) Rekor
//! checkpoint / SET signatures against a pinned `trusted_root.json`. Synthetic
//! size-1 witnesses omit signatures and skip that step. Optional live fetch is
//! implemented for tests when `ARKHE_REKOR_ONLINE=1`.

use crate::error::ChainError;
use crate::rfc6962::{hash_leaf, verify_inclusion_proof};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Default public Rekor instance (`rekor.sigstore.dev` shard 0).
pub const DEFAULT_REKOR_ORIGIN: &str = "rekor.sigstore.dev - 1193050959916656506";
pub const DEFAULT_REKOR_BASE_URL: &str = "https://rekor.sigstore.dev";
/// Default TCP/TLS connect timeout for Rekor HTTP requests.
pub const DEFAULT_REKOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default overall request timeout for Rekor HTTP requests.
pub const DEFAULT_REKOR_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum accepted HTTP response body size from Rekor (2 MiB).
pub const MAX_REKOR_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Stable error code for rejected Rekor endpoint URLs.
pub const REKOR_ERR_INVALID_ENDPOINT_URL: &str = "invalid-endpoint-url";
/// Stable error code for rejected HTTP 3xx redirects from Rekor.
pub const REKOR_ERR_REDIRECT_REJECTED: &str = "redirect-rejected";
/// Stable error code for cross-origin `Location` headers on `409 Conflict`.
pub const REKOR_ERR_CROSS_ORIGIN_LOCATION: &str = "cross-origin-location";
/// Stable error code for Rekor responses exceeding [`MAX_REKOR_RESPONSE_BYTES`].
pub const REKOR_ERR_RESPONSE_TOO_LARGE: &str = "response-too-large";

/// Inclusion material captured from Rekor `inclusionProof` plus the signed entry body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RekorInclusionWitness {
    /// Checkpoint origin line, e.g. `rekor.sigstore.dev - <log id>`.
    pub log_origin: String,
    /// Configured Rekor base URL (metadata; not fetched during offline verify).
    pub rekor_base_url: String,
    /// Leaf index in the inclusion proof (Merkle path).
    pub log_index: u64,
    /// Rekor entry index signed in the SET payload (may differ from [`log_index`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_log_index: Option<u64>,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub sibling_hashes: Vec<[u8; 32]>,
    /// Canonical Rekor entry body bytes (pre–Merkle leaf hash).
    pub leaf_body: Vec<u8>,
    /// Original base64 body from Rekor (`entry.body`), used for SET canonicalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_body_b64: Option<String>,
    /// Signed checkpoint envelope (`origin`, `tree_size`, `root_hash`, …).
    pub checkpoint_envelope: String,
    /// BLAKE3 digest of the bundle this witness is meant to anchor.
    pub anchored_digest: [u8; 32],
    /// Rekor log id (base64), required when verifying [`signed_entry_timestamp`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_id_key_id: Option<String>,
    /// Rekor log id as lowercase hex (SET payload), when recorded from the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_id_hex: Option<String>,
    /// Rekor integrated time (seconds), paired with SET verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrated_time: Option<i64>,
    /// Base64 SET (`signedEntryTimestamp`) when recorded from a live entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_entry_timestamp: Option<String>,
}

/// Deterministic leaf bytes for tests and tooling (not a live Rekor `hashedrekord`).
pub fn synthetic_anchor_leaf(digest: &[u8; 32]) -> Vec<u8> {
    const PREFIX: &[u8] = b"AKG:CHAIN:REKOR:ANCHOR:v1\0";
    let mut out = Vec::with_capacity(PREFIX.len() + 32);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(digest);
    out
}

/// Build a size-1 synthetic witness (valid RFC 6962 math, not on a live log).
pub fn synthetic_witness_for_digest(digest: &[u8; 32]) -> RekorInclusionWitness {
    let leaf_body = synthetic_anchor_leaf(digest);
    let root = hash_leaf(&leaf_body);
    let root_b64 = STANDARD.encode(root);
    let checkpoint_envelope = format!("{DEFAULT_REKOR_ORIGIN}\n1\n{root_b64}\n");
    RekorInclusionWitness {
        log_origin: DEFAULT_REKOR_ORIGIN.into(),
        rekor_base_url: DEFAULT_REKOR_BASE_URL.into(),
        log_index: 0,
        entry_log_index: None,
        tree_size: 1,
        root_hash: root,
        sibling_hashes: Vec::new(),
        leaf_body,
        leaf_body_b64: None,
        checkpoint_envelope,
        anchored_digest: *digest,
        log_id_key_id: None,
        log_id_hex: None,
        integrated_time: None,
        signed_entry_timestamp: None,
    }
}

/// Merkle inclusion, checkpoint binding, and Rekor checkpoint / SET signatures (pinned root).
pub fn verify_recorded_witness_rekor_log(
    bundle_digest: &[u8; 32],
    witness: &RekorInclusionWitness,
) -> Result<(), ChainError> {
    if &witness.anchored_digest != bundle_digest {
        return Err(ChainError::ExternalAnchorRekor("digest"));
    }
    if witness.tree_size == 0 || witness.log_index >= witness.tree_size {
        return Err(ChainError::ExternalAnchorRekor("index"));
    }
    verify_checkpoint_envelope(
        &witness.checkpoint_envelope,
        &witness.log_origin,
        witness.tree_size,
        &witness.root_hash,
    )?;
    if witness.root_hash != decode_checkpoint_root(&witness.checkpoint_envelope)? {
        return Err(ChainError::ExternalAnchorRekor("checkpoint"));
    }
    let leaf_hash = hash_leaf(&witness.leaf_body);
    if !verify_inclusion_proof(
        &leaf_hash,
        witness.log_index,
        witness.tree_size,
        &witness.sibling_hashes,
        &witness.root_hash,
    ) {
        return Err(ChainError::ExternalAnchorRekor("inclusion"));
    }
    crate::rekor_trust::verify_witness_log_signatures(witness)?;
    Ok(())
}

pub fn verify_recorded_witness(
    bundle_digest: &[u8; 32],
    witness: &RekorInclusionWitness,
) -> Result<(), ChainError> {
    verify_recorded_witness_rekor_log(bundle_digest, witness)
}

/// Strictly verifies a live Rekor `hashedrekord` inclusion witness against the
/// pinned Sigstore trusted root, rejecting unsigned/synthetic witnesses and
/// enforcing that the `hashedrekord` entry body commits to `bundle_digest`.
pub fn verify_live_witness_rekor_log(
    bundle_digest: &[u8; 32],
    witness: &RekorInclusionWitness,
) -> Result<(), ChainError> {
    if &witness.anchored_digest != bundle_digest {
        return Err(ChainError::ExternalAnchorRekor("digest"));
    }
    if hashedrekord_sha256_digest(&witness.leaf_body)? != *bundle_digest {
        return Err(ChainError::ExternalAnchorRekor("body-digest"));
    }
    if witness.tree_size == 0 || witness.log_index >= witness.tree_size {
        return Err(ChainError::ExternalAnchorRekor("index"));
    }
    verify_checkpoint_envelope(
        &witness.checkpoint_envelope,
        &witness.log_origin,
        witness.tree_size,
        &witness.root_hash,
    )?;
    if witness.root_hash != decode_checkpoint_root(&witness.checkpoint_envelope)? {
        return Err(ChainError::ExternalAnchorRekor("checkpoint"));
    }
    let leaf_hash = hash_leaf(&witness.leaf_body);
    if !verify_inclusion_proof(
        &leaf_hash,
        witness.log_index,
        witness.tree_size,
        &witness.sibling_hashes,
        &witness.root_hash,
    ) {
        return Err(ChainError::ExternalAnchorRekor("inclusion"));
    }
    crate::rekor_trust::verify_live_witness_log_signatures(witness)?;
    Ok(())
}

/// Verify a [`RekorInclusionWitness`] against a custom Sigstore `trusted_root.json`
/// (useful for private Rekor shards or deterministic integration tests).
pub fn verify_recorded_witness_with_root(
    bundle_digest: &[u8; 32],
    witness: &RekorInclusionWitness,
    trusted_root_json: &str,
) -> Result<(), ChainError> {
    if &witness.anchored_digest != bundle_digest {
        return Err(ChainError::ExternalAnchorRekor("digest"));
    }
    if witness.tree_size == 0 || witness.log_index >= witness.tree_size {
        return Err(ChainError::ExternalAnchorRekor("index"));
    }
    verify_checkpoint_envelope(
        &witness.checkpoint_envelope,
        &witness.log_origin,
        witness.tree_size,
        &witness.root_hash,
    )?;
    if witness.root_hash != decode_checkpoint_root(&witness.checkpoint_envelope)? {
        return Err(ChainError::ExternalAnchorRekor("checkpoint"));
    }
    let leaf_hash = hash_leaf(&witness.leaf_body);
    if !verify_inclusion_proof(
        &leaf_hash,
        witness.log_index,
        witness.tree_size,
        &witness.sibling_hashes,
        &witness.root_hash,
    ) {
        return Err(ChainError::ExternalAnchorRekor("inclusion"));
    }
    crate::rekor_trust::verify_witness_log_signatures_with_root(witness, trusted_root_json)?;
    Ok(())
}

/// Signer boundary for producing Rekor `hashedrekord` entry signatures over a
/// 32-byte SHA-256 artifact digest. Never receives raw queries, answers, or chunks.
pub trait RekorEntrySigner: Send + Sync {
    /// Sign `artifact_sha256` and return `(signature_der_b64, public_key_pem_b64)`.
    fn sign_hashedrekord_digest(
        &self,
        artifact_sha256: &[u8; 32],
    ) -> Result<(String, String), ChainError>;
}

/// Build the canonical Rekor `hashedrekord` v0.0.1 JSON submission payload.
/// Only the 32-byte SHA-256 digest (never raw application content) is included.
pub fn build_hashedrekord_request(
    artifact_sha256: &[u8; 32],
    signature_b64: &str,
    public_key_pem_b64: &str,
) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": hex::encode(artifact_sha256)
                }
            },
            "signature": {
                "content": signature_b64,
                "publicKey": {
                    "content": public_key_pem_b64
                }
            }
        }
    })
}

/// Build a Rekor `hashedrekord` v0.0.1 submission body containing ONLY the
/// 32-byte SHA-256 checkpoint digest, its DER ECDSA P-256 prehash signature,
/// and the PEM-encoded SPKI public key. Never transmits raw user data.
pub fn build_hashedrekord_submission(
    digest: &[u8; 32],
    signing_key: &SigningKey,
) -> Result<serde_json::Value, ChainError> {
    let der_sig: DerSignature = signing_key
        .sign_prehash(digest)
        .map_err(|_| ChainError::ExternalAnchorRekor("sign"))?;
    let spki_der = signing_key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| ChainError::ExternalAnchorRekor("pubkey"))?;
    let pubkey_pem = encode_spki_pem(spki_der.as_bytes());
    Ok(serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": hex::encode(digest),
                }
            },
            "signature": {
                "content": STANDARD.encode(der_sig.as_bytes()),
                "publicKey": {
                    "content": STANDARD.encode(pubkey_pem.as_bytes()),
                }
            }
        }
    }))
}

fn encode_spki_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

/// Persistence interface for verified [`RekorInclusionWitness`] records.
pub trait RekorWitnessStore: Send + Sync {
    fn persist(&self, digest: &[u8; 32], witness: &RekorInclusionWitness)
        -> Result<(), ChainError>;
    fn load(&self, digest: &[u8; 32]) -> Result<Option<RekorInclusionWitness>, ChainError>;
}

/// Atomic filesystem store for verified [`RekorInclusionWitness`] JSON records.
#[derive(Debug, Clone)]
pub struct FileRekorWitnessStore {
    dir: PathBuf,
}

impl FileRekorWitnessStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn path_for(&self, digest: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.rekor.json", hex::encode(digest)))
    }
}

impl RekorWitnessStore for FileRekorWitnessStore {
    fn persist(
        &self,
        digest: &[u8; 32],
        witness: &RekorInclusionWitness,
    ) -> Result<(), ChainError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|_| ChainError::ExternalAnchorRekor("store-io"))?;
        let bytes = serde_json::to_vec_pretty(witness)
            .map_err(|_| ChainError::ExternalAnchorRekor("store-serialize"))?;
        let target = self.path_for(digest);
        crate::persist::write_atomic(&target, &bytes)
            .map_err(|_| ChainError::ExternalAnchorRekor("store-io"))?;
        Ok(())
    }

    fn load(&self, digest: &[u8; 32]) -> Result<Option<RekorInclusionWitness>, ChainError> {
        let target = self.path_for(digest);
        if !target.exists() {
            return Ok(None);
        }
        let bytes =
            std::fs::read(&target).map_err(|_| ChainError::ExternalAnchorRekor("store-io"))?;
        let witness: RekorInclusionWitness = serde_json::from_slice(&bytes)
            .map_err(|_| ChainError::ExternalAnchorRekor("store-deserialize"))?;
        Ok(Some(witness))
    }
}

/// Async submitter interface for anchoring 32-byte checkpoint digests into Sigstore Rekor.
pub trait RekorSubmitter: Send + Sync {
    fn submit_digest<'a>(
        &'a self,
        digest: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<RekorInclusionWitness, ChainError>> + Send + 'a>>;
}

/// Live HTTP submitter for Sigstore Rekor `hashedrekord` entries.
///
/// Submits strictly a 32-byte SHA-256 digest (`POST /api/v1/log/entries`),
/// handles `409 Conflict` idempotent lookups via `Location`, verifies the
/// returned inclusion proof and checkpoint/SET signatures offline against the
/// pinned Sigstore `TrustedRoot`, and optionally persists the verified witness.
#[derive(Clone)]
pub struct HttpRekorSubmitter {
    pub base_url: String,
    pub log_origin: String,
    pub auth: Option<crate::ethereum::RpcAuth>,
    pub custom_root_ca_pem: Option<Vec<u8>>,
    pub custom_trusted_root_json: Option<String>,
    signing_key: Option<SigningKey>,
    client: reqwest::Client,
    store: Option<Arc<dyn RekorWitnessStore>>,
}

fn build_rekor_http_client(timeout: Duration) -> Result<reqwest::Client, ChainError> {
    let connect_timeout = DEFAULT_REKOR_CONNECT_TIMEOUT.min(timeout);
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .build()
        .map_err(|_| ChainError::ExternalAnchorRekor("http-client"))
}

fn is_forbidden_link_local_or_metadata_ip(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => {
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            let is_v4_embedded = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && (segs[5] == 0xffff || segs[5] == 0);
            is_v4_embedded && (segs[6] >> 8) == 169 && (segs[6] & 0xff) == 254
        }
        Err(_) => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn validate_rekor_base_url(raw: &str) -> Result<reqwest::Url, ChainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_INVALID_ENDPOINT_URL,
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| ChainError::ExternalAnchorRekor(REKOR_ERR_INVALID_ENDPOINT_URL))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_INVALID_ENDPOINT_URL,
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_INVALID_ENDPOINT_URL,
        ));
    }
    let host = parsed.host_str().ok_or(ChainError::ExternalAnchorRekor(
        REKOR_ERR_INVALID_ENDPOINT_URL,
    ))?;
    if is_forbidden_link_local_or_metadata_ip(host) {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_INVALID_ENDPOINT_URL,
        ));
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_INVALID_ENDPOINT_URL,
        ));
    }
    Ok(parsed)
}

fn resolve_same_origin_conflict_location(
    base_url: &str,
    location: &str,
) -> Result<String, ChainError> {
    let base = validate_rekor_base_url(base_url)?;
    let resolved = base
        .join(location.trim())
        .map_err(|_| ChainError::ExternalAnchorRekor(REKOR_ERR_CROSS_ORIGIN_LOCATION))?;
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_CROSS_ORIGIN_LOCATION,
        ));
    }
    let same_scheme = resolved.scheme() == base.scheme();
    let same_host = resolved.host_str() == base.host_str();
    let same_port = resolved.port_or_known_default() == base.port_or_known_default();
    if !(same_scheme && same_host && same_port) {
        return Err(ChainError::ExternalAnchorRekor(
            REKOR_ERR_CROSS_ORIGIN_LOCATION,
        ));
    }
    Ok(resolved.to_string())
}

async fn read_rekor_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ChainError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(ChainError::ExternalAnchorRekor(
                REKOR_ERR_RESPONSE_TOO_LARGE,
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| ChainError::ExternalAnchorRekor("http-body"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ChainError::ExternalAnchorRekor(
                REKOR_ERR_RESPONSE_TOO_LARGE,
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl HttpRekorSubmitter {
    pub fn new(
        base_url: impl Into<String>,
        log_origin: impl Into<String>,
    ) -> Result<Self, ChainError> {
        let raw_base = base_url.into();
        validate_rekor_base_url(&raw_base)?;
        let client = build_rekor_http_client(DEFAULT_REKOR_TIMEOUT)?;
        Ok(Self {
            base_url: raw_base.trim().trim_end_matches('/').to_string(),
            log_origin: log_origin.into(),
            auth: None,
            custom_root_ca_pem: None,
            custom_trusted_root_json: None,
            signing_key: None,
            client,
            store: None,
        })
    }

    /// Construct a submitter with an in-memory P-256 signing key.
    pub fn with_signing_key(
        base_url: impl Into<String>,
        log_origin: impl Into<String>,
        signing_key: SigningKey,
    ) -> Result<Self, ChainError> {
        let raw_base = base_url.into();
        validate_rekor_base_url(&raw_base)?;
        let client = build_rekor_http_client(DEFAULT_REKOR_TIMEOUT)?;
        Ok(Self {
            base_url: raw_base.trim().trim_end_matches('/').to_string(),
            log_origin: log_origin.into(),
            auth: None,
            custom_root_ca_pem: None,
            custom_trusted_root_json: None,
            signing_key: Some(signing_key),
            client,
            store: None,
        })
    }

    /// Construct a submitter from a 32-byte P-256 private scalar.
    pub fn from_secret_bytes(
        base_url: impl Into<String>,
        log_origin: impl Into<String>,
        secret_bytes: &[u8; 32],
    ) -> Result<Self, ChainError> {
        let signing_key = SigningKey::from_slice(secret_bytes)
            .map_err(|_| ChainError::ExternalAnchorRekor("signing-key"))?;
        Self::with_signing_key(base_url, log_origin, signing_key)
    }

    pub fn with_trusted_root_json(mut self, trusted_root_json: impl Into<String>) -> Self {
        self.custom_trusted_root_json = Some(trusted_root_json.into());
        self
    }

    pub fn with_store(mut self, store: Arc<dyn RekorWitnessStore>) -> Self {
        self.store = Some(store);
        self
    }

    pub fn with_file_store(mut self, dir: impl AsRef<Path>) -> Self {
        self.store = Some(Arc::new(FileRekorWitnessStore::new(dir.as_ref())));
        self
    }

    /// Override the HTTP request timeout used when submitting or fetching Rekor entries.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, ChainError> {
        self.client = build_rekor_http_client(timeout)?;
        Ok(self)
    }

    /// Submit a `hashedrekord` entry committing `bundle_digest` (hashed with SHA-256 as the
    /// Rekor artifact hash), parse the returned [`RekorInclusionWitness`], and verify its
    /// Merkle inclusion proof, checkpoint signature, SET signature, and `hashedrekord` binding.
    pub fn submit_hashedrekord(
        &self,
        bundle_digest: &[u8; 32],
        signer: &dyn RekorEntrySigner,
    ) -> Result<RekorInclusionWitness, ChainError> {
        use sha2::{Digest, Sha256};
        let artifact_sha256: [u8; 32] = Sha256::digest(bundle_digest).into();
        let (sig_b64, pub_pem_b64) = signer.sign_hashedrekord_digest(&artifact_sha256)?;
        let req_body = build_hashedrekord_request(&artifact_sha256, &sig_b64, &pub_pem_b64);
        let endpoint = format!("{}/api/v1/log/entries", self.base_url);
        let raw_resp = crate::ethereum::post_json_with_config(
            &endpoint,
            &req_body.to_string(),
            self.auth.as_ref(),
            self.custom_root_ca_pem.as_deref(),
        )?;
        let witness = witness_from_rekor_entry_json(
            bundle_digest,
            &self.base_url,
            &self.log_origin,
            raw_resp.as_bytes(),
        )?;
        let embedded_sha256 = hashedrekord_sha256_digest(&witness.leaf_body)?;
        if embedded_sha256 != artifact_sha256 {
            return Err(ChainError::ExternalAnchorRekor("body"));
        }
        if let Some(ref custom_root) = self.custom_trusted_root_json {
            verify_recorded_witness_with_root(bundle_digest, &witness, custom_root)?;
        } else {
            verify_recorded_witness(bundle_digest, &witness)?;
        }
        Ok(witness)
    }

    pub async fn submit_checkpoint_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<RekorInclusionWitness, ChainError> {
        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or(ChainError::ExternalAnchorRekor("signing-key"))?;
        let payload = build_hashedrekord_submission(digest, signing_key)?;
        let entries_url = format!("{}/api/v1/log/entries", self.base_url);
        let resp = self
            .client
            .post(&entries_url)
            .header("Accept", "application/json")
            .json(&payload)
            .send()
            .await
            .map_err(|_| ChainError::ExternalAnchorRekor("http-send"))?;

        let status = resp.status();
        let entry_bytes = if status.is_redirection() {
            return Err(ChainError::ExternalAnchorRekor(REKOR_ERR_REDIRECT_REJECTED));
        } else if status == reqwest::StatusCode::CREATED || status == reqwest::StatusCode::OK {
            read_rekor_body_bounded(resp, MAX_REKOR_RESPONSE_BYTES).await?
        } else if status == reqwest::StatusCode::CONFLICT {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(ChainError::ExternalAnchorRekor("conflict-no-location"))?;
            let fetch_url = resolve_same_origin_conflict_location(&self.base_url, location)?;
            let existing = self
                .client
                .get(&fetch_url)
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(|_| ChainError::ExternalAnchorRekor("http-fetch"))?;
            if existing.status().is_redirection() {
                return Err(ChainError::ExternalAnchorRekor(REKOR_ERR_REDIRECT_REJECTED));
            }
            if !existing.status().is_success() {
                return Err(ChainError::ExternalAnchorRekor("http-status"));
            }
            read_rekor_body_bounded(existing, MAX_REKOR_RESPONSE_BYTES).await?
        } else {
            return Err(ChainError::ExternalAnchorRekor("http-status"));
        };

        let witness =
            witness_from_rekor_entry_json(digest, &self.base_url, &self.log_origin, &entry_bytes)?;
        verify_live_witness_rekor_log(digest, &witness)?;
        if let Some(store) = &self.store {
            store.persist(digest, &witness)?;
        }
        Ok(witness)
    }
}

impl RekorSubmitter for HttpRekorSubmitter {
    fn submit_digest<'a>(
        &'a self,
        digest: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<RekorInclusionWitness, ChainError>> + Send + 'a>> {
        Box::pin(self.submit_checkpoint_digest(digest))
    }
}

fn verify_checkpoint_envelope(
    envelope: &str,
    expected_origin: &str,
    expected_size: u64,
    expected_root: &[u8; 32],
) -> Result<(), ChainError> {
    let mut lines = envelope.lines();
    if lines.next() != Some(expected_origin) {
        return Err(ChainError::ExternalAnchorRekor("origin"));
    }
    let size = lines
        .next()
        .and_then(|n| n.parse::<u64>().ok())
        .ok_or(ChainError::ExternalAnchorRekor("checkpoint-size"))?;
    if size != expected_size {
        return Err(ChainError::ExternalAnchorRekor("checkpoint-size"));
    }
    let root = decode_hash_line(
        lines
            .next()
            .ok_or(ChainError::ExternalAnchorRekor("checkpoint-root"))?,
    )?;
    if root != *expected_root {
        return Err(ChainError::ExternalAnchorRekor("checkpoint-root"));
    }
    Ok(())
}

fn decode_checkpoint_root(envelope: &str) -> Result<[u8; 32], ChainError> {
    let line = envelope
        .lines()
        .nth(2)
        .ok_or(ChainError::ExternalAnchorRekor("checkpoint-root"))?;
    decode_hash_line(line)
}

fn decode_hash_line(s: &str) -> Result<[u8; 32], ChainError> {
    let s = s.trim();
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out)
            .map_err(|_| ChainError::ExternalAnchorRekor("checkpoint-root"))?;
        return Ok(out);
    }
    STANDARD
        .decode(s)
        .map_err(|_| ChainError::ExternalAnchorRekor("checkpoint-root"))?
        .try_into()
        .map_err(|_| ChainError::ExternalAnchorRekor("checkpoint-root"))
}

/// Parse a Rekor `GET /api/v1/log/entries/{uuid}` JSON body into a witness for one bundle digest.
pub fn witness_from_rekor_entry_json(
    bundle_digest: &[u8; 32],
    rekor_base_url: &str,
    log_origin: &str,
    entry_json: &[u8],
) -> Result<RekorInclusionWitness, ChainError> {
    #[derive(Deserialize)]
    struct Root {
        #[serde(flatten)]
        entries: std::collections::BTreeMap<String, Entry>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        body: String,
        #[serde(default)]
        integrated_time: Option<i64>,
        #[serde(default, rename = "logID")]
        log_id: Option<String>,
        #[serde(default)]
        log_index: Option<u64>,
        #[serde(default)]
        inclusion_proof: Option<InclusionProof>,
        #[serde(default)]
        verification: Option<Verification>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Verification {
        inclusion_proof: InclusionProof,
        #[serde(default)]
        signed_entry_timestamp: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct InclusionProof {
        log_index: u64,
        tree_size: u64,
        root_hash: String,
        hashes: Vec<String>,
        #[serde(default)]
        checkpoint: serde_json::Value,
    }

    let root: Root =
        serde_json::from_slice(entry_json).map_err(|_| ChainError::ExternalAnchorRekor("json"))?;
    let (_, entry) = root
        .entries
        .into_iter()
        .next()
        .ok_or(ChainError::ExternalAnchorRekor("json"))?;
    let (proof, signed_entry_timestamp, integrated_time, log_id, entry_log_index) =
        if let Some(v) = entry.verification {
            (
                v.inclusion_proof,
                v.signed_entry_timestamp,
                entry.integrated_time,
                entry.log_id,
                entry.log_index,
            )
        } else {
            let proof = entry
                .inclusion_proof
                .ok_or(ChainError::ExternalAnchorRekor("json"))?;
            (
                proof,
                None,
                entry.integrated_time,
                entry.log_id,
                entry.log_index,
            )
        };
    let checkpoint_envelope = decode_checkpoint_envelope(&proof.checkpoint)?;
    let root_hash = decode_hash_line(&proof.root_hash)?;
    let sibling_hashes = proof
        .hashes
        .iter()
        .map(|h| decode_hash_line(h))
        .collect::<Result<Vec<_>, _>>()?;
    let body_b64 = entry.body.clone();
    let leaf_body = STANDARD
        .decode(&body_b64)
        .map_err(|_| ChainError::ExternalAnchorRekor("body"))?;
    let (log_id_hex, log_id_key_id) = match log_id.as_deref() {
        Some(id) if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) => (
            Some(id.to_ascii_lowercase()),
            Some(log_id_hex_to_key_id(id)),
        ),
        Some(id) => (None, Some(id.to_string())),
        None => (None, None),
    };
    Ok(RekorInclusionWitness {
        log_origin: log_origin.into(),
        rekor_base_url: rekor_base_url.into(),
        log_index: proof.log_index,
        entry_log_index,
        tree_size: proof.tree_size,
        root_hash,
        sibling_hashes,
        leaf_body,
        leaf_body_b64: Some(body_b64),
        checkpoint_envelope,
        anchored_digest: *bundle_digest,
        log_id_key_id,
        log_id_hex,
        integrated_time,
        signed_entry_timestamp,
    })
}

fn decode_checkpoint_envelope(checkpoint: &serde_json::Value) -> Result<String, ChainError> {
    if let Some(s) = checkpoint.as_str() {
        return Ok(s.to_string());
    }
    checkpoint
        .get("envelope")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or(ChainError::ExternalAnchorRekor("checkpoint"))
}

fn log_id_hex_to_key_id(log_id_hex: &str) -> String {
    let mut buf = vec![0u8; log_id_hex.len() / 2];
    if hex::decode_to_slice(log_id_hex, &mut buf).is_ok() {
        return STANDARD.encode(buf);
    }
    log_id_hex.to_string()
}

/// SHA-256 artifact digest from a `hashedrekord` leaf body when present.
pub fn hashedrekord_sha256_digest(leaf_body: &[u8]) -> Result<[u8; 32], ChainError> {
    #[derive(Deserialize)]
    struct HashedRekord {
        #[serde(default)]
        kind: String,
        spec: Spec,
    }
    #[derive(Deserialize)]
    struct Spec {
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        hash: HashField,
    }
    #[derive(Deserialize)]
    struct HashField {
        value: String,
    }
    let record: HashedRekord =
        serde_json::from_slice(leaf_body).map_err(|_| ChainError::ExternalAnchorRekor("body"))?;
    if record.kind != "hashedrekord" {
        return Err(ChainError::ExternalAnchorRekor("body"));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(&record.spec.data.hash.value, &mut out)
        .map_err(|_| ChainError::ExternalAnchorRekor("body"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_witness_verifies() {
        let digest = [7u8; 32];
        let witness = synthetic_witness_for_digest(&digest);
        verify_recorded_witness(&digest, &witness).unwrap();
        let mut bad = digest;
        bad[0] ^= 1;
        assert_eq!(
            verify_recorded_witness(&bad, &witness),
            Err(ChainError::ExternalAnchorRekor("digest"))
        );
    }

    struct MockRekorSigner;
    impl RekorEntrySigner for MockRekorSigner {
        fn sign_hashedrekord_digest(
            &self,
            artifact_sha256: &[u8; 32],
        ) -> Result<(String, String), ChainError> {
            let sig_b64 = STANDARD.encode(artifact_sha256);
            let pem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest\n-----END PUBLIC KEY-----\n";
            Ok((sig_b64, STANDARD.encode(pem.as_bytes())))
        }
    }

    #[test]
    fn http_rekor_submitter_submits_hashedrekord_and_verifies_witness() {
        use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
        use sha2::{Digest, Sha256};

        let digest = [0xab; 32];
        let log_key = SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
        let log_vk = log_key.verifying_key();
        let sec1 = log_vk.to_sec1_point(false);
        const P256_SPKI_PREFIX: [u8; 26] = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        let mut spki_der = Vec::with_capacity(26 + sec1.as_bytes().len());
        spki_der.extend_from_slice(&P256_SPKI_PREFIX);
        spki_der.extend_from_slice(sec1.as_bytes());
        let log_id_bytes: [u8; 32] = Sha256::digest(&spki_der).into();
        let log_id_hex = hex::encode(log_id_bytes);
        let log_id_b64 = STANDARD.encode(log_id_bytes);
        let pub_der_b64 = STANDARD.encode(&spki_der);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        let origin = "rekor.arkhe.test";
        let trusted_root_json = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [{
                "baseUrl": base_url,
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": pub_der_b64,
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": { "start": "2021-01-01T00:00:00Z" }
                },
                "logId": { "keyId": log_id_b64 }
            }],
            "certificateAuthorities": [],
            "ctlogs": [],
            "timestampAuthorities": []
        })
        .to_string();

        let log_id_hex_srv = log_id_hex.clone();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            loop {
                let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + cl);
                    }
                }
                if let Some(total) = expected_total {
                    if raw.len() >= total {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw);
            let expected_sha256: [u8; 32] = Sha256::digest(digest).into();
            assert!(req.starts_with("POST /api/v1/log/entries HTTP/1.1"));
            assert!(req.contains("\"kind\":\"hashedrekord\""));
            assert!(req.contains(&hex::encode(expected_sha256)));

            let body_split = req.find("\r\n\r\n").unwrap();
            let req_body = &req[body_split + 4..];
            let body_b64 = STANDARD.encode(req_body.as_bytes());
            let leaf_h = crate::rfc6962::hash_leaf(req_body.as_bytes());
            let sibling = [0x33u8; 32];
            let mut hasher = Sha256::new();
            hasher.update([0x01u8]);
            hasher.update(leaf_h);
            hasher.update(sibling);
            let root: [u8; 32] = hasher.finalize().into();

            let note_body = format!("{origin}\n2\n{}\n", STANDARD.encode(root));
            let ckpt_sig: Signature = log_key.sign(note_body.as_bytes());
            let ckpt_sig_der = ckpt_sig.to_der();
            let mut sig_blob = Vec::with_capacity(4 + ckpt_sig_der.as_bytes().len());
            sig_blob.extend_from_slice(&log_id_bytes[..4]);
            sig_blob.extend_from_slice(ckpt_sig_der.as_bytes());
            let checkpoint = format!(
                "{note_body}\n\u{2014} {origin} {}\n",
                STANDARD.encode(&sig_blob)
            );

            let integrated_time = 1_770_000_000i64;
            let set_payload = format!(
                r#"{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{log_id_hex_srv}","logIndex":0}}"#
            );
            let set_sig: Signature = log_key.sign(set_payload.as_bytes());
            let set_b64 = STANDARD.encode(set_sig.to_der().as_bytes());

            let resp_json = serde_json::json!({
                "24296fb24b8ad77a0000000000000001": {
                    "body": body_b64,
                    "integratedTime": integrated_time,
                    "logID": log_id_hex_srv,
                    "logIndex": 0,
                    "verification": {
                        "signedEntryTimestamp": set_b64,
                        "inclusionProof": {
                            "logIndex": 0,
                            "treeSize": 2,
                            "rootHash": hex::encode(root),
                            "hashes": [hex::encode(sibling)],
                            "checkpoint": checkpoint
                        }
                    }
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
        });

        let submitter = HttpRekorSubmitter::new(&base_url, origin)
            .unwrap()
            .with_trusted_root_json(trusted_root_json.clone());
        let witness = submitter
            .submit_hashedrekord(&digest, &MockRekorSigner)
            .unwrap();
        verify_recorded_witness_with_root(&digest, &witness, &trusted_root_json).unwrap();
        assert_eq!(witness.log_index, 0);
        assert_eq!(witness.tree_size, 2);
        assert!(witness.signed_entry_timestamp.is_some());
    }

    #[tokio::test]
    async fn http_rekor_submitter_rejects_cross_origin_conflict_location_and_redirects() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Rejeita URLs inseguras (plain HTTP externo, userinfo, link-local/metadata).
        for bad_url in [
            "http://rekor.sigstore.dev",
            "https://user:pass@rekor.sigstore.dev",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "http://[fe80::1]:8080",
            "http://[::ffff:169.254.169.254]:8080",
        ] {
            assert_eq!(
                HttpRekorSubmitter::new(bad_url, DEFAULT_REKOR_ORIGIN).err(),
                Some(ChainError::ExternalAnchorRekor(
                    REKOR_ERR_INVALID_ENDPOINT_URL
                )),
                "deve rejeitar base_url insegura: {bad_url}"
            );
            assert_eq!(
                HttpRekorSubmitter::from_secret_bytes(bad_url, DEFAULT_REKOR_ORIGIN, &[0x11u8; 32])
                    .err(),
                Some(ChainError::ExternalAnchorRekor(
                    REKOR_ERR_INVALID_ENDPOINT_URL
                )),
                "from_secret_bytes deve rejeitar base_url insegura: {bad_url}"
            );
        }

        // 2. Rejeita redirect HTTP 302 sem seguir para outro host/endpoint.
        let evil_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        let evil_hit = Arc::new(AtomicBool::new(false));
        let evil_hit_flag = Arc::clone(&evil_hit);
        let evil_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = evil_listener.accept().await {
                evil_hit_flag.store(true, Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_task = tokio::spawn(async move {
            let (mut sock, _) = redirect_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let submitter = HttpRekorSubmitter::from_secret_bytes(
            format!("http://{redirect_addr}"),
            DEFAULT_REKOR_ORIGIN,
            &[0x22u8; 32],
        )
        .unwrap();
        let err = submitter
            .submit_checkpoint_digest(&[0xAAu8; 32])
            .await
            .expect_err("redirect 302 deve falhar fechado");
        redirect_task.await.unwrap();
        evil_task.abort();
        assert_eq!(
            err,
            ChainError::ExternalAnchorRekor(REKOR_ERR_REDIRECT_REJECTED)
        );
        assert!(
            !evil_hit.load(Ordering::SeqCst),
            "Policy::none() não pode seguir redirect para servidor externo"
        );

        // 3. Rejeita Location cross-origin em 409 Conflict antes de emitir GET.
        let cross_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cross_addr = cross_listener.local_addr().unwrap();
        let cross_hit = Arc::new(AtomicBool::new(false));
        let cross_hit_flag = Arc::clone(&cross_hit);
        let cross_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = cross_listener.accept().await {
                cross_hit_flag.store(true, Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });

        let conflict_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let conflict_addr = conflict_listener.local_addr().unwrap();
        let conflict_task = tokio::spawn(async move {
            let (mut sock, _) = conflict_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\nLocation: http://{cross_addr}/api/v1/log/entries/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let conflict_submitter = HttpRekorSubmitter::from_secret_bytes(
            format!("http://{conflict_addr}"),
            DEFAULT_REKOR_ORIGIN,
            &[0x33u8; 32],
        )
        .unwrap();
        let conflict_err = conflict_submitter
            .submit_checkpoint_digest(&[0xBBu8; 32])
            .await
            .expect_err("Location cross-origin em 409 Conflict deve falhar fechado");
        conflict_task.await.unwrap();
        cross_task.abort();
        assert_eq!(
            conflict_err,
            ChainError::ExternalAnchorRekor(REKOR_ERR_CROSS_ORIGIN_LOCATION)
        );
        assert!(
            !cross_hit.load(Ordering::SeqCst),
            "409 Conflict cross-origin não pode disparar GET externo"
        );

        // 4. Rejeita resposta acima de MAX_REKOR_RESPONSE_BYTES.
        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_task = tokio::spawn(async move {
            let (mut sock, _) = big_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let oversized_len = MAX_REKOR_RESPONSE_BYTES + 64;
            let head = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let chunk = vec![b' '; 64 * 1024];
            let mut remaining = oversized_len;
            while remaining > 0 {
                let to_write = remaining.min(chunk.len());
                if sock.write_all(&chunk[..to_write]).await.is_err() {
                    break;
                }
                remaining -= to_write;
            }
        });

        let big_submitter = HttpRekorSubmitter::from_secret_bytes(
            format!("http://{big_addr}"),
            DEFAULT_REKOR_ORIGIN,
            &[0x44u8; 32],
        )
        .unwrap();
        let big_err = big_submitter
            .submit_checkpoint_digest(&[0xCCu8; 32])
            .await
            .expect_err("resposta acima de MAX_REKOR_RESPONSE_BYTES deve falhar fechado");
        let _ = big_task.await;
        assert_eq!(
            big_err,
            ChainError::ExternalAnchorRekor(REKOR_ERR_RESPONSE_TOO_LARGE)
        );
    }
}
