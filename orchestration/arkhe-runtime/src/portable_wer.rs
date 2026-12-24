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
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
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

/// Limite máximo (2 MiB) para leitura de corpo de resposta HTTP de provedores KMS/TSA e webhooks.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Timeout padrão de conexão TCP/TLS para egresso HTTP endurecido.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

fn is_forbidden_link_local_or_metadata_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("metadata.google.internal")
        || normalized.eq_ignore_ascii_case("metadata.goog")
        || normalized.eq_ignore_ascii_case("metadata")
        || normalized.eq_ignore_ascii_case("metadata.aws.internal")
        || normalized.eq_ignore_ascii_case("instance-data")
    {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local() || v4.is_unspecified(),
        Ok(std::net::IpAddr::V6(v6)) => {
            if v6.is_unspecified() {
                return true;
            }
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS IMDSv2 IPv6 endpoint fd00:ec2::254
            if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local() || v4.is_unspecified();
            }
            let is_v4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compat {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return v4.is_link_local() || v4.is_unspecified();
            }
            false
        }
        Err(_) => false,
    }
}

fn is_strict_loopback_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
        Ok(std::net::IpAddr::V6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

/// Valida a URL de egresso HTTP para serviços externos (KMS, TSA, provedores e webhooks governados),
/// exigindo `https://` ou (quando `allow_loopback_http == true`) `http://` estritamente em loopback,
/// rejeitando credenciais embutidas (userinfo), caracteres de controle/espaços nas bordas,
/// endereços link-local/não especificados e endpoints de metadados cloud.
pub fn validate_service_url_with_policy(endpoint: &str, allow_loopback_http: bool) -> Result<()> {
    if endpoint.is_empty()
        || endpoint.trim() != endpoint
        || endpoint.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("external endpoint URL must not be empty or contain control chars".into());
    }
    let parsed =
        reqwest::Url::parse(endpoint).map_err(|e| format!("invalid external endpoint URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("external endpoint URL must not embed credentials (userinfo)".into());
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err("external endpoint must use https:// or loopback http://".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "external endpoint URL missing host".to_string())?;
    if host.trim_end_matches('.').is_empty() {
        return Err("external endpoint URL missing host".into());
    }
    if is_forbidden_link_local_or_metadata_host(host) {
        return Err("external endpoint URL targets forbidden link-local or metadata host".into());
    }
    if scheme == "http" && (!allow_loopback_http || !is_strict_loopback_host(host)) {
        if allow_loopback_http {
            return Err("external KMS/TSA endpoint must use https:// or loopback http://".into());
        }
        return Err(
            "external endpoint must use https:// (raw http:// rejected outside explicit local test loopback)"
                .into(),
        );
    }
    Ok(())
}

/// Alias interno para compatibilidade com chamadores de `arkhe-runtime`.
pub(crate) fn validate_service_url_with_loopback(
    endpoint: &str,
    allow_loopback_http: bool,
) -> Result<()> {
    validate_service_url_with_policy(endpoint, allow_loopback_http)
}

/// Valida a URL de egresso HTTP para serviços externos (KMS, TSA e webhooks governados).
pub fn validate_service_url(endpoint: &str) -> Result<()> {
    validate_service_url_with_policy(endpoint, true)
}

/// Constrói um cliente HTTP endurecido com redirecionamentos 3xx desabilitados (`Policy::none`)
/// e timeout explícito de conexão TCP/TLS.
pub fn build_hardened_http_client(
    timeout: Option<Duration>,
    label: &str,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_HTTP_CONNECT_TIMEOUT);
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    builder
        .build()
        .map_err(|e| format!("failed building {label} HTTP client: {e}"))
}

/// Lê o corpo de uma resposta HTTP respeitando um limite máximo estrito de bytes (fail-closed),
/// rejeitando tanto cabeçalhos `Content-Length` excessivos quanto streams em chunks acima de `max_bytes`.
pub async fn read_http_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "{label} response body exceeds maximum size limit of {max_bytes} bytes"
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed to read {label} response body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "{label} response body exceeds maximum size limit of {max_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// HTTP KMS/HSM signing backend. Never stores raw key material locally; authenticates
/// using an optional bearer token read from an environment variable.
pub struct HttpKmsBackend {
    endpoint_url: String,
    bearer_token_env: Option<String>,
    timeout: Duration,
    client: reqwest::Client,
}

impl HttpKmsBackend {
    pub fn new(endpoint_url: impl Into<String>, bearer_token_env: Option<String>) -> Result<Self> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        let client = build_hardened_http_client(Some(DEFAULT_HTTP_TIMEOUT), "KMS")?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            timeout: DEFAULT_HTTP_TIMEOUT,
            client,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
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
        let body = json!({
            "key_id": key_id,
            "payload_hex": hex::encode(payload),
        });
        let mut req = self
            .client
            .post(&self.endpoint_url)
            .timeout(self.timeout)
            .json(&body);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|e| format!("KMS request failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "KMS endpoint redirect HTTP {} rejected (fail-closed)",
                status.as_u16()
            ));
        }
        if !status.is_success() {
            return Err(format!("KMS endpoint returned HTTP {status}"));
        }
        let resp_bytes = read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "KMS").await?;
        let parsed: HttpKmsSignResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid KMS response: {e}"))?;
        let bytes = hex::decode(&parsed.signature_hex)
            .map_err(|e| format!("invalid KMS signature hex: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| "KMS signature must be 64 bytes".to_string())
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
    timeout: Duration,
    client: reqwest::Client,
    nonce_counter: AtomicU64,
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
        let client = build_hardened_http_client(Some(DEFAULT_HTTP_TIMEOUT), "RFC 3161 TSA")?;
        Ok(Self {
            tsa_id,
            endpoint_url,
            bearer_token_env,
            timeout: DEFAULT_HTTP_TIMEOUT,
            client,
            nonce_counter: AtomicU64::new(1),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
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
        let tsa_id = self.tsa_id.clone();

        let mut req = self
            .client
            .post(&self.endpoint_url)
            .timeout(self.timeout)
            .header(reqwest::header::CONTENT_TYPE, "application/timestamp-query")
            .header(reqwest::header::ACCEPT, "application/timestamp-reply")
            .body(req_der);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|e| format!("RFC 3161 TSA request failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "RFC 3161 TSA endpoint redirect HTTP {} rejected (fail-closed)",
                status.as_u16()
            ));
        }
        if !status.is_success() {
            return Err(format!("RFC 3161 TSA endpoint returned HTTP {status}"));
        }
        let resp_bytes =
            read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "RFC 3161 TSA").await?;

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
}

impl HttpTimestampProvider {
    pub fn new(endpoint_url: impl Into<String>, bearer_token_env: Option<String>) -> Result<Self> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url)?;
        let client = build_hardened_http_client(Some(DEFAULT_HTTP_TIMEOUT), "HTTP timestamp")?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            client,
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
        let body = json!({
            "root_hex": hex::encode(checkpoint.root),
            "log_id_hex": hex::encode(checkpoint.log_id),
            "leaf_count": checkpoint.leaf_count,
            "issued_at": checkpoint.issued_at,
            "timestamp_imprint_hex": hex::encode(checkpoint.timestamp_imprint()),
        });
        let mut req = self.client.post(&self.endpoint_url).json(&body);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|e| format!("timestamp authority request failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "TSA endpoint redirect HTTP {} rejected (fail-closed)",
                status.as_u16()
            ));
        }
        if !status.is_success() {
            return Err(format!("TSA endpoint returned HTTP {status}"));
        }
        let resp_bytes = read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "TSA").await?;
        serde_json::from_slice::<TimestampProof>(&resp_bytes)
            .map_err(|e| format!("invalid TSA response: {e}"))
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

    fn write_replica_sync(path: &Path, bytes: &[u8], digest: [u8; 32]) -> Result<String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if path.exists() {
            let existing = fs::read(path).map_err(|e| e.to_string())?;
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
                .open(path)
                .map_err(|e| format!("WORM write failed: {e}"))?;
            file.write_all(bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| format!("WORM sync failed: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o444);
                fs::set_permissions(path, perms)
                    .map_err(|e| format!("WORM chmod read-only failed: {e}"))?;
            }
        }
        Ok(format!("worm://{}", path.display()))
    }

    async fn put_replicas_blocking(
        &self,
        object_key: &str,
        bytes: &[u8],
        digest: [u8; 32],
    ) -> Result<Vec<String>> {
        let mut paths = Vec::with_capacity(self.replica_roots.len());
        for root in &self.replica_roots {
            paths.push(Self::safe_object_path(root, object_key)?);
        }
        let shared_bytes: Arc<[u8]> = Arc::from(bytes);
        let mut handles = Vec::with_capacity(paths.len());
        for path in paths {
            let payload = Arc::clone(&shared_bytes);
            handles.push(tokio::task::spawn_blocking(move || {
                Self::write_replica_sync(&path, &payload, digest)
            }));
        }
        let mut uris = Vec::with_capacity(handles.len());
        for handle in handles {
            let uri = handle
                .await
                .map_err(|e| format!("WORM blocking task failed: {e}"))??;
            uris.push(uri);
        }
        Ok(uris)
    }

    async fn get_verified_blocking(
        &self,
        object_key: &str,
        expected_sha256: [u8; 32],
    ) -> Result<Vec<u8>> {
        let mut paths = Vec::with_capacity(self.replica_roots.len());
        for root in &self.replica_roots {
            paths.push(Self::safe_object_path(root, object_key)?);
        }
        tokio::task::spawn_blocking(move || {
            let mut last_err = "no WORM replicas configured".to_string();
            for path in paths {
                match fs::read(&path) {
                    Ok(bytes) => {
                        if sha256(&bytes) == expected_sha256 {
                            return Ok(bytes);
                        }
                        last_err = "WORM replica SHA-256 verification failed".into();
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
            Err(last_err)
        })
        .await
        .map_err(|e| format!("WORM read blocking task failed: {e}"))?
    }
}

#[async_trait]
impl WormObjectStore for ReplicatedWormObjectStore {
    async fn put_immutable(&self, object_key: &str, bytes: &[u8]) -> Result<WormObjectReceipt> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_LOG_BYTES {
            return Err("WORM object outside allowed size bounds".into());
        }
        let digest = sha256(bytes);
        let uris = self
            .put_replicas_blocking(object_key, bytes, digest)
            .await?;
        Ok(WormObjectReceipt {
            primary_uri: uris[0].clone(),
            replica_uris: uris,
            sha256: digest,
            byte_len: bytes.len(),
        })
    }

    async fn get_verified(&self, object_key: &str, expected_sha256: &[u8; 32]) -> Result<Vec<u8>> {
        self.get_verified_blocking(object_key, *expected_sha256)
            .await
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

/// Estado verificado de um log JSONL de `PortableWer`, contendo as entradas
/// validadas em sequência e o acumulador `Mmr` já populado.
pub struct VerifiedLogState {
    pub entries: Vec<PortableWer>,
    pub mmr: Mmr,
}

struct Lock(Option<PathBuf>);
impl Lock {
    fn acquire(path: &Path) -> Result<Self> {
        let lock_path = path.with_extension("lock");
        let _handle = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|e| format!("journal lock: {e}"))?;
        Ok(Self(Some(lock_path)))
    }

    fn release(mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn verify_sequence(rows: Vec<PortableWer>, trust: &WerTrust) -> Result<VerifiedLogState> {
    let mut mmr = Mmr::new();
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
        mmr.append(row.record_hash.0);
        if row.checkpoint.root != mmr.root()
            || row.checkpoint.peaks != mmr.peaks()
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
    Ok(VerifiedLogState { entries: rows, mmr })
}

/// Lê e verifica um arquivo local JSONL de exportação offline, retornando
/// as entradas verificadas e o estado `Mmr` correspondente.
pub fn read_log_verified(path: &Path, trust: &WerTrust) -> Result<VerifiedLogState> {
    if !path.exists() {
        return Ok(VerifiedLogState {
            entries: vec![],
            mmr: Mmr::new(),
        });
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
    verify_sequence(rows, trust)
}

/// Read and verify a local JSONL offline verification export.
pub fn read_log(path: &Path, trust: &WerTrust) -> Result<Vec<PortableWer>> {
    read_log_verified(path, trust).map(|state| state.entries)
}

fn acquire_lock_and_read_log_sync(
    path: &Path,
    trust: &WerTrust,
) -> Result<(Lock, VerifiedLogState)> {
    let lock = Lock::acquire(path)?;
    let state = read_log_verified(path, trust)?;
    Ok((lock, state))
}

async fn acquire_lock_and_read_log_blocking(
    path: PathBuf,
    trust: WerTrust,
) -> Result<(Lock, VerifiedLogState)> {
    tokio::task::spawn_blocking(move || acquire_lock_and_read_log_sync(&path, &trust))
        .await
        .map_err(|e| format!("journal read blocking task failed: {e}"))?
}

fn append_bundle_line_sync(
    path: &Path,
    bytes: &[u8],
    expected_record_hash: Digest32,
) -> Result<()> {
    let existing_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let expected_len = existing_len
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| "journal size overflow".to_string())?;
    if expected_len > MAX_LOG_BYTES {
        return Err("journal too large".into());
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| e.to_string())?;
    drop(file);

    let actual_len = fs::metadata(path).map_err(|e| e.to_string())?.len();
    if actual_len != expected_len {
        return Err("journal readback mismatch".into());
    }
    let mut tail_file = File::open(path).map_err(|e| e.to_string())?;
    tail_file
        .seek(SeekFrom::Start(existing_len))
        .map_err(|e| e.to_string())?;
    let mut tail = vec![0u8; bytes.len()];
    tail_file.read_exact(&mut tail).map_err(|e| e.to_string())?;
    let tail_str = std::str::from_utf8(&tail).map_err(|e| e.to_string())?;
    if !tail_str.ends_with('\n') {
        return Err("journal readback mismatch".into());
    }
    let decoded: PortableWer =
        serde_json::from_str(tail_str.trim_end_matches('\n')).map_err(|e| e.to_string())?;
    if decoded.record_hash != expected_record_hash {
        return Err("journal readback mismatch".into());
    }
    Ok(())
}

async fn append_bundle_line_blocking(
    path: PathBuf,
    bytes: Vec<u8>,
    expected_record_hash: Digest32,
    lock: Lock,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let res = append_bundle_line_sync(&path, &bytes, expected_record_hash);
        lock.release();
        res
    })
    .await
    .map_err(|e| format!("journal append blocking task failed: {e}"))?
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
    mmr: &Mmr,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    trust: &WerTrust,
    issued_at: u64,
    timestamp_provider: Option<&dyn TimestampProvider>,
) -> Result<PortableWer> {
    let prev_peaks = mmr.peaks();
    build_signed_bundle_from_peaks(
        mmr.len(),
        &prev_peaks,
        intent,
        worker,
        worker_signer,
        log_signer,
        trust,
        issued_at,
        timestamp_provider,
    )
    .await
}

fn validate_append_preconditions(
    entries: &[PortableWer],
    worker: &WorkerExecutionRecord,
    issued_at: u64,
) -> Result<()> {
    if entries.len() >= MAX_LEAVES
        || entries
            .iter()
            .any(|r| r.signed_wer.worker.execution_id == worker.execution_id)
    {
        return Err("duplicate execution ID or full journal".into());
    }
    if entries
        .last()
        .is_some_and(|r| issued_at < r.checkpoint.issued_at)
    {
        return Err("checkpoint time regression".into());
    }
    Ok(())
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

    let (lock, state) =
        acquire_lock_and_read_log_blocking(path.to_path_buf(), trust.clone()).await?;
    validate_append_preconditions(&state.entries, &worker, issued_at)?;

    let bundle = build_signed_bundle(
        &state.mmr,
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
    append_bundle_line_blocking(path.to_path_buf(), bytes, bundle.record_hash, lock).await?;
    Ok(bundle)
}

/// Append only after host-side validation. Local-only synchronous wrapper over
/// `build_signed_bundle` using in-memory `SigningKey` signers and no network I/O.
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
    trust.verify_worker_signer_pinned(&ws, issued_at)?;
    trust.verify_log_signer_pinned(&ls, issued_at)?;

    let (lock, state) = acquire_lock_and_read_log_sync(path, trust)?;
    validate_append_preconditions(&state.entries, &worker, issued_at)?;

    let fut = std::pin::pin!(build_signed_bundle(
        &state.mmr, intent, worker, &ws, &ls, trust, issued_at, None
    ));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let bundle = match fut.poll(&mut cx) {
        std::task::Poll::Ready(res) => res?,
        std::task::Poll::Pending => {
            return Err("local-only append unexpectedly yielded Pending".into())
        }
    };
    let mut bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    append_bundle_line_sync(path, &bytes, bundle.record_hash)?;
    lock.release();
    Ok(bundle)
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
        let verified = verify_sequence(bundles, trust)?;
        Ok(verified.entries)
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
