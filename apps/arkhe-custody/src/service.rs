//! `arkhe-custody` service orchestration, pluggable rail adapters, and authenticated Axum router.

use crate::bundle::{
    canonical_tombstone_digest, decode_hex32, BitcoinAnchorReceipt, CompensationTombstone,
    CustodyCommitRequest, CustodyCommitResponse, CustodyCompensateRequest,
    CustodyCompensateResponse, CustodySagaStatus, MultiRailCustodyBundle,
};
use crate::revocation::{embed_revocation_collateral_into_token, RevocationFetcher};
use crate::store::CustodyStore;
use crate::worker::AnchorJob;
use crate::CustodyError;
use arkhe_chain::{
    btc_op_return, BitcoinBroadcastPolicy, HttpBitcoinRpc, HttpRekorSubmitter, PsbtSigner,
    RekorEntrySigner, RekorInclusionWitness,
};
use arkhe_core::egress::{is_loopback_ip, is_metadata_hostname, validate_outbound_ip};
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry, SyncHealthCheck};
use arkhe_verify_core::parse_json_value_no_duplicate_keys;
use arkhe_verify_core::rfc3161::{
    build_timestamp_req_der, parse_timestamp_resp_der, verify_cms_ocsp_responses_offline,
    verify_rfc3161_cms_token_with_crls,
};
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, Mutex};
use tracing::warn;

/// Timeout padrão de conexão TCP/TLS para clientes HTTP de KMS e TSA.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Tamanho máximo permitido (64 KiB) para corpo de resposta JSON do KMS.
pub const MAX_KMS_RESPONSE_BYTES: usize = 64 * 1024;

/// Tamanho máximo permitido (1 MiB) para corpo de resposta DER da TSA RFC 3161.
pub const MAX_TSA_RESPONSE_BYTES: usize = 1024 * 1024;

/// Teto máximo de bytes lidos por resposta HTTP de serviços KMS/TSA (1 MiB).
pub const MAX_CUSTODY_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return true;
    }
    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    ip_candidate.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

/// Valida a URL de um serviço de custódia (KMS/TSA) contra credenciais embutidas (`user:pass@`),
/// esquemas inválidos e endereços privados/RFC1918/CGNAT/ULA/metadados/link-local/não roteáveis.
pub fn validate_custody_service_url(raw: &str) -> Result<reqwest::Url, CustodyError> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| CustodyError::InvalidRequest(format!("URL de serviço inválida: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CustodyError::InvalidRequest(format!(
            "esquema não suportado em URL de serviço de custódia: {}",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CustodyError::InvalidRequest(
            "credenciais embutidas (user:pass@) são proibidas em URL de serviço de custódia".into(),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        CustodyError::InvalidRequest("URL de serviço de custódia sem host".into())
    })?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() || is_metadata_hostname(&host_lower) {
        return Err(CustodyError::InvalidRequest(format!(
            "host de metadata bloqueado em URL de serviço de custódia: {host_lower}"
        )));
    }
    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        validate_outbound_ip(ip, true).map_err(CustodyError::InvalidRequest)?;
    }
    Ok(parsed)
}

fn apply_w3c_headers(mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    for (name, value) in arkhe_telemetry::current_w3c_headers() {
        req = req.header(name, value);
    }
    req
}

fn build_hardened_http_client(
    timeout: Duration,
    allow_loopback: bool,
    label: &str,
    err_ctor: fn(String) -> CustodyError,
) -> Result<reqwest::Client, CustodyError> {
    let connect_timeout = DEFAULT_HTTP_CONNECT_TIMEOUT.min(timeout);
    arkhe_core::egress::build_hardened_http_client(timeout, connect_timeout, allow_loopback)
        .map_err(|e| err_ctor(format!("{label} HTTP client error: {e}")))
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
    err_ctor: fn(String) -> CustodyError,
) -> Result<Vec<u8>, CustodyError> {
    if resp.status().is_redirection() {
        return Err(err_ctor(format!(
            "{label} rejected HTTP redirect {}",
            resp.status()
        )));
    }
    if !resp.status().is_success() {
        return Err(err_ctor(format!("{label} returned HTTP {}", resp.status())));
    }
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(err_ctor(format!(
                "{label} Content-Length {content_len} exceeds limit of {max_bytes} bytes"
            )));
        }
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| err_ctor(format!("{label} body read failed: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(err_ctor(format!(
                "{label} response body exceeds limit of {max_bytes} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Remote KMS/HSM signer for custody commitment checkpoints.
#[async_trait]
pub trait KmsCheckpointSigner: Send + Sync {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError>;

    /// Lightweight reachability check for readiness probes.
    async fn health_check(&self) -> bool {
        true
    }
}

/// Authenticated HTTP KMS/HSM client (`POST /v1/sign` with Bearer token).
#[derive(Debug, Clone)]
pub struct HttpKmsCheckpointSigner {
    endpoint: String,
    bearer_token: String,
    key_id: String,
    client: reqwest::Client,
}

impl HttpKmsCheckpointSigner {
    pub fn new(
        endpoint: impl Into<String>,
        bearer_token: impl Into<String>,
        key_id: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, CustodyError> {
        let endpoint = endpoint.into();
        let validated = validate_custody_service_url(&endpoint)
            .map_err(|e| CustodyError::Kms(format!("KMS endpoint rejected: {e}")))?;
        let client = build_hardened_http_client(
            timeout,
            is_loopback_url(&validated),
            "KMS",
            CustodyError::Kms,
        )?;
        Ok(Self {
            endpoint: validated.to_string(),
            bearer_token: bearer_token.into(),
            key_id: key_id.into(),
            client,
        })
    }
}

#[async_trait]
impl KmsCheckpointSigner for HttpKmsCheckpointSigner {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError> {
        #[derive(Serialize)]
        struct Req<'a> {
            key_id: &'a str,
            digest_b64: String,
        }
        #[derive(Deserialize)]
        struct Resp {
            signature_b64: String,
            #[serde(default)]
            key_id: Option<String>,
        }

        let resp = apply_w3c_headers(
            self.client
                .post(&self.endpoint)
                .bearer_auth(&self.bearer_token)
                .json(&Req {
                    key_id: &self.key_id,
                    digest_b64: STANDARD.encode(commitment),
                }),
        )
        .send()
        .await
        .map_err(|e| CustodyError::Kms(format!("KMS request failed: {e}")))?;
        let raw_bytes =
            read_bounded_response_bytes(resp, MAX_KMS_RESPONSE_BYTES, "KMS", CustodyError::Kms)
                .await?;
        let body: Resp = serde_json::from_slice(&raw_bytes)
            .map_err(|e| CustodyError::Kms(format!("invalid KMS response JSON: {e}")))?;
        Ok((
            body.signature_b64,
            body.key_id.unwrap_or_else(|| self.key_id.clone()),
        ))
    }

    async fn health_check(&self) -> bool {
        match self
            .client
            .head(&self.endpoint)
            .bearer_auth(&self.bearer_token)
            .send()
            .await
        {
            Ok(resp) => !resp.status().is_server_error() && !resp.status().is_redirection(),
            Err(_) => false,
        }
    }
}

/// RFC 3161 TSA client returning raw DER CMS `TimeStampToken` bytes for a 32-byte digest.
#[async_trait]
pub trait TsaClient: Send + Sync {
    async fn timestamp_digest(&self, commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError>;

    /// Lightweight reachability check for readiness probes.
    async fn health_check(&self) -> bool {
        true
    }
}

/// Standard RFC 3161 HTTP/HTTPS TSA client (`application/timestamp-query`).
#[derive(Debug, Clone)]
pub struct HttpTsaClient {
    endpoint: String,
    bearer_token: Option<String>,
    client: reqwest::Client,
}

impl HttpTsaClient {
    pub fn new(
        endpoint: impl Into<String>,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, CustodyError> {
        let endpoint = endpoint.into();
        let validated = validate_custody_service_url(&endpoint)
            .map_err(|e| CustodyError::Tsa(format!("TSA endpoint rejected: {e}")))?;
        let client = build_hardened_http_client(
            timeout,
            is_loopback_url(&validated),
            "TSA",
            CustodyError::Tsa,
        )?;
        Ok(Self {
            endpoint: validated.to_string(),
            bearer_token,
            client,
        })
    }
}

#[async_trait]
impl TsaClient for HttpTsaClient {
    async fn timestamp_digest(&self, commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        let tsq = build_timestamp_req_der(commitment, None)
            .map_err(|e| CustodyError::Tsa(format!("failed to encode TimeStampReq: {e}")))?;
        let mut req = self
            .client
            .post(&self.endpoint)
            .header(header::CONTENT_TYPE, "application/timestamp-query")
            .body(tsq);
        if let Some(ref token) = self.bearer_token {
            req = req.bearer_auth(token);
        }
        let resp = apply_w3c_headers(req)
            .send()
            .await
            .map_err(|e| CustodyError::Tsa(format!("TSA request failed: {e}")))?;
        let tsr_bytes =
            read_bounded_response_bytes(resp, MAX_TSA_RESPONSE_BYTES, "TSA", CustodyError::Tsa)
                .await?;
        parse_timestamp_resp_der(&tsr_bytes)
            .map_err(|e| CustodyError::Tsa(format!("invalid RFC 3161 TimeStampResp: {e}")))
    }

    async fn health_check(&self) -> bool {
        let mut req = self.client.head(&self.endpoint);
        if let Some(ref token) = self.bearer_token {
            req = req.bearer_auth(token);
        }
        match req.send().await {
            Ok(resp) => !resp.status().is_server_error() && !resp.status().is_redirection(),
            Err(_) => false,
        }
    }
}

/// Sigstore Rekor `hashedrekord` anchoring rail.
#[async_trait]
pub trait RekorRail: Send + Sync {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<RekorInclusionWitness, CustodyError>;
}

/// Live Sigstore Rekor rail backed by [`HttpRekorSubmitter`].
pub struct LiveRekorRail {
    submitter: HttpRekorSubmitter,
    signer: Arc<dyn RekorEntrySigner + Send + Sync>,
}

impl LiveRekorRail {
    pub fn new(
        submitter: HttpRekorSubmitter,
        signer: Arc<dyn RekorEntrySigner + Send + Sync>,
    ) -> Self {
        Self { submitter, signer }
    }
}

#[async_trait]
impl RekorRail for LiveRekorRail {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<RekorInclusionWitness, CustodyError> {
        let submitter = self.submitter.clone();
        let signer = Arc::clone(&self.signer);
        let digest = *commitment;
        let span = tracing::Span::current();
        tokio::task::spawn_blocking(move || {
            let _entered = span.enter();
            submitter.submit_hashedrekord(&digest, signer.as_ref())
        })
        .await
        .map_err(|e| CustodyError::Rekor(format!("Rekor task join failed: {e}")))?
        .map_err(|e| CustodyError::Rekor(e.to_string()))
    }
}

/// Bitcoin L1 `OP_RETURN` anchoring rail.
#[async_trait]
pub trait BitcoinRail: Send + Sync {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<BitcoinAnchorReceipt, CustodyError>;
}

/// Live Bitcoin `OP_RETURN` rail backed by [`HttpBitcoinRpc`] + [`BitcoinBroadcastPolicy`]
/// + an isolated [`PsbtSigner`] (zero raw private keys in env vars).
pub struct LiveBitcoinRail {
    rpc: HttpBitcoinRpc,
    policy: BitcoinBroadcastPolicy,
    chain_policy: Option<arkhe_chain::BitcoinChainPolicy>,
    signer: Arc<dyn PsbtSigner + Send + Sync>,
}

impl LiveBitcoinRail {
    pub fn new(
        rpc: HttpBitcoinRpc,
        policy: BitcoinBroadcastPolicy,
        signer: Arc<dyn PsbtSigner + Send + Sync>,
    ) -> Self {
        Self {
            rpc,
            policy,
            chain_policy: None,
            signer,
        }
    }

    /// Configura a política SPV Bitcoin com checkpoint fixado para verificação pós-broadcast.
    pub fn with_chain_policy(mut self, chain_policy: arkhe_chain::BitcoinChainPolicy) -> Self {
        self.chain_policy = Some(chain_policy);
        self
    }
}

#[async_trait]
impl BitcoinRail for LiveBitcoinRail {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<BitcoinAnchorReceipt, CustodyError> {
        let rpc = self.rpc.clone();
        let policy = self.policy.clone();
        let chain_policy = self.chain_policy.clone();
        let signer = Arc::clone(&self.signer);
        let digest = *commitment;
        let op_return = btc_op_return(&digest);
        let proof = tokio::task::spawn_blocking(move || {
            let chain_policy = chain_policy
                .as_ref()
                .ok_or(arkhe_chain::ChainError::BitcoinProof("unpinned_checkpoint"))?;
            let proof =
                rpc.broadcast_op_return_with_policy(&op_return, &policy, signer.as_ref())?;
            proof.verify(&digest, chain_policy)?;
            Ok::<_, arkhe_chain::ChainError>(proof)
        })
        .await
        .map_err(|e| CustodyError::Bitcoin(format!("Bitcoin task join failed: {e}")))?
        .map_err(|e| CustodyError::Bitcoin(e.to_string()))?;

        Ok(BitcoinAnchorReceipt {
            txid: proof.txid_display_hex(),
            op_return_hex: hex::encode(op_return),
            broadcast: true,
            proof,
        })
    }
}

type AnchoringLockMap = Arc<Mutex<HashMap<(String, String), Weak<Mutex<()>>>>>;

/// Core multi-rail custody service.
pub struct CustodyService {
    store: Arc<dyn CustodyStore>,
    snapshot_trust: SnapshotCheckpointTrust,
    kms_signer: Arc<dyn KmsCheckpointSigner>,
    tsa_client: Arc<dyn TsaClient>,
    tsa_trust_anchors_der: Vec<Vec<u8>>,
    revocation_fetcher: Arc<dyn RevocationFetcher>,
    rekor_rail: Option<Arc<dyn RekorRail>>,
    bitcoin_rail: Option<Arc<dyn BitcoinRail>>,
    /// When true, `commit` also submits to configured Rekor/Bitcoin rails synchronously.
    pub eager_external_anchoring: bool,
    /// When true (default), verifies the sealed RFC 3161 token + embedded CRLs before persisting.
    pub verify_tsa_on_commit: bool,
    /// Canal opcional para enfileirar jobs de ancoragem externa em segundo plano.
    anchor_sender: Option<mpsc::Sender<AnchorJob>>,
    /// Mapa de travas por `(tenant_id, receipt_id)` para serializar ancoragem concorrente e evitar transmissões duplicadas.
    anchoring_locks: AnchoringLockMap,
    /// Mapa de travas por `(tenant_id, idempotency_key)` para serializar commits concorrentes com a mesma chave.
    idempotency_locks: AnchoringLockMap,
}

impl CustodyService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<dyn CustodyStore>,
        snapshot_trust: SnapshotCheckpointTrust,
        kms_signer: Arc<dyn KmsCheckpointSigner>,
        tsa_client: Arc<dyn TsaClient>,
        tsa_trust_anchors_der: Vec<Vec<u8>>,
        revocation_fetcher: Arc<dyn RevocationFetcher>,
        rekor_rail: Option<Arc<dyn RekorRail>>,
        bitcoin_rail: Option<Arc<dyn BitcoinRail>>,
    ) -> Self {
        Self {
            store,
            snapshot_trust,
            kms_signer,
            tsa_client,
            tsa_trust_anchors_der,
            revocation_fetcher,
            rekor_rail,
            bitcoin_rail,
            eager_external_anchoring: true,
            verify_tsa_on_commit: true,
            anchor_sender: None,
            anchoring_locks: Arc::new(Mutex::new(HashMap::new())),
            idempotency_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_eager_external_anchoring(mut self, eager: bool) -> Self {
        self.eager_external_anchoring = eager;
        self
    }

    pub fn with_verify_tsa_on_commit(mut self, verify: bool) -> Self {
        self.verify_tsa_on_commit = verify;
        self
    }

    /// Conecta o canal limitado do worker assíncrono para enfileirar recibos em modo diferido.
    pub fn with_anchor_sender(mut self, sender: mpsc::Sender<AnchorJob>) -> Self {
        self.anchor_sender = Some(sender);
        self
    }

    /// Indica se há ao menos um trilho de ancoragem externa (Rekor ou Bitcoin) configurado.
    pub fn has_external_rails(&self) -> bool {
        self.rekor_rail.is_some() || self.bitcoin_rail.is_some()
    }

    /// Lista jobs pendentes de ancoragem no `CustodyStore` considerando apenas trilhos configurados.
    pub async fn list_unanchored(&self, limit: usize) -> Result<Vec<AnchorJob>, CustodyError> {
        let rows = self
            .store
            .list_unanchored(
                self.rekor_rail.is_some(),
                self.bitcoin_rail.is_some(),
                limit,
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|(tenant_id, receipt_id)| AnchorJob {
                tenant_id,
                receipt_id,
            })
            .collect())
    }

    async fn acquire_anchoring_lock(&self, tenant_id: &str, receipt_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.anchoring_locks.lock().await;
        locks.retain(|_, weak| weak.strong_count() > 0);
        let key = (tenant_id.to_string(), receipt_id.to_string());
        if let Some(existing) = locks.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let fresh = Arc::new(Mutex::new(()));
        locks.insert(key, Arc::downgrade(&fresh));
        fresh
    }

    async fn acquire_idempotency_lock(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Arc<Mutex<()>> {
        let mut locks = self.idempotency_locks.lock().await;
        locks.retain(|_, weak| weak.strong_count() > 0);
        let key = (tenant_id.to_string(), idempotency_key.to_string());
        if let Some(existing) = locks.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let fresh = Arc::new(Mutex::new(()));
        locks.insert(key, Arc::downgrade(&fresh));
        fresh
    }

    /// Commits a digest-only request across snapshot checkpoint validation, KMS signing,
    /// RFC 3161 sealing + CRL/OCSP revocation collateral embedding, optional eager Rekor
    /// and Bitcoin anchoring, and PostgreSQL persistence.
    pub async fn commit(
        &self,
        req: CustodyCommitRequest,
    ) -> Result<MultiRailCustodyBundle, CustodyError> {
        self.commit_with_idempotency(req, None).await
    }

    /// Commits a digest-only request with optional persisted `Idempotency-Key` reconciliation:
    /// - Replays deterministically when the same `(tenant_id, idempotency_key)` was already
    ///   committed with the exact same `commitment_digest_hex`.
    /// - Returns [`CustodyError::Conflict`] (`409 Conflict`) when reused with a different payload.
    pub async fn commit_with_idempotency(
        &self,
        req: CustodyCommitRequest,
        idempotency_key: Option<&str>,
    ) -> Result<MultiRailCustodyBundle, CustodyError> {
        let commitment = req.canonical_commitment_digest()?;

        // 1. Fail-closed signed corpus snapshot checkpoint verification.
        let expected_tenant = req
            .tenant_id
            .as_deref()
            .unwrap_or(&req.snapshot_checkpoint.tenant_id);
        let mmr_root = decode_hex32(&req.mmr_root_hex, "mmr_root_hex")?;
        req.snapshot_checkpoint
            .verify(expected_tenant, &mmr_root, None, &self.snapshot_trust)
            .map_err(|e| CustodyError::SnapshotCheckpoint(e.to_string()))?;

        let commitment_digest_hex = hex::encode(commitment);

        let _idem_lock = if let Some(key) = idempotency_key {
            let lock = self.acquire_idempotency_lock(expected_tenant, key).await;
            Some(lock)
        } else {
            None
        };
        let _idem_guard = match _idem_lock {
            Some(ref lock) => Some(lock.lock().await),
            None => None,
        };

        if let Some(key) = idempotency_key {
            if let Some((existing_commitment, existing_bundle)) = self
                .store
                .get_by_idempotency_key(expected_tenant, key)
                .await?
            {
                if existing_commitment == commitment_digest_hex {
                    return Ok(existing_bundle);
                }
                return Err(CustodyError::Conflict(
                    "Idempotency-Key já utilizada com payload divergente".into(),
                ));
            }
        }

        // Pre-check TSA trust anchors before launching any external rail request.
        if self.verify_tsa_on_commit && self.tsa_trust_anchors_der.is_empty() {
            return Err(CustodyError::Tsa(
                "verify_tsa_on_commit is enabled but tsa_trust_anchors_der is empty".into(),
            ));
        }

        let rekor_started = AtomicBool::new(false);
        let bitcoin_started = AtomicBool::new(false);

        // 2. Single-wave parallel fan-out across KMS, TSA+CRL+offline checks, Rekor, and Bitcoin.
        let kms_fut = self.kms_signer.sign_commitment(&commitment);

        let tsa_fut = async {
            // RFC 3161 TSA timestamping over commitment digest (never raw text).
            let raw_token_der = self.tsa_client.timestamp_digest(&commitment).await?;

            // Capture fresh CRL/OCSP collateral and embed CRLs into CMS SignedData.crls.
            let revocation_collateral = self
                .revocation_fetcher
                .fetch_for_cms_token(&raw_token_der)
                .await?;
            let sealed_token_der =
                embed_revocation_collateral_into_token(&raw_token_der, &revocation_collateral)?;

            // Verify RFC 3161 token + embedded CRLs offline before accepting the seal.
            if self.verify_tsa_on_commit {
                let extra_crls = revocation_collateral.decode_crls()?;
                let verified_tsa = verify_rfc3161_cms_token_with_crls(
                    &sealed_token_der,
                    &commitment,
                    &self.tsa_trust_anchors_der,
                    &extra_crls,
                )
                .map_err(|e| {
                    CustodyError::Tsa(format!("sealed RFC 3161 self-check failed: {e}"))
                })?;

                let ocsp_responses = revocation_collateral.decode_ocsp_responses()?;
                if !ocsp_responses.is_empty() {
                    verify_cms_ocsp_responses_offline(
                        &sealed_token_der,
                        &self.tsa_trust_anchors_der,
                        &ocsp_responses,
                        verified_tsa.gen_time,
                    )
                    .map_err(|e| {
                        CustodyError::Tsa(format!("sealed RFC 6960 OCSP self-check failed: {e}"))
                    })?;
                }
            }

            Ok::<_, CustodyError>((sealed_token_der, revocation_collateral))
        };

        let rekor_fut = async {
            if self.eager_external_anchoring {
                if let Some(ref rail) = self.rekor_rail {
                    rekor_started.store(true, Ordering::Relaxed);
                    return rail.anchor_digest(&commitment).await.map(Some);
                }
            }
            Ok::<_, CustodyError>(None)
        };

        let bitcoin_fut = async {
            if self.eager_external_anchoring {
                if let Some(ref rail) = self.bitcoin_rail {
                    bitcoin_started.store(true, Ordering::Relaxed);
                    return rail.anchor_digest(&commitment).await.map(Some);
                }
            }
            Ok::<_, CustodyError>(None)
        };

        let (
            (kms_signature_b64, kms_key_id),
            (sealed_token_der, revocation_collateral),
            rekor_witness,
            bitcoin_anchor,
        ) = match tokio::try_join!(kms_fut, tsa_fut, rekor_fut, bitcoin_fut) {
            Ok(results) => results,
            Err(err) => {
                let rekor_was_started = rekor_started.load(Ordering::Relaxed);
                let bitcoin_was_started = bitcoin_started.load(Ordering::Relaxed);
                if rekor_was_started || bitcoin_was_started {
                    let traceparent = arkhe_telemetry::current_traceparent().unwrap_or_default();
                    arkhe_observability::record_saga_compensation(
                        "custody_commit_fanout",
                        "partial_external_anchor_abort",
                    );
                    tracing::warn!(
                        saga_id = %commitment_digest_hex,
                        traceparent = %traceparent,
                        rekor_started = rekor_was_started,
                        bitcoin_started = bitcoin_was_started,
                        error = %err,
                        "custody commit aborted during parallel fan-out after external anchoring started; Saga compensation required"
                    );
                }
                return Err(err);
            }
        };

        let all_configured_rails_anchored = (self.rekor_rail.is_none() || rekor_witness.is_some())
            && (self.bitcoin_rail.is_none() || bitcoin_anchor.is_some());
        let initial_saga_status = if all_configured_rails_anchored {
            CustodySagaStatus::Anchored
        } else {
            CustodySagaStatus::CustodyCommitted
        };

        let bundle = MultiRailCustodyBundle {
            version: 1,
            receipt_id: uuid::Uuid::now_v7().to_string(),
            created_at_unix: chrono::Utc::now().timestamp(),
            commitment_digest_hex,
            query_digest_hex: req.query_digest_hex,
            answer_digest_hex: req.answer_digest_hex,
            evidence_ids: req.evidence_ids,
            snapshot_checkpoint: req.snapshot_checkpoint,
            kms_signature_b64,
            kms_key_id,
            rfc3161_token_der_b64: STANDARD.encode(&sealed_token_der),
            revocation_collateral,
            rekor_witness,
            bitcoin_anchor,
            saga_status: Some(initial_saga_status),
            compensation_tombstone: None,
        };

        if let Err(err) = self
            .store
            .insert_bundle_with_idempotency(&bundle, idempotency_key)
            .await
        {
            if bundle.rekor_witness.is_some() || bundle.bitcoin_anchor.is_some() {
                let traceparent = arkhe_telemetry::current_traceparent().unwrap_or_default();
                arkhe_observability::record_saga_compensation(
                    "custody_insert_bundle",
                    "store_persist_failed_after_anchor",
                );
                tracing::error!(
                    saga_id = %bundle.commitment_digest_hex,
                    receipt_id = %bundle.receipt_id,
                    traceparent = %traceparent,
                    rekor_anchored = bundle.rekor_witness.is_some(),
                    bitcoin_anchored = bundle.bitcoin_anchor.is_some(),
                    error = %err,
                    "custody bundle persistence failed after external rail anchoring; Saga compensation required"
                );
            }
            return Err(err);
        }

        if !self.eager_external_anchoring && self.has_external_rails() {
            if let Some(ref sender) = self.anchor_sender {
                let job = AnchorJob {
                    tenant_id: bundle.snapshot_checkpoint.tenant_id.clone(),
                    receipt_id: bundle.receipt_id.clone(),
                };
                if let Err(err) = sender.try_send(job) {
                    warn!(
                        receipt_id = %bundle.receipt_id,
                        error = %err,
                        "canal de ancoragem em segundo plano indisponível; varredura periódica recuperará o recibo"
                    );
                }
            }
        }

        Ok(bundle)
    }

    /// Retrieves a stored multi-rail custody bundle by tenant and receipt ID.
    pub async fn get_proof(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, CustodyError> {
        self.store.get_bundle(tenant_id, receipt_id).await
    }

    /// Anchors an already-committed receipt to Rekor and/or Bitcoin L1 if not yet anchored.
    pub async fn anchor_existing(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<MultiRailCustodyBundle, CustodyError> {
        let receipt_lock = self.acquire_anchoring_lock(tenant_id, receipt_id).await;
        let _lock_guard = receipt_lock.lock().await;

        let mut bundle = self
            .store
            .get_bundle(tenant_id, receipt_id)
            .await?
            .ok_or_else(|| CustodyError::NotFound(receipt_id.to_string()))?;
        let commitment = decode_hex32(&bundle.commitment_digest_hex, "commitment_digest_hex")?;

        let need_rekor = bundle.rekor_witness.is_none() && self.rekor_rail.is_some();
        let need_bitcoin = bundle.bitcoin_anchor.is_none() && self.bitcoin_rail.is_some();
        if !need_rekor && !need_bitcoin {
            return Ok(bundle);
        }

        let rekor_fut = async {
            let outcome = if need_rekor {
                match &self.rekor_rail {
                    Some(rail) => rail.anchor_digest(&commitment).await.map(Some),
                    None => Ok(None),
                }
            } else {
                Ok(None)
            };
            Ok::<_, CustodyError>(outcome)
        };

        let bitcoin_fut = async {
            let outcome = if need_bitcoin {
                match &self.bitcoin_rail {
                    Some(rail) => rail.anchor_digest(&commitment).await.map(Some),
                    None => Ok(None),
                }
            } else {
                Ok(None)
            };
            Ok::<_, CustodyError>(outcome)
        };

        let (rekor_res, bitcoin_res) = tokio::try_join!(rekor_fut, bitcoin_fut)?;

        let mut changed = false;
        let mut first_err: Option<CustodyError> = None;

        match rekor_res {
            Ok(Some(witness)) => {
                bundle.rekor_witness = Some(witness);
                changed = true;
            }
            Ok(None) => {}
            Err(err) => {
                first_err = Some(err);
            }
        }
        match bitcoin_res {
            Ok(Some(anchor)) => {
                bundle.bitcoin_anchor = Some(anchor);
                changed = true;
            }
            Ok(None) => {}
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        if changed {
            let all_configured_anchored = (self.rekor_rail.is_none()
                || bundle.rekor_witness.is_some())
                && (self.bitcoin_rail.is_none() || bundle.bitcoin_anchor.is_some());
            bundle.saga_status = Some(if first_err.is_none() && all_configured_anchored {
                CustodySagaStatus::Anchored
            } else {
                CustodySagaStatus::PartiallyAnchored
            });
            self.store.update_bundle(&bundle).await?;
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(bundle)
    }

    async fn build_signed_tombstone(
        &self,
        bundle: &MultiRailCustodyBundle,
        stage: &str,
        reason: &str,
    ) -> Result<CompensationTombstone, CustodyError> {
        let digest = canonical_tombstone_digest(
            &bundle.commitment_digest_hex,
            &bundle.receipt_id,
            stage,
            reason,
        );
        let (kms_signature_b64, kms_key_id) = self.kms_signer.sign_commitment(&digest).await?;
        Ok(CompensationTombstone {
            saga_id: bundle.commitment_digest_hex.clone(),
            receipt_id: bundle.receipt_id.clone(),
            stage: stage.to_string(),
            reason: reason.to_string(),
            recorded_at_unix: chrono::Utc::now().timestamp(),
            tombstone_digest_hex: hex::encode(digest),
            kms_signature_b64,
            kms_key_id,
        })
    }

    /// Registra compensação semântica idempotente (tombstone assinado) para um recibo de custódia.
    pub async fn compensate_proof(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        req: CustodyCompensateRequest,
    ) -> Result<CustodyCompensateResponse, CustodyError> {
        let receipt_lock = self.acquire_anchoring_lock(tenant_id, receipt_id).await;
        let _lock_guard = receipt_lock.lock().await;

        let mut bundle = self
            .store
            .get_bundle(tenant_id, receipt_id)
            .await?
            .ok_or_else(|| CustodyError::NotFound(receipt_id.to_string()))?;

        if !req
            .saga_id
            .trim()
            .eq_ignore_ascii_case(&bundle.commitment_digest_hex)
        {
            return Err(CustodyError::InvalidRequest(
                "saga_id does not match bundle commitment_digest_hex".into(),
            ));
        }

        if bundle.saga_status == Some(CustodySagaStatus::Compensated) {
            if let Some(existing) = bundle.compensation_tombstone.clone() {
                return Ok(CustodyCompensateResponse {
                    receipt_id: bundle.receipt_id,
                    saga_id: bundle.commitment_digest_hex,
                    saga_status: CustodySagaStatus::Compensated,
                    already_compensated: true,
                    tombstone: existing,
                });
            }
        }

        let stage = if req.stage.trim().is_empty() {
            "custody_compensate"
        } else {
            req.stage.trim()
        };
        let reason = if req.reason.trim().is_empty() {
            "semantic_compensation"
        } else {
            req.reason.trim()
        };

        let tombstone = match bundle.compensation_tombstone.clone() {
            Some(existing) => existing,
            None => self.build_signed_tombstone(&bundle, stage, reason).await?,
        };

        bundle.saga_status = Some(CustodySagaStatus::Compensated);
        bundle.compensation_tombstone = Some(tombstone.clone());
        self.store.update_bundle(&bundle).await?;

        let traceparent = arkhe_telemetry::current_traceparent().unwrap_or_default();
        arkhe_observability::record_saga_compensation(
            "custody_compensate",
            "semantic_tombstone_recorded",
        );
        tracing::warn!(
            saga_id = %bundle.commitment_digest_hex,
            receipt_id = %bundle.receipt_id,
            stage = %stage,
            reason = %reason,
            traceparent = %traceparent,
            "semantic compensation tombstone recorded for custody bundle"
        );

        Ok(CustodyCompensateResponse {
            receipt_id: bundle.receipt_id,
            saga_id: bundle.commitment_digest_hex,
            saga_status: CustodySagaStatus::Compensated,
            already_compensated: false,
            tombstone,
        })
    }

    /// Transiciona um recibo com falha parcial de ancoragem para `CompensationRequired`,
    /// anexando um tombstone assinado de quarentena, log estruturado com `traceparent`
    /// e incremento da métrica `arkhe_saga_compensation_total{stage,reason}`.
    pub async fn mark_compensation_required(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        stage: &'static str,
        reason: &'static str,
    ) -> Result<CustodySagaStatus, CustodyError> {
        let receipt_lock = self.acquire_anchoring_lock(tenant_id, receipt_id).await;
        let _lock_guard = receipt_lock.lock().await;

        let mut bundle = self
            .store
            .get_bundle(tenant_id, receipt_id)
            .await?
            .ok_or_else(|| CustodyError::NotFound(receipt_id.to_string()))?;

        if let Some(
            status @ (CustodySagaStatus::CompensationRequired | CustodySagaStatus::Compensated),
        ) = bundle.saga_status
        {
            if bundle.compensation_tombstone.is_some() {
                return Ok(status);
            }
        }

        let tombstone = self.build_signed_tombstone(&bundle, stage, reason).await?;
        bundle.saga_status = Some(CustodySagaStatus::CompensationRequired);
        bundle.compensation_tombstone = Some(tombstone);
        self.store.update_bundle(&bundle).await?;

        let traceparent = arkhe_telemetry::current_traceparent().unwrap_or_default();
        arkhe_observability::record_saga_compensation(stage, reason);
        tracing::error!(
            saga_id = %bundle.commitment_digest_hex,
            receipt_id = %bundle.receipt_id,
            stage = %stage,
            reason = %reason,
            traceparent = %traceparent,
            rekor_anchored = bundle.rekor_witness.is_some(),
            bitcoin_anchored = bundle.bitcoin_anchor.is_some(),
            "custody bundle quarantined in CompensationRequired after external rail failure"
        );

        Ok(CustodySagaStatus::CompensationRequired)
    }

    /// Checks whether the backing custody store responds to a lightweight connectivity ping.
    pub async fn check_store_health(&self) -> bool {
        self.store.ping().await.is_ok()
    }

    /// Checks whether the configured KMS signer endpoint is reachable.
    pub async fn check_kms_health(&self) -> bool {
        self.kms_signer.health_check().await
    }

    /// Checks whether the configured RFC 3161 TSA endpoint is reachable.
    pub async fn check_tsa_health(&self) -> bool {
        self.tsa_client.health_check().await
    }
}

/// Shared HTTP application state for `arkhe-custody`.
pub struct CustodyAppState {
    pub service: Arc<CustodyService>,
    pub bearer_token: String,
}

impl CustodyAppState {
    fn authorize(&self, headers: &HeaderMap) -> bool {
        if self.bearer_token.trim().is_empty() {
            return false;
        }
        let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(provided) = auth.strip_prefix("Bearer ") else {
            return false;
        };
        provided
            .as_bytes()
            .ct_eq(self.bearer_token.as_bytes())
            .into()
    }
}

/// Media type canônico RFC 9457 para respostas de erro HTTP.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Envelope único RFC 9457 (`application/problem+json`) sem vazamento de detalhes internos.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub code: String,
}

impl ProblemDetails {
    pub fn new(status: StatusCode, code: impl Into<String>, detail: impl Into<String>) -> Self {
        let code_str = code.into();
        let slug = code_str.to_ascii_lowercase().replace('_', "-");
        Self {
            problem_type: format!("urn:arkhe:problem:{slug}"),
            title: status.canonical_reason().unwrap_or("Error").to_string(),
            status: status.as_u16(),
            detail: detail.into(),
            code: code_str,
        }
    }
}

impl IntoResponse for ProblemDetails {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_else(|_| {
            br#"{"type":"urn:arkhe:problem:internal","title":"Internal Server Error","status":500,"detail":"Internal error","code":"internal"}"#.to_vec()
        });
        let mut resp = (status, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
        );
        resp
    }
}

fn unauthorized_response() -> Response {
    ProblemDetails::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "Token Bearer ausente ou inválido.",
    )
    .into_response()
}

fn error_response(err: CustodyError) -> Response {
    let problem = match err {
        CustodyError::InvalidRequest(_) => ProblemDetails::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Requisição de custódia inválida.",
        ),
        CustodyError::SnapshotCheckpoint(internal) => {
            tracing::warn!(error = %internal, "falha na verificação do checkpoint assinado de snapshot");
            ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_snapshot_checkpoint",
                "Falha na verificação do checkpoint assinado de snapshot.",
            )
        }
        CustodyError::NotFound(_) => ProblemDetails::new(
            StatusCode::NOT_FOUND,
            "proof_not_found",
            "Prova de custódia não encontrada para o tenant autenticado.",
        ),
        CustodyError::Conflict(_) => ProblemDetails::new(
            StatusCode::CONFLICT,
            "idempotency_key_conflict",
            "Idempotency-Key já utilizada com payload divergente.",
        ),
        CustodyError::Verification(internal) => {
            tracing::warn!(error = %internal, "falha na verificação criptográfica offline da prova de custódia");
            ProblemDetails::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "verification_failed",
                "Falha na verificação criptográfica offline da prova de custódia.",
            )
        }
        CustodyError::Kms(internal) => {
            tracing::error!(error = %internal, "falha interna no trilho KMS de custódia");
            ProblemDetails::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "kms_unavailable",
                "Serviço de assinatura KMS temporariamente indisponível.",
            )
        }
        CustodyError::Tsa(internal) => {
            tracing::error!(error = %internal, "falha interna no trilho RFC 3161 TSA de custódia");
            ProblemDetails::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "tsa_unavailable",
                "Autoridade de carimbo de tempo RFC 3161 temporariamente indisponível.",
            )
        }
        CustodyError::Revocation(internal) => {
            tracing::error!(error = %internal, "falha interna ao capturar colateral de revogação CRL/OCSP");
            ProblemDetails::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "revocation_unavailable",
                "Serviço de colateral de revogação temporariamente indisponível.",
            )
        }
        CustodyError::Rekor(internal) => {
            tracing::error!(error = %internal, "falha interna no trilho Rekor de custódia");
            ProblemDetails::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "rekor_unavailable",
                "Trilho de transparência Rekor temporariamente indisponível.",
            )
        }
        CustodyError::Bitcoin(internal) => {
            tracing::error!(error = %internal, "falha interna no trilho Bitcoin de custódia");
            ProblemDetails::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "bitcoin_unavailable",
                "Trilho de ancoragem Bitcoin temporariamente indisponível.",
            )
        }
        CustodyError::Storage(internal) => {
            tracing::error!(error = %internal, "falha interna no armazenamento durável de custódia");
            ProblemDetails::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_unavailable",
                "Armazenamento de custódia temporariamente indisponível.",
            )
        }
    };
    problem.into_response()
}

/// Builds an `arkhe-health` registry probing PostgreSQL, KMS, RFC 3161 TSA, and draining state.
pub fn build_health_registry(
    service: Arc<CustodyService>,
    draining: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    let pg_svc = Arc::clone(&service);
    let kms_svc = Arc::clone(&service);
    let tsa_svc = service;
    Arc::new(
        HealthRegistry::new("arkhe-custody")
            .with_check(AsyncHealthCheck::new("postgres", move || {
                let svc = Arc::clone(&pg_svc);
                async move { ComponentStatus::from_ready(svc.check_store_health().await) }
            }))
            .with_check(AsyncHealthCheck::new("kms", move || {
                let svc = Arc::clone(&kms_svc);
                async move { ComponentStatus::from_ready(svc.check_kms_health().await) }
            }))
            .with_check(AsyncHealthCheck::new("tsa", move || {
                let svc = Arc::clone(&tsa_svc);
                async move { ComponentStatus::from_ready(svc.check_tsa_health().await) }
            }))
            .with_check(SyncHealthCheck::new("draining", move || {
                !draining.load(Ordering::SeqCst)
            })),
    )
}

async fn require_bearer_auth(
    State(state): State<Arc<CustodyAppState>>,
    request: Request,
    next: Next,
) -> Response {
    if !state.authorize(request.headers()) {
        return unauthorized_response();
    }
    next.run(request).await
}

/// Constrói apenas as rotas de API autenticadas de `arkhe-custody` (sem `/healthz` e `/readyz`).
pub fn build_api_router(state: Arc<CustodyAppState>) -> Router {
    Router::new()
        .route("/v1/custody/commit", post(commit_handler))
        .route("/v1/custody/proofs/{receipt_id}", get(get_proof_handler))
        .route(
            "/v1/custody/proofs/{receipt_id}/anchor",
            post(anchor_proof_handler),
        )
        .route(
            "/v1/custody/proofs/{receipt_id}/compensate",
            post(compensate_proof_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_bearer_auth,
        ))
        .with_state(state)
}

/// Builds the authenticated Axum router for `arkhe-custody` with a custom `HealthRegistry`,
/// Prometheus `/metrics` exposition, and W3C `traceparent` HTTP span instrumentation.
pub fn build_router_with_health(
    state: Arc<CustodyAppState>,
    health_registry: Arc<HealthRegistry>,
) -> Router {
    let router = build_api_router(state).merge(arkhe_health::axum::router(health_registry));
    arkhe_telemetry::bootstrap_router(arkhe_observability::bootstrap_http_router(
        router,
        "arkhe-custody",
        None,
    ))
}

/// Builds the authenticated Axum router for `arkhe-custody`.
pub fn build_router(state: Arc<CustodyAppState>) -> Router {
    let health_registry =
        build_health_registry(Arc::clone(&state.service), Arc::new(AtomicBool::new(false)));
    build_router_with_health(state, health_registry)
}

fn extract_tenant_header(headers: &HeaderMap) -> Result<String, CustodyError> {
    headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| CustodyError::InvalidRequest("missing or empty x-tenant-id header".into()))
}

fn extract_idempotency_key_header(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let Some(raw) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let Ok(text) = raw.to_str() else {
        return Err(ProblemDetails::new(
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
            "Cabeçalho Idempotency-Key deve conter caracteres ASCII válidos.",
        )
        .into_response());
    };
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ProblemDetails::new(
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
            "Cabeçalho Idempotency-Key deve ter entre 1 e 128 caracteres ASCII imprimíveis sem espaços.",
        )
        .into_response());
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_strict_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, CustodyError> {
    let value = parse_json_value_no_duplicate_keys(body)
        .map_err(|err| CustodyError::InvalidRequest(format!("JSON estrito inválido: {err}")))?;
    serde_json::from_value(value)
        .map_err(|err| CustodyError::InvalidRequest(format!("payload JSON inválido: {err}")))
}

async fn commit_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let idempotency_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let req: CustodyCommitRequest = match parse_strict_json(&body) {
        Ok(req) => req,
        Err(err) => return error_response(err),
    };
    if let Some(header_val) = headers.get("x-tenant-id") {
        let Some(header_tenant) = header_val
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return error_response(CustodyError::InvalidRequest(
                "invalid x-tenant-id header".into(),
            ));
        };
        if header_tenant != req.snapshot_checkpoint.tenant_id {
            return error_response(CustodyError::InvalidRequest(
                "x-tenant-id header does not match snapshot_checkpoint.tenant_id".into(),
            ));
        }
    }
    match state
        .service
        .commit_with_idempotency(req, idempotency_key.as_deref())
        .await
    {
        Ok(bundle) => {
            let receipt = CustodyCommitResponse::from(&bundle);
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        Err(err) => error_response(err),
    }
}

const CACHE_CONTROL_IMMUTABLE: &str = "private, max-age=31536000, immutable";

fn if_none_match_matches(headers: &HeaderMap, strong_etag: &str) -> bool {
    let target = strong_etag.trim();
    for value in headers.get_all(axum::http::header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for candidate in raw.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
            if normalized == target {
                return true;
            }
        }
    }
    false
}

async fn get_proof_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    let tenant_id = match extract_tenant_header(&headers) {
        Ok(t) => t,
        Err(err) => return error_response(err),
    };
    match state.service.get_proof(&tenant_id, &receipt_id).await {
        Ok(Some(bundle)) => {
            let body = match serde_json::to_vec(&bundle) {
                Ok(bytes) => bytes,
                Err(err) => return error_response(CustodyError::Storage(err.to_string())),
            };
            let etag = format!("\"{}\"", hex::encode(Sha256::digest(&body)));
            let mut resp = if if_none_match_matches(&headers, &etag) {
                (StatusCode::NOT_MODIFIED, axum::body::Body::empty()).into_response()
            } else {
                let mut ok = (StatusCode::OK, body).into_response();
                ok.headers_mut().insert(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                );
                ok
            };
            if let Ok(etag_val) = axum::http::HeaderValue::from_str(&etag) {
                resp.headers_mut()
                    .insert(axum::http::header::ETAG, etag_val);
            }
            resp.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static(CACHE_CONTROL_IMMUTABLE),
            );
            resp
        }
        Ok(None) => error_response(CustodyError::NotFound(receipt_id)),
        Err(err) => error_response(err),
    }
}

async fn anchor_proof_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    let tenant_id = match extract_tenant_header(&headers) {
        Ok(t) => t,
        Err(err) => return error_response(err),
    };
    match state.service.anchor_existing(&tenant_id, &receipt_id).await {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => error_response(err),
    }
}

async fn compensate_proof_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
    body: Bytes,
) -> Response {
    let tenant_id = match extract_tenant_header(&headers) {
        Ok(t) => t,
        Err(err) => return error_response(err),
    };
    let req: CustodyCompensateRequest = match parse_strict_json(&body) {
        Ok(req) => req,
        Err(err) => return error_response(err),
    };
    match state
        .service
        .compensate_proof(&tenant_id, &receipt_id, req)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => error_response(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::{global, trace::TracerProvider as _};
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use tracing::instrument::WithSubscriber;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    #[tokio::test]
    async fn http_kms_and_tsa_clients_propagate_w3c_trace_headers() {
        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter)
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("custody-http-test")));

        let expected_trace_id = "11223344556677889900aabbccddeeff";
        let expected_tracestate = "arkhe=custody-http";

        type CapturedW3cHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

        let kms_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
        let kms_headers_state = Arc::clone(&kms_headers);
        let tsa_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
        let tsa_headers_state = Arc::clone(&tsa_headers);
        let redirect_target_hit = Arc::new(AtomicBool::new(false));
        let redirect_target_hit_srv = Arc::clone(&redirect_target_hit);
        let leaked_auth_header = Arc::new(Mutex::new(None::<String>));
        let leaked_auth_header_srv = Arc::clone(&leaked_auth_header);

        let mock_app = Router::new()
            .route(
                "/v1/sign",
                post(move |headers: HeaderMap| {
                    let captured = Arc::clone(&kms_headers_state);
                    async move {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        let ts = headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        captured.lock().await.push((tp, ts));
                        Json(serde_json::json!({
                            "signature_b64": "AAAA",
                            "key_id": "kms-test-key"
                        }))
                    }
                }),
            )
            .route(
                "/tsa",
                post(move |headers: HeaderMap| {
                    let captured = Arc::clone(&tsa_headers_state);
                    async move {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        let ts = headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        captured.lock().await.push((tp, ts));
                        (StatusCode::OK, vec![0x30, 0x00])
                    }
                }),
            )
            .route(
                "/v1/sign-redirect",
                post(|| async move {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/redirect-target")],
                        "redirecting",
                    )
                }),
            )
            .route(
                "/tsa-redirect",
                post(|| async move {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/redirect-target")],
                        "redirecting",
                    )
                }),
            )
            .route(
                "/redirect-target",
                get({
                    let hit = Arc::clone(&redirect_target_hit_srv);
                    let leaked = Arc::clone(&leaked_auth_header_srv);
                    move |headers: HeaderMap| {
                        let hit = Arc::clone(&hit);
                        let leaked = Arc::clone(&leaked);
                        async move {
                            hit.store(true, Ordering::SeqCst);
                            if let Some(auth) = headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                            {
                                *leaked.lock().await = Some(auth.to_string());
                            }
                            Json(serde_json::json!({
                                "signature_b64": "LEAKED",
                                "key_id": "redirected"
                            }))
                        }
                    }
                })
                .post({
                    let hit = Arc::clone(&redirect_target_hit_srv);
                    let leaked = Arc::clone(&leaked_auth_header_srv);
                    move |headers: HeaderMap| {
                        let hit = Arc::clone(&hit);
                        let leaked = Arc::clone(&leaked);
                        async move {
                            hit.store(true, Ordering::SeqCst);
                            if let Some(auth) = headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                            {
                                *leaked.lock().await = Some(auth.to_string());
                            }
                            (StatusCode::OK, vec![0x30, 0x00])
                        }
                    }
                }),
            )
            .route(
                "/v1/sign-oversized",
                post(|| async move {
                    let oversized = "x".repeat(MAX_CUSTODY_HTTP_RESPONSE_BYTES + 128);
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        format!(r#"{{"signature_b64":"{oversized}","key_id":"big"}}"#),
                    )
                }),
            )
            .route(
                "/tsa-oversized",
                post(|| async move {
                    let mut oversized = vec![0x30u8; MAX_CUSTODY_HTTP_RESPONSE_BYTES + 128];
                    oversized[0] = 0x30;
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/timestamp-reply")],
                        oversized,
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let kms = HttpKmsCheckpointSigner::new(
            format!("http://{addr}/v1/sign"),
            "kms-token",
            "kms-test-key",
            Duration::from_secs(5),
        )
        .unwrap();
        let tsa =
            HttpTsaClient::new(format!("http://{addr}/tsa"), None, Duration::from_secs(5)).unwrap();

        async {
            let mut incoming = HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
            let span = tracing::info_span!("custody.outbound");
            arkhe_telemetry::restore_parent(&span, &incoming);

            async {
                let (sig, key_id) = kms.sign_commitment(&[0xAB; 32]).await.unwrap();
                assert_eq!(sig, "AAAA");
                assert_eq!(key_id, "kms-test-key");

                // Response body is intentionally minimal DER; we only care that the request
                // reached the TSA mock with W3C headers attached.
                let _ = tsa.timestamp_digest(&[0xCD; 32]).await;
            }
            .instrument(span)
            .await;
        }
        .with_subscriber(subscriber)
        .await;

        let kms_seen = kms_headers.lock().await.clone();
        assert_eq!(kms_seen.len(), 1);
        assert!(
            kms_seen[0]
                .0
                .as_deref()
                .is_some_and(|tp| tp.starts_with(&format!("00-{expected_trace_id}-"))),
            "HttpKmsCheckpointSigner must propagate W3C trace_id, got {:?}",
            kms_seen[0].0
        );
        assert_eq!(kms_seen[0].1.as_deref(), Some(expected_tracestate));

        let tsa_seen = tsa_headers.lock().await.clone();
        assert_eq!(tsa_seen.len(), 1);
        assert!(
            tsa_seen[0]
                .0
                .as_deref()
                .is_some_and(|tp| tp.starts_with(&format!("00-{expected_trace_id}-"))),
            "HttpTsaClient must propagate W3C trace_id, got {:?}",
            tsa_seen[0].0
        );
        assert_eq!(tsa_seen[0].1.as_deref(), Some(expected_tracestate));

        // Fail-closed: URL com credenciais embutidas (`user:pass@`) ou metadata (`169.254.169.254`) deve ser rejeitada.
        assert!(
            HttpKmsCheckpointSigner::new(
                "http://user:pass@127.0.0.1:8080/v1/sign",
                "kms-token",
                "kms-test-key",
                Duration::from_secs(5),
            )
            .is_err(),
            "HttpKmsCheckpointSigner deve rejeitar URL com user:pass@"
        );
        assert!(
            HttpKmsCheckpointSigner::new(
                "http://169.254.169.254/latest/meta-data",
                "kms-token",
                "kms-test-key",
                Duration::from_secs(5),
            )
            .is_err(),
            "HttpKmsCheckpointSigner deve rejeitar IP link-local/metadata 169.254.169.254"
        );
        assert!(
            HttpTsaClient::new(
                "http://user:pass@127.0.0.1:8080/tsa",
                None,
                Duration::from_secs(5),
            )
            .is_err(),
            "HttpTsaClient deve rejeitar URL com user:pass@"
        );
        assert!(
            HttpTsaClient::new("http://169.254.169.254/tsa", None, Duration::from_secs(5),)
                .is_err(),
            "HttpTsaClient deve rejeitar IP link-local/metadata 169.254.169.254"
        );

        // Fail-closed: HTTP 302 não pode ser seguido nem vazar o cabeçalho Authorization.
        let kms_redirect = HttpKmsCheckpointSigner::new(
            format!("http://{addr}/v1/sign-redirect"),
            "kms-secret-bearer",
            "kms-test-key",
            Duration::from_secs(5),
        )
        .unwrap();
        let kms_redir_err = kms_redirect
            .sign_commitment(&[0x11; 32])
            .await
            .expect_err("HttpKmsCheckpointSigner deve rejeitar redirect HTTP 302");
        assert!(
            matches!(kms_redir_err, CustodyError::Kms(_)),
            "esperado CustodyError::Kms em redirect 302, obtido: {kms_redir_err:?}"
        );

        let tsa_redirect = HttpTsaClient::new(
            format!("http://{addr}/tsa-redirect"),
            Some("tsa-secret-bearer".into()),
            Duration::from_secs(5),
        )
        .unwrap();
        let tsa_redir_err = tsa_redirect
            .timestamp_digest(&[0x22; 32])
            .await
            .expect_err("HttpTsaClient deve rejeitar redirect HTTP 302");
        assert!(
            matches!(tsa_redir_err, CustodyError::Tsa(_)),
            "esperado CustodyError::Tsa em redirect 302, obtido: {tsa_redir_err:?}"
        );
        assert!(
            !redirect_target_hit.load(Ordering::SeqCst),
            "Policy::none() não pode seguir redirecionamento 302"
        );
        assert!(
            leaked_auth_header.lock().await.is_none(),
            "cabeçalho Authorization não pode vazar via redirect 302"
        );

        // Fail-closed: corpos acima de MAX_CUSTODY_HTTP_RESPONSE_BYTES devem ser rejeitados.
        let kms_oversized = HttpKmsCheckpointSigner::new(
            format!("http://{addr}/v1/sign-oversized"),
            "kms-token",
            "kms-test-key",
            Duration::from_secs(5),
        )
        .unwrap();
        let kms_big_err = kms_oversized
            .sign_commitment(&[0x33; 32])
            .await
            .expect_err("HttpKmsCheckpointSigner deve rejeitar corpo acima do teto");
        assert!(
            kms_big_err.to_string().contains("exceeds")
                || kms_big_err.to_string().contains("excede")
                || kms_big_err.to_string().contains("limite"),
            "esperado erro de limite de tamanho no KMS, obtido: {kms_big_err}"
        );

        let tsa_oversized = HttpTsaClient::new(
            format!("http://{addr}/tsa-oversized"),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        let tsa_big_err = tsa_oversized
            .timestamp_digest(&[0x44; 32])
            .await
            .expect_err("HttpTsaClient deve rejeitar corpo acima do teto");
        assert!(
            tsa_big_err.to_string().contains("exceeds")
                || tsa_big_err.to_string().contains("excede")
                || tsa_big_err.to_string().contains("limite"),
            "esperado erro de limite de tamanho no TSA, obtido: {tsa_big_err}"
        );

        handle.abort();
        provider.shutdown().unwrap();
    }

    #[tokio::test]
    async fn http_kms_and_tsa_clients_reject_redirects_and_oversized_responses() {
        use std::sync::atomic::AtomicUsize;

        let redirect_target_hits = Arc::new(AtomicUsize::new(0));
        let hits_kms = Arc::clone(&redirect_target_hits);
        let hits_tsa = Arc::clone(&redirect_target_hits);

        let mock_app = Router::new()
            .route(
                "/kms/redirect",
                post(|| async { (StatusCode::FOUND, [(header::LOCATION, "/kms/secret")], "") }),
            )
            .route(
                "/kms/secret",
                post(move || {
                    let hits = Arc::clone(&hits_kms);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({
                            "signature_b64": "AAAA",
                            "key_id": "kms-secret-key"
                        }))
                    }
                }),
            )
            .route(
                "/kms/oversized",
                post(|| async {
                    let pad = "A".repeat(MAX_KMS_RESPONSE_BYTES + 128);
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        format!(r#"{{"signature_b64":"{pad}","key_id":"k"}}"#),
                    )
                }),
            )
            .route(
                "/tsa/redirect",
                post(|| async { (StatusCode::FOUND, [(header::LOCATION, "/tsa/secret")], "") }),
            )
            .route(
                "/tsa/secret",
                post(move || {
                    let hits = Arc::clone(&hits_tsa);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, vec![0x30u8, 0x00])
                    }
                }),
            )
            .route(
                "/tsa/oversized",
                post(|| async { (StatusCode::OK, vec![0x30u8; MAX_TSA_RESPONSE_BYTES + 1]) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let kms_redirect = HttpKmsCheckpointSigner::new(
            format!("http://{addr}/kms/redirect"),
            "kms-token",
            "kms-test-key",
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            kms_redirect.sign_commitment(&[0x11; 32]).await.is_err(),
            "HttpKmsCheckpointSigner deve rejeitar redirect 302 com Policy::none()"
        );

        let kms_oversized = HttpKmsCheckpointSigner::new(
            format!("http://{addr}/kms/oversized"),
            "kms-token",
            "kms-test-key",
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            kms_oversized.sign_commitment(&[0x22; 32]).await.is_err(),
            "HttpKmsCheckpointSigner deve rejeitar corpo acima de MAX_KMS_RESPONSE_BYTES"
        );

        let tsa_redirect = HttpTsaClient::new(
            format!("http://{addr}/tsa/redirect"),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            tsa_redirect.timestamp_digest(&[0x33; 32]).await.is_err(),
            "HttpTsaClient deve rejeitar redirect 302 com Policy::none()"
        );

        let tsa_oversized = HttpTsaClient::new(
            format!("http://{addr}/tsa/oversized"),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            tsa_oversized.timestamp_digest(&[0x44; 32]).await.is_err(),
            "HttpTsaClient deve rejeitar corpo acima de MAX_TSA_RESPONSE_BYTES"
        );

        assert_eq!(
            redirect_target_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() não pode seguir redirecionamentos em KMS ou TSA"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn commit_custody_generates_monotonic_uuidv7_receipt_ids() {
        use crate::revocation::RevocationCollateral;
        use crate::store::InMemoryCustodyStore;
        use arkhe_verify_core::snapshot_checkpoint::{
            SignedSnapshotCheckpoint, SnapshotCheckpointTrust, SNAPSHOT_CHECKPOINT_VERSION,
        };
        use ed25519_dalek::{Signer as _, SigningKey};
        use uuid::{Uuid, Variant, Version};

        struct StubKms;
        #[async_trait]
        impl KmsCheckpointSigner for StubKms {
            async fn sign_commitment(
                &self,
                _commitment: &[u8; 32],
            ) -> Result<(String, String), CustodyError> {
                Ok((STANDARD.encode(b"stub-kms-sig"), "kms-stub-key".into()))
            }
        }

        struct StubTsa;
        #[async_trait]
        impl TsaClient for StubTsa {
            async fn timestamp_digest(
                &self,
                _commitment: &[u8; 32],
            ) -> Result<Vec<u8>, CustodyError> {
                Ok(vec![0x30, 0x00])
            }
        }

        struct StubRevocation;
        #[async_trait]
        impl RevocationFetcher for StubRevocation {
            async fn fetch_for_cms_token(
                &self,
                _cms_token_der: &[u8],
            ) -> Result<RevocationCollateral, CustodyError> {
                Ok(RevocationCollateral::default())
            }
        }

        let snapshot_sk = SigningKey::from_bytes(&[0x33; 32]);
        let snapshot_trust = SnapshotCheckpointTrust::single_key(
            "snap-key-v7",
            snapshot_sk.verifying_key().to_bytes(),
        );
        let service = CustodyService::new(
            Arc::new(InMemoryCustodyStore::default()),
            snapshot_trust,
            Arc::new(StubKms),
            Arc::new(StubTsa),
            Vec::new(),
            Arc::new(StubRevocation),
            None,
            None,
        )
        .with_verify_tsa_on_commit(false);

        let build_req = |tag: &[u8]| {
            let mmr_root = *blake3::hash(tag).as_bytes();
            let mut checkpoint = SignedSnapshotCheckpoint {
                version: SNAPSHOT_CHECKPOINT_VERSION,
                tenant_id: "tenant-uuidv7".into(),
                snapshot_id: "snap-uuidv7-001".into(),
                mmr_root,
                leaf_count: 1,
                issued_at: 1_770_000_000,
                key_id: "snap-key-v7".into(),
                signature_hex: String::new(),
            };
            let sig = snapshot_sk.sign(&checkpoint.signing_bytes());
            checkpoint.signature_hex = hex::encode(sig.to_bytes());
            CustodyCommitRequest {
                query_digest_hex: hex::encode(blake3::hash(tag).as_bytes()),
                answer_digest_hex: hex::encode(blake3::hash(b"answer-v7").as_bytes()),
                evidence_ids: vec!["doc-1#chunk-0".into()],
                mmr_root_hex: hex::encode(mmr_root),
                snapshot_checkpoint: checkpoint,
                tenant_id: Some("tenant-uuidv7".into()),
            }
        };

        let first = service
            .commit(build_req(b"commit-1"))
            .await
            .expect("primeiro commit de custódia deve suceder");
        tokio::time::sleep(Duration::from_millis(2)).await;
        let second = service
            .commit(build_req(b"commit-2"))
            .await
            .expect("segundo commit de custódia deve suceder");

        let id1 = Uuid::parse_str(&first.receipt_id).expect("receipt_id 1 deve ser UUID válido");
        let id2 = Uuid::parse_str(&second.receipt_id).expect("receipt_id 2 deve ser UUID válido");

        for id in [id1, id2] {
            assert_eq!(
                id.get_version(),
                Some(Version::SortRand),
                "receipt_id deve ser UUIDv7 (SortRand), obtido: {id}"
            );
            assert_eq!(id.get_version_num(), 7);
            assert_eq!(id.get_variant(), Variant::RFC4122);
        }
        assert!(
            id2 > id1,
            "receipt_id UUIDv7 deve ordenar cronologicamente: {id1} < {id2}"
        );
    }
}
