//! `arkhe-custody` service orchestration, pluggable rail adapters, and authenticated Axum router.

use crate::bundle::{
    decode_hex32, BitcoinAnchorReceipt, CustodyCommitRequest, CustodyCommitResponse,
    MultiRailCustodyBundle,
};
use crate::revocation::{embed_revocation_collateral_into_token, RevocationFetcher};
use crate::store::CustodyStore;
use crate::CustodyError;
use arkhe_chain::{
    btc_op_return, BitcoinBroadcastPolicy, HttpBitcoinRpc, HttpRekorSubmitter, PsbtSigner,
    RekorEntrySigner, RekorInclusionWitness,
};
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry, SyncHealthCheck};
use arkhe_verify_core::rfc3161::{
    build_timestamp_req_der, parse_timestamp_resp_der, verify_cms_ocsp_responses_offline,
    verify_rfc3161_cms_token_with_crls,
};
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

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
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| CustodyError::Kms(format!("KMS HTTP client error: {e}")))?;
        Ok(Self {
            endpoint: endpoint.into(),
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

        let resp = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&self.bearer_token)
            .json(&Req {
                key_id: &self.key_id,
                digest_b64: STANDARD.encode(commitment),
            })
            .send()
            .await
            .map_err(|e| CustodyError::Kms(format!("KMS request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(CustodyError::Kms(format!(
                "KMS returned HTTP {}",
                resp.status()
            )));
        }
        let body: Resp = resp
            .json()
            .await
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
            Ok(resp) => !resp.status().is_server_error(),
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
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| CustodyError::Tsa(format!("TSA HTTP client error: {e}")))?;
        Ok(Self {
            endpoint: endpoint.into(),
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
        let resp = req
            .send()
            .await
            .map_err(|e| CustodyError::Tsa(format!("TSA request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(CustodyError::Tsa(format!(
                "TSA returned HTTP {}",
                resp.status()
            )));
        }
        let tsr_bytes = resp
            .bytes()
            .await
            .map_err(|e| CustodyError::Tsa(format!("TSA body read failed: {e}")))?;
        parse_timestamp_resp_der(&tsr_bytes)
            .map_err(|e| CustodyError::Tsa(format!("invalid RFC 3161 TimeStampResp: {e}")))
    }

    async fn health_check(&self) -> bool {
        let mut req = self.client.head(&self.endpoint);
        if let Some(ref token) = self.bearer_token {
            req = req.bearer_auth(token);
        }
        match req.send().await {
            Ok(resp) => !resp.status().is_server_error(),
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
        tokio::task::spawn_blocking(move || submitter.submit_hashedrekord(&digest, signer.as_ref()))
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

    /// Commits a digest-only request across snapshot checkpoint validation, KMS signing,
    /// RFC 3161 sealing + CRL/OCSP revocation collateral embedding, optional eager Rekor
    /// and Bitcoin anchoring, and PostgreSQL persistence.
    pub async fn commit(
        &self,
        req: CustodyCommitRequest,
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

        // 2. Remote KMS/HSM Ed25519 signature over commitment digest.
        let (kms_signature_b64, kms_key_id) = self.kms_signer.sign_commitment(&commitment).await?;

        // 3. RFC 3161 TSA timestamping over commitment digest (never raw text).
        let raw_token_der = self.tsa_client.timestamp_digest(&commitment).await?;

        // 4. Capture fresh CRL/OCSP collateral and embed CRLs into CMS SignedData.crls.
        let revocation_collateral = self
            .revocation_fetcher
            .fetch_for_cms_token(&raw_token_der)
            .await?;
        let sealed_token_der =
            embed_revocation_collateral_into_token(&raw_token_der, &revocation_collateral)?;

        // 5. Verify RFC 3161 token + embedded CRLs offline before accepting the seal.
        if self.verify_tsa_on_commit {
            if self.tsa_trust_anchors_der.is_empty() {
                return Err(CustodyError::Tsa(
                    "verify_tsa_on_commit is enabled but tsa_trust_anchors_der is empty".into(),
                ));
            }
            let extra_crls = revocation_collateral.decode_crls()?;
            let verified_tsa = verify_rfc3161_cms_token_with_crls(
                &sealed_token_der,
                &commitment,
                &self.tsa_trust_anchors_der,
                &extra_crls,
            )
            .map_err(|e| CustodyError::Tsa(format!("sealed RFC 3161 self-check failed: {e}")))?;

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

        // 6. Optional eager external anchoring (Rekor + Bitcoin OP_RETURN).
        let rekor_witness = if self.eager_external_anchoring {
            match &self.rekor_rail {
                Some(rail) => Some(rail.anchor_digest(&commitment).await?),
                None => None,
            }
        } else {
            None
        };

        let bitcoin_anchor = if self.eager_external_anchoring {
            match &self.bitcoin_rail {
                Some(rail) => Some(rail.anchor_digest(&commitment).await?),
                None => None,
            }
        } else {
            None
        };

        let bundle = MultiRailCustodyBundle {
            version: 1,
            receipt_id: uuid::Uuid::new_v4().to_string(),
            created_at_unix: chrono::Utc::now().timestamp(),
            commitment_digest_hex: hex::encode(commitment),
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
        };

        self.store.insert_bundle(&bundle).await?;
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
        let mut bundle = self
            .store
            .get_bundle(tenant_id, receipt_id)
            .await?
            .ok_or_else(|| CustodyError::NotFound(receipt_id.to_string()))?;
        let commitment = decode_hex32(&bundle.commitment_digest_hex, "commitment_digest_hex")?;

        if bundle.rekor_witness.is_none() {
            if let Some(ref rail) = self.rekor_rail {
                bundle.rekor_witness = Some(rail.anchor_digest(&commitment).await?);
            }
        }
        if bundle.bitcoin_anchor.is_none() {
            if let Some(ref rail) = self.bitcoin_rail {
                bundle.bitcoin_anchor = Some(rail.anchor_digest(&commitment).await?);
            }
        }

        self.store.update_bundle(&bundle).await?;
        Ok(bundle)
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

fn error_response(err: CustodyError, locale: arkhe_l10n::Locale) -> Response {
    let status = match &err {
        CustodyError::InvalidRequest(_) | CustodyError::SnapshotCheckpoint(_) => {
            StatusCode::BAD_REQUEST
        }
        CustodyError::NotFound(_) => StatusCode::NOT_FOUND,
        CustodyError::Verification(_) => StatusCode::UNPROCESSABLE_ENTITY,
        CustodyError::Kms(_)
        | CustodyError::Tsa(_)
        | CustodyError::Revocation(_)
        | CustodyError::Rekor(_)
        | CustodyError::Bitcoin(_)
        | CustodyError::Storage(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    arkhe_http_error::HttpApiError::with_args(
        status,
        locale,
        err.error_code(),
        err.l10n_key(),
        &[("detail", err.detail())],
    )
    .into_response()
}

fn unauthorized_response(locale: arkhe_l10n::Locale) -> Response {
    arkhe_http_error::HttpApiError::new(
        StatusCode::UNAUTHORIZED,
        locale,
        "UNAUTHORIZED",
        "http.error.CUSTODY_UNAUTHORIZED",
    )
    .with_header("www-authenticate", "Bearer")
    .into_response()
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

/// Builds the authenticated Axum router for `arkhe-custody` with a custom `HealthRegistry`.
pub fn build_router_with_health(
    state: Arc<CustodyAppState>,
    health_registry: Arc<HealthRegistry>,
) -> Router {
    Router::new()
        .route("/v1/custody/commit", post(commit_handler))
        .route("/v1/custody/proofs/{receipt_id}", get(get_proof_handler))
        .route(
            "/v1/custody/proofs/{receipt_id}/anchor",
            post(anchor_proof_handler),
        )
        .with_state(state)
        .merge(arkhe_health::axum::router(health_registry))
}

/// Builds the authenticated Axum router for `arkhe-custody`.
pub fn build_router(state: Arc<CustodyAppState>) -> Router {
    let health_registry =
        build_health_registry(Arc::clone(&state.service), Arc::new(AtomicBool::new(false)));
    build_router_with_health(state, health_registry)
}

fn extract_tenant_header(headers: &HeaderMap, locale: arkhe_l10n::Locale) -> Result<String, Response> {
    headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            arkhe_http_error::HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "CUSTODY_INVALID_REQUEST",
                "http.error.CUSTODY_MISSING_TENANT_HEADER",
            )
            .into_response()
        })
}

async fn commit_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    Json(req): Json<CustodyCommitRequest>,
) -> Response {
    let locale = arkhe_http_error::resolve_locale(&headers);
    if !state.authorize(&headers) {
        return unauthorized_response(locale);
    }
    if let Some(header_val) = headers.get("x-tenant-id") {
        let Some(header_tenant) = header_val
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return arkhe_http_error::HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "CUSTODY_INVALID_REQUEST",
                "http.error.CUSTODY_INVALID_TENANT_HEADER",
            )
            .into_response();
        };
        if header_tenant != req.snapshot_checkpoint.tenant_id {
            return arkhe_http_error::HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "CUSTODY_INVALID_REQUEST",
                "http.error.CUSTODY_TENANT_MISMATCH",
            )
            .into_response();
        }
    }
    match state.service.commit(req).await {
        Ok(bundle) => {
            let receipt = CustodyCommitResponse::from(&bundle);
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        Err(err) => error_response(err, locale),
    }
}

async fn get_proof_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    let locale = arkhe_http_error::resolve_locale(&headers);
    if !state.authorize(&headers) {
        return unauthorized_response(locale);
    }
    let tenant_id = match extract_tenant_header(&headers, locale) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    match state.service.get_proof(&tenant_id, &receipt_id).await {
        Ok(Some(bundle)) => (StatusCode::OK, Json(bundle)).into_response(),
        Ok(None) => error_response(CustodyError::NotFound(receipt_id), locale),
        Err(err) => error_response(err, locale),
    }
}

async fn anchor_proof_handler(
    State(state): State<Arc<CustodyAppState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    let locale = arkhe_http_error::resolve_locale(&headers);
    if !state.authorize(&headers) {
        return unauthorized_response(locale);
    }
    let tenant_id = match extract_tenant_header(&headers, locale) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    match state.service.anchor_existing(&tenant_id, &receipt_id).await {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => error_response(err, locale),
    }
}

#[cfg(test)]
mod http_error_contract_tests {
    use super::*;
    use axum::http::header::{CONTENT_LANGUAGE, VARY};
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn error_response_emits_pt_br_by_default_and_negotiates_en_us() {
        let cases: Vec<(CustodyError, StatusCode, &str, &str, &str)> = vec![
            (
                CustodyError::InvalidRequest("bad".into()),
                StatusCode::BAD_REQUEST,
                "CUSTODY_INVALID_REQUEST",
                "Requisição de custódia inválida",
                "Invalid custody request",
            ),
            (
                CustodyError::SnapshotCheckpoint("bad".into()),
                StatusCode::BAD_REQUEST,
                "CUSTODY_SNAPSHOT_CHECKPOINT",
                "Falha na verificação do checkpoint de snapshot",
                "Snapshot checkpoint verification failed",
            ),
            (
                CustodyError::Kms("down".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "CUSTODY_KMS_FAILED",
                "Falha na assinatura KMS",
                "KMS signing failed",
            ),
            (
                CustodyError::Tsa("down".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "CUSTODY_TSA_FAILED",
                "Falha na TSA RFC 3161",
                "RFC 3161 TSA failed",
            ),
            (
                CustodyError::Revocation("crl".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "CUSTODY_REVOCATION_FAILED",
                "Falha ao capturar colateral de revogação",
                "Revocation collateral capture failed",
            ),
            (
                CustodyError::Rekor("timeout".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "CUSTODY_REKOR_FAILED",
                "Falha na submissão ou verificação Rekor",
                "Rekor submission/verification failed",
            ),
            (
                CustodyError::Bitcoin("rpc".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "CUSTODY_BITCOIN_FAILED",
                "Falha na transmissão ou verificação Bitcoin",
                "Bitcoin broadcast/verification failed",
            ),
            (
                CustodyError::Storage("pg".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "CUSTODY_STORAGE_ERROR",
                "Erro de armazenamento de custódia",
                "Custody storage error",
            ),
            (
                CustodyError::Verification("sig".into()),
                StatusCode::UNPROCESSABLE_ENTITY,
                "CUSTODY_VERIFICATION_FAILED",
                "Falha na verificação offline",
                "Offline verification failed",
            ),
            (
                CustodyError::NotFound("rec-1".into()),
                StatusCode::NOT_FOUND,
                "CUSTODY_NOT_FOUND",
                "Registro de custódia não encontrado",
                "Custody record not found",
            ),
        ];

        for (err, expected_status, expected_code, pt_prefix, en_prefix) in cases {
            let pt_resp = error_response(
                match &err {
                    CustodyError::InvalidRequest(s) => CustodyError::InvalidRequest(s.clone()),
                    CustodyError::SnapshotCheckpoint(s) => CustodyError::SnapshotCheckpoint(s.clone()),
                    CustodyError::Kms(s) => CustodyError::Kms(s.clone()),
                    CustodyError::Tsa(s) => CustodyError::Tsa(s.clone()),
                    CustodyError::Revocation(s) => CustodyError::Revocation(s.clone()),
                    CustodyError::Rekor(s) => CustodyError::Rekor(s.clone()),
                    CustodyError::Bitcoin(s) => CustodyError::Bitcoin(s.clone()),
                    CustodyError::Storage(s) => CustodyError::Storage(s.clone()),
                    CustodyError::Verification(s) => CustodyError::Verification(s.clone()),
                    CustodyError::NotFound(s) => CustodyError::NotFound(s.clone()),
                },
                arkhe_l10n::Locale::PtBr,
            );
            assert_eq!(pt_resp.status(), expected_status);
            assert_eq!(
                pt_resp.headers().get(CONTENT_LANGUAGE).and_then(|v| v.to_str().ok()),
                Some("pt-BR")
            );
            assert_eq!(
                pt_resp.headers().get(VARY).and_then(|v| v.to_str().ok()),
                Some("Accept-Language")
            );
            let pt_bytes = pt_resp.into_body().collect().await.unwrap().to_bytes();
            let pt_json: serde_json::Value = serde_json::from_slice(&pt_bytes).unwrap();
            assert_eq!(pt_json["code"], expected_code);
            assert!(
                pt_json["message"].as_str().unwrap().contains(pt_prefix),
                "expected pt-BR message containing '{pt_prefix}', got {:?}",
                pt_json["message"]
            );
            assert!(!pt_json["message"].as_str().unwrap().contains(en_prefix));

            let en_resp = error_response(err, arkhe_l10n::Locale::EnUs);
            assert_eq!(en_resp.status(), expected_status);
            assert_eq!(
                en_resp.headers().get(CONTENT_LANGUAGE).and_then(|v| v.to_str().ok()),
                Some("en-US")
            );
            assert_eq!(
                en_resp.headers().get(VARY).and_then(|v| v.to_str().ok()),
                Some("Accept-Language")
            );
            let en_bytes = en_resp.into_body().collect().await.unwrap().to_bytes();
            let en_json: serde_json::Value = serde_json::from_slice(&en_bytes).unwrap();
            assert_eq!(en_json["code"], expected_code);
            assert!(
                en_json["message"].as_str().unwrap().contains(en_prefix),
                "expected en-US message containing '{en_prefix}', got {:?}",
                en_json["message"]
            );
        }

        let unauth_pt = unauthorized_response(arkhe_l10n::Locale::PtBr);
        assert_eq!(unauth_pt.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth_pt.headers().get(CONTENT_LANGUAGE).and_then(|v| v.to_str().ok()),
            Some("pt-BR")
        );
        assert_eq!(
            unauth_pt.headers().get(VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Language")
        );
        let unauth_bytes = unauth_pt.into_body().collect().await.unwrap().to_bytes();
        let unauth_json: serde_json::Value = serde_json::from_slice(&unauth_bytes).unwrap();
        assert_eq!(unauth_json["code"], "UNAUTHORIZED");
        assert_eq!(unauth_json["message"], "Não autorizado.");
    }
}
