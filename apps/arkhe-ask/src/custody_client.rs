//! Authenticated HTTP client from `arkhe-ask` to the dedicated `arkhe-custody` service.
//!
//! Strictly sends only cryptographic digests (query digest, answer digest, MMR root),
//! opaque evidence IDs, and the signed corpus snapshot checkpoint — never raw queries,
//! answers, or document chunks.

use crate::events::SagaCompensator;
use crate::pipeline::AskResponse;
use arkhe_custody::bundle::{
    CustodyCommitRequest, CustodyCommitResponse, CustodyCompensateRequest,
    CustodyCompensateResponse, MultiRailCustodyBundle,
};
use async_trait::async_trait;
use std::time::Duration;

/// Limite máximo de bytes aceito para respostas JSON de sucesso do serviço `arkhe-custody`.
pub const MAX_CUSTODY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Limite máximo de bytes lido em corpos de erro HTTP retornados pelo serviço `arkhe-custody`.
pub const MAX_CUSTODY_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Lê o corpo de uma resposta HTTP assíncrona impondo limite estrito de bytes (fail-closed).
pub(crate) async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "HTTP response body exceeds maximum allowed size of {max_bytes} bytes (content-length: {len})"
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed to read HTTP response body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "HTTP response body exceeds maximum allowed size of {max_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Client contract between `arkhe-ask` and `arkhe-custody`.
#[async_trait]
pub trait CustodyClient: Send + Sync {
    async fn commit(&self, req: &CustodyCommitRequest) -> Result<CustodyCommitResponse, String>;
    async fn get_proof(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, String>;

    /// Aciona compensação semântica idempotente (`POST /v1/custody/proofs/{receipt_id}/compensate`)
    /// vinculada à chave `saga_id = commitment_digest_hex`.
    async fn compensate(
        &self,
        _tenant_id: &str,
        _receipt_id: &str,
        _req: &CustodyCompensateRequest,
    ) -> Result<CustodyCompensateResponse, String> {
        Err("custody client does not support semantic compensation".into())
    }
}

/// Authenticated HTTP client calling `arkhe-custody` (`POST /v1/custody/commit` and
/// `GET /v1/custody/proofs/{receipt_id}`).
#[derive(Debug, Clone)]
pub struct HttpCustodyClient {
    base_url: String,
    bearer_token: String,
    client: reqwest::Client,
}

impl HttpCustodyClient {
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        Self::new_with_policy(base_url, bearer_token, timeout, true)
    }

    /// Constrói cliente de custódia com política explícita de egress (`SafeEgressResolver` + `Policy::none()`).
    pub fn new_with_policy(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
        timeout: Duration,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        let bearer_token = bearer_token.into().trim().to_string();
        if base_url.is_empty() {
            return Err("ARKHE_CUSTODY_URL must not be empty".into());
        }
        crate::validate_outbound_url(&base_url, allow_loopback)
            .map_err(|e| format!("ARKHE_CUSTODY_URL rejected: {e}"))?;
        if bearer_token.is_empty() {
            return Err("ARKHE_CUSTODY_TOKEN must not be empty".into());
        }
        let client = crate::build_egress_client(timeout, allow_loopback, None)
            .map_err(|e| format!("failed to construct custody HTTP client: {e}"))?;
        Ok(Self {
            base_url,
            bearer_token,
            client,
        })
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        let url = std::env::var("ARKHE_CUSTODY_URL").unwrap_or_default();
        if url.trim().is_empty() {
            return Ok(None);
        }
        let allow_loopback = crate::allow_loopback_upstreams_from_env();
        let token = std::env::var("ARKHE_CUSTODY_TOKEN").unwrap_or_default();
        Self::new_with_policy(url, token, Duration::from_secs(30), allow_loopback).map(Some)
    }
}

fn apply_w3c_headers(mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    for (name, value) in arkhe_telemetry::current_w3c_headers() {
        req = req.header(name, value);
    }
    req
}

#[async_trait]
impl CustodyClient for HttpCustodyClient {
    async fn commit(&self, req: &CustodyCommitRequest) -> Result<CustodyCommitResponse, String> {
        let url = format!("{}/v1/custody/commit", self.base_url);
        let resp = apply_w3c_headers(
            self.client
                .post(&url)
                .bearer_auth(&self.bearer_token)
                .json(req),
        )
        .send()
        .await
        .map_err(|e| format!("custody commit HTTP error: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = match read_bounded_body(resp, MAX_CUSTODY_ERROR_BODY_BYTES).await {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => format!("<error body omitted: {e}>"),
            };
            return Err(format!("custody commit rejected ({status}): {body}"));
        }
        let body = read_bounded_body(resp, MAX_CUSTODY_RESPONSE_BYTES).await?;
        serde_json::from_slice::<CustodyCommitResponse>(&body)
            .map_err(|e| format!("invalid custody commit response JSON: {e}"))
    }

    async fn get_proof(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, String> {
        let url = format!("{}/v1/custody/proofs/{receipt_id}", self.base_url);
        let resp = apply_w3c_headers(
            self.client
                .get(&url)
                .bearer_auth(&self.bearer_token)
                .header("x-tenant-id", tenant_id),
        )
        .send()
        .await
        .map_err(|e| format!("custody proof lookup HTTP error: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = match read_bounded_body(resp, MAX_CUSTODY_ERROR_BODY_BYTES).await {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => format!("<error body omitted: {e}>"),
            };
            return Err(format!("custody proof lookup failed ({status}): {body}"));
        }
        let body = read_bounded_body(resp, MAX_CUSTODY_RESPONSE_BYTES).await?;
        serde_json::from_slice::<MultiRailCustodyBundle>(&body)
            .map(Some)
            .map_err(|e| format!("invalid custody proof JSON: {e}"))
    }

    async fn compensate(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        req: &CustodyCompensateRequest,
    ) -> Result<CustodyCompensateResponse, String> {
        let url = format!(
            "{}/v1/custody/proofs/{receipt_id}/compensate",
            self.base_url
        );
        let resp = apply_w3c_headers(
            self.client
                .post(&url)
                .bearer_auth(&self.bearer_token)
                .header("x-tenant-id", tenant_id)
                .json(req),
        )
        .send()
        .await
        .map_err(|e| format!("custody compensate HTTP error: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = match read_bounded_body(resp, MAX_CUSTODY_ERROR_BODY_BYTES).await {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => format!("<error body omitted: {e}>"),
            };
            return Err(format!("custody compensate rejected ({status}): {body}"));
        }
        let body = read_bounded_body(resp, MAX_CUSTODY_RESPONSE_BYTES).await?;
        serde_json::from_slice::<CustodyCompensateResponse>(&body)
            .map_err(|e| format!("invalid custody compensate response JSON: {e}"))
    }
}

#[async_trait]
impl SagaCompensator for HttpCustodyClient {
    async fn compensate(
        &self,
        tenant_id: &str,
        saga_id: &str,
        custody_receipt_id: &str,
        stage: &str,
        reason: &str,
    ) -> Result<CustodyCompensateResponse, String> {
        let req = CustodyCompensateRequest {
            saga_id: saga_id.to_string(),
            stage: stage.to_string(),
            reason: reason.to_string(),
        };
        <Self as CustodyClient>::compensate(self, tenant_id, custody_receipt_id, &req).await
    }
}

/// Builds a digest-only [`CustodyCommitRequest`] from a verified `AskResponse`.
/// Never includes raw query text, raw answer text, or raw document chunks.
pub fn build_custody_commit_request(
    tenant_id: &str,
    query: &str,
    response: &AskResponse,
) -> Result<CustodyCommitRequest, String> {
    let checkpoint = response
        .chunk_evidence
        .iter()
        .find_map(|ev| ev.snapshot_checkpoint.clone())
        .ok_or_else(|| {
            "missing signed snapshot checkpoint on retrieved chunk evidence (fail-closed)"
                .to_string()
        })?;
    let mmr_root_hex = hex::encode(checkpoint.mmr_root);
    let query_digest_hex = hex::encode(blake3::hash(query.as_bytes()).as_bytes());
    let answer_digest_hex = hex::encode(blake3::hash(response.answer.as_bytes()).as_bytes());
    Ok(CustodyCommitRequest {
        query_digest_hex,
        answer_digest_hex,
        evidence_ids: response.citation_proof.evidence_ids.clone(),
        mmr_root_hex,
        snapshot_checkpoint: checkpoint,
        tenant_id: Some(tenant_id.to_string()),
    })
}
