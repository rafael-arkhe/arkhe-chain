//! Fresh CRL and OCSP revocation collateral capture at RFC 3161 seal time.
//!
//! Captures DER-encoded CRLs from X.509 CRL Distribution Points (CDPs) and optional
//! OCSP responses from AIA OCSP URLs embedded in the TSA certificate chain, then embeds
//! the CRLs directly into CMS `SignedData.crls` so offline verifiers can evaluate
//! certificate revocation at `TSTInfo.genTime` with zero network access.

use crate::CustodyError;
use arkhe_verify_core::rfc3161::{
    build_ocsp_request_der, embed_crls_in_cms_token, extract_cms_certificates_der,
    extract_crl_distribution_points, extract_ocsp_urls, extract_rfc3161_cms_tst_info,
    find_issuer_cert_der, verify_ocsp_response_for_cert_chain,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

/// Self-contained revocation collateral captured at seal time and persisted in custody bundles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationCollateral {
    /// Base64-encoded DER X.509 v2 CRLs fetched from TSA certificate CDPs.
    pub crls_der_b64: Vec<String>,
    /// Base64-encoded DER OCSP responses fetched from AIA OCSP responders (when available).
    #[serde(default)]
    pub ocsp_responses_der_b64: Vec<String>,
    /// Unix timestamp (seconds) when collateral was captured.
    pub captured_at_unix: i64,
    /// Source URLs queried to obtain the collateral.
    #[serde(default)]
    pub source_urls: Vec<String>,
}

impl RevocationCollateral {
    /// Decode all stored DER CRLs.
    pub fn decode_crls(&self) -> Result<Vec<Vec<u8>>, CustodyError> {
        self.crls_der_b64
            .iter()
            .map(|b64| {
                STANDARD
                    .decode(b64)
                    .map_err(|e| CustodyError::Revocation(format!("invalid CRL base64: {e}")))
            })
            .collect()
    }

    /// Decode all stored DER RFC 6960 OCSP responses.
    pub fn decode_ocsp_responses(&self) -> Result<Vec<Vec<u8>>, CustodyError> {
        self.ocsp_responses_der_b64
            .iter()
            .map(|b64| {
                STANDARD
                    .decode(b64)
                    .map_err(|e| CustodyError::Revocation(format!("invalid OCSP base64: {e}")))
            })
            .collect()
    }
}

/// Captures fresh CRL and/or OCSP revocation collateral for an RFC 3161 CMS token.
#[async_trait]
pub trait RevocationFetcher: Send + Sync {
    async fn fetch_for_cms_token(
        &self,
        cms_token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError>;
}

/// HTTP/HTTPS revocation collateral fetcher that inspects the TSA certificate chain
/// inside the CMS token, extracts CDP and OCSP URLs, and fetches fresh DER collateral.
#[derive(Debug, Clone)]
pub struct HttpRevocationFetcher {
    client: reqwest::Client,
    /// When true, fails closed if no CRL or OCSP collateral could be captured.
    pub require_collateral: bool,
    /// Optional pinned TSA trust anchors used to resolve issuers when not embedded in CMS certs.
    trust_anchors_der: Vec<Vec<u8>>,
}

impl HttpRevocationFetcher {
    pub fn new(timeout: Duration, require_collateral: bool) -> Result<Self, CustodyError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| CustodyError::Revocation(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            client,
            require_collateral,
            trust_anchors_der: Vec::new(),
        })
    }

    pub fn with_trust_anchors(mut self, trust_anchors_der: Vec<Vec<u8>>) -> Self {
        self.trust_anchors_der = trust_anchors_der;
        self
    }
}

#[async_trait]
impl RevocationFetcher for HttpRevocationFetcher {
    async fn fetch_for_cms_token(
        &self,
        cms_token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        let certs = extract_cms_certificates_der(cms_token_der)
            .map_err(|e| CustodyError::Revocation(format!("CMS certificate parse error: {e}")))?;
        let (_, gen_time, _) = extract_rfc3161_cms_tst_info(cms_token_der)
            .map_err(|e| CustodyError::Revocation(format!("CMS TSTInfo parse error: {e}")))?;

        let mut all_candidates = certs.clone();
        all_candidates.extend(self.trust_anchors_der.iter().cloned());

        let mut cdp_urls = BTreeSet::new();
        let mut ocsp_targets: Vec<(Vec<u8>, String)> = Vec::new();
        let mut seen_ocsp = BTreeSet::new();
        for cert_der in &certs {
            for url in extract_crl_distribution_points(cert_der) {
                if url.starts_with("http://") || url.starts_with("https://") {
                    cdp_urls.insert(url);
                }
            }
            for url in extract_ocsp_urls(cert_der) {
                if (url.starts_with("http://") || url.starts_with("https://"))
                    && seen_ocsp.insert((cert_der.clone(), url.clone()))
                {
                    ocsp_targets.push((cert_der.clone(), url));
                }
            }
        }

        let mut crls_der_b64 = Vec::new();
        let mut ocsp_responses_der_b64 = Vec::new();
        let mut source_urls = Vec::new();

        for url in &cdp_urls {
            let resp = self
                .client
                .get(url)
                .send()
                .await
                .map_err(|e| CustodyError::Revocation(format!("CRL GET {url} failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(CustodyError::Revocation(format!(
                    "CRL GET {url} returned HTTP {}",
                    resp.status()
                )));
            }
            let bytes = resp.bytes().await.map_err(|e| {
                CustodyError::Revocation(format!("CRL body read {url} failed: {e}"))
            })?;
            let der = normalize_crl_der(&bytes)?;
            crls_der_b64.push(STANDARD.encode(&der));
            source_urls.push(url.clone());
        }

        for (cert_der, url) in &ocsp_targets {
            let issuer_der = find_issuer_cert_der(cert_der, &all_candidates).ok_or_else(|| {
                CustodyError::Revocation(format!(
                    "cannot build RFC 6960 OCSPRequest for {url}: issuer certificate not found"
                ))
            })?;
            let ocsp_req_der = build_ocsp_request_der(cert_der, issuer_der).map_err(|e| {
                CustodyError::Revocation(format!("failed to build RFC 6960 OCSPRequest: {e}"))
            })?;
            let resp = self
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
                .header(reqwest::header::ACCEPT, "application/ocsp-response")
                .body(ocsp_req_der)
                .send()
                .await
                .map_err(|e| CustodyError::Revocation(format!("OCSP POST {url} failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(CustodyError::Revocation(format!(
                    "OCSP POST {url} returned HTTP {}",
                    resp.status()
                )));
            }
            let bytes = resp.bytes().await.map_err(|e| {
                CustodyError::Revocation(format!("OCSP body read {url} failed: {e}"))
            })?;
            verify_ocsp_response_for_cert_chain(&bytes, &certs, &self.trust_anchors_der, gen_time)
                .map_err(|e| {
                    CustodyError::Revocation(format!(
                        "RFC 6960 OCSP response from {url} rejected: {e}"
                    ))
                })?;
            ocsp_responses_der_b64.push(STANDARD.encode(&bytes));
            source_urls.push(url.clone());
        }

        if self.require_collateral && crls_der_b64.is_empty() && ocsp_responses_der_b64.is_empty() {
            return Err(CustodyError::Revocation(
                "no CRL or OCSP revocation collateral captured for TSA certificate chain".into(),
            ));
        }

        Ok(RevocationCollateral {
            crls_der_b64,
            ocsp_responses_der_b64,
            captured_at_unix: chrono::Utc::now().timestamp(),
            source_urls,
        })
    }
}

/// Accepts raw DER (`0x30...`) or PEM (`-----BEGIN X509 CRL-----`) and returns raw DER bytes.
fn normalize_crl_der(raw: &[u8]) -> Result<Vec<u8>, CustodyError> {
    if raw.first() == Some(&0x30) && raw.len() > 8 {
        return Ok(raw.to_vec());
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        CustodyError::Revocation("CRL response is neither DER nor UTF-8 PEM".into())
    })?;
    let mut b64 = String::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN X509 CRL-----" {
            inside = true;
            continue;
        }
        if trimmed == "-----END X509 CRL-----" {
            break;
        }
        if inside {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(CustodyError::Revocation(
            "CRL payload missing DER SEQUENCE or PEM header".into(),
        ));
    }
    let der = STANDARD
        .decode(&b64)
        .map_err(|e| CustodyError::Revocation(format!("invalid PEM CRL base64: {e}")))?;
    if der.first() != Some(&0x30) {
        return Err(CustodyError::Revocation(
            "decoded PEM CRL is not a DER SEQUENCE".into(),
        ));
    }
    Ok(der)
}

/// Embeds all CRLs from `collateral` directly into CMS `SignedData.crls` (`[1] IMPLICIT`)
/// so any offline RFC 3161 verifier automatically enforces revocation without external lookups.
pub fn embed_revocation_collateral_into_token(
    cms_token_der: &[u8],
    collateral: &RevocationCollateral,
) -> Result<Vec<u8>, CustodyError> {
    let crls = collateral.decode_crls()?;
    if crls.is_empty() {
        return Ok(cms_token_der.to_vec());
    }
    embed_crls_in_cms_token(cms_token_der, &crls)
        .map_err(|e| CustodyError::Revocation(format!("failed to embed CRLs into CMS token: {e}")))
}
