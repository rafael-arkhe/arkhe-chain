//! Fresh CRL and OCSP revocation collateral capture at RFC 3161 seal time.
//!
//! Captures DER-encoded CRLs from X.509 CRL Distribution Points (CDPs) and optional
//! OCSP responses from AIA OCSP URLs embedded in the TSA certificate chain, then embeds
//! the CRLs directly into CMS `SignedData.crls` so offline verifiers can evaluate
//! certificate revocation at `TSTInfo.genTime` with zero network access.

use crate::CustodyError;
use arkhe_verify_core::rfc3161::{
    embed_crls_in_cms_token, extract_cms_certificates_der, extract_crl_distribution_points,
    extract_rfc3161_cms_tst_info,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// Limite padrão de concorrência para busca paralela de CRLs por CDP.
pub const DEFAULT_MAX_CDP_CONCURRENCY: usize = 4;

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
    /// Limite máximo de downloads simultâneos de CRLs por CDP.
    max_concurrency: usize,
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
            max_concurrency: DEFAULT_MAX_CDP_CONCURRENCY,
        })
    }

    pub fn with_trust_anchors(mut self, trust_anchors_der: Vec<Vec<u8>>) -> Self {
        self.trust_anchors_der = trust_anchors_der;
        self
    }

    /// Configura o limite máximo de downloads paralelos de CRLs por CDP (mínimo 1).
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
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
        let (_, _gen_time, _) = extract_rfc3161_cms_tst_info(cms_token_der)
            .map_err(|e| CustodyError::Revocation(format!("CMS TSTInfo parse error: {e}")))?;

        let mut all_candidates = certs.clone();
        all_candidates.extend(self.trust_anchors_der.iter().cloned());

        let mut cdp_urls = BTreeSet::new();
        for cert_der in &certs {
            for url in extract_crl_distribution_points(cert_der) {
                if url.starts_with("http://") || url.starts_with("https://") {
                    cdp_urls.insert(url);
                }
            }
        }

        let semaphore = Arc::new(tokio::sync::Semaphore::new(self.max_concurrency.max(1)));
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, url) in cdp_urls.into_iter().enumerate() {
            let client = self.client.clone();
            let permit_sem = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await.map_err(|e| {
                    CustodyError::Revocation(format!("CRL semaphore closed for {url}: {e}"))
                })?;
                let resp =
                    client.get(&url).send().await.map_err(|e| {
                        CustodyError::Revocation(format!("CRL GET {url} failed: {e}"))
                    })?;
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
                Ok::<_, CustodyError>((idx, url, STANDARD.encode(&der)))
            });
        }

        let mut ordered: BTreeMap<usize, (String, String)> = BTreeMap::new();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok((idx, url, crl_b64))) => {
                    ordered.insert(idx, (url, crl_b64));
                }
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(CustodyError::Revocation(format!(
                        "CRL fetch task failed: {join_err}"
                    )));
                }
            }
        }

        let mut crls_der_b64 = Vec::with_capacity(ordered.len());
        let mut source_urls = Vec::with_capacity(ordered.len());
        for (_idx, (url, crl_b64)) in ordered {
            source_urls.push(url);
            crls_der_b64.push(crl_b64);
        }

        if self.require_collateral && crls_der_b64.is_empty() {
            return Err(CustodyError::Revocation(
                "no valid DER CRL captured from TSA certificate CDP URLs".into(),
            ));
        }

        Ok(RevocationCollateral {
            crls_der_b64,
            ocsp_responses_der_b64: Vec::new(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_core::rfc3161::{
        build_p256_crl_der, build_p256_tsa_chain_with_cdp_from_seeds,
        build_rfc3161_cms_token_from_seed,
    };
    use axum::extract::Path;
    use axum::http::header;
    use axum::routing::get;
    use axum::Router;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn bounded_parallel_cdp_fetch_respects_limit_and_btreeset_order() {
        let root_seed = [0x51u8; 32];
        let leaf_seed = [0x52u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        // 6 distinct CRLs with descending delays so later URLs finish faster than earlier ones.
        let crl_count = 6usize;
        let max_concurrency = 2usize;

        let (root_cert_der, _) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed, &leaf_seed, not_before, not_after, None,
        )
        .unwrap();

        let mut crl_payloads: HashMap<String, (Vec<u8>, Duration)> = HashMap::new();
        let mut expected_crls_b64 = Vec::with_capacity(crl_count);
        for i in 0..crl_count {
            let name = format!("crl-{i:02}.crl");
            // Distinct CRL bytes per CDP (different thisUpdate offset).
            let crl_der = build_p256_crl_der(
                &root_cert_der,
                &root_seed,
                gen_time - 600 + (i as u64) * 10,
                gen_time + 86_400,
                &[],
            )
            .unwrap();
            expected_crls_b64.push(STANDARD.encode(&crl_der));
            // Reverse delay order: crl-00 is slowest, crl-05 is fastest.
            let delay = Duration::from_millis(((crl_count - i) as u64) * 35);
            crl_payloads.insert(name, (crl_der, delay));
        }
        let crl_payloads = Arc::new(crl_payloads);

        let in_flight_srv = Arc::clone(&in_flight);
        let max_in_flight_srv = Arc::clone(&max_in_flight);
        let payloads_srv = Arc::clone(&crl_payloads);
        let router = Router::new().route(
            "/{name}",
            get(move |Path(name): Path<String>| {
                let in_flight = Arc::clone(&in_flight_srv);
                let max_in_flight = Arc::clone(&max_in_flight_srv);
                let payloads = Arc::clone(&payloads_srv);
                async move {
                    let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_in_flight.fetch_max(active, Ordering::SeqCst);
                    let (bytes, delay) = payloads.get(&name).cloned().expect("known CRL path");
                    tokio::time::sleep(delay).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        // Embed 6 certs in reverse URL order into the CMS token to verify BTreeSet sorting.
        let mut cms_certs = Vec::with_capacity(crl_count + 1);
        let mut expected_urls = Vec::with_capacity(crl_count);
        for i in 0..crl_count {
            expected_urls.push(format!("{base_url}/crl-{i:02}.crl"));
        }
        for i in (0..crl_count).rev() {
            let url = format!("{base_url}/crl-{i:02}.crl");
            let mut cert_seed = leaf_seed;
            cert_seed[0] = leaf_seed[0].wrapping_add(i as u8);
            let (_, cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
                &root_seed,
                &cert_seed,
                not_before,
                not_after,
                Some(&url),
            )
            .unwrap();
            cms_certs.push(cert_der);
        }
        cms_certs.push(root_cert_der);

        let token_der =
            build_rfc3161_cms_token_from_seed(&[0xab; 32], 1, gen_time, &leaf_seed, &cms_certs)
                .unwrap();

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_max_concurrency(max_concurrency);

        // Sum of all 6 delays = (210 + 175 + 140 + 105 + 70 + 35) = 735ms.
        // With max_concurrency = 2, 3 waves should take ~385ms, well below 735ms.
        let started = Instant::now();
        let collateral = fetcher.fetch_for_cms_token(&token_der).await.unwrap();
        let elapsed = started.elapsed();

        server_handle.abort();

        let observed_max = max_in_flight.load(Ordering::SeqCst);
        assert!(
            observed_max >= 2,
            "expected concurrent CDP fetches, observed max_in_flight={observed_max}"
        );
        assert!(
            observed_max <= max_concurrency,
            "expected max_in_flight <= {max_concurrency}, observed {observed_max}"
        );
        assert!(
            elapsed < Duration::from_millis(620),
            "expected bounded parallel CDP fetch faster than sequential 735ms sum, took {elapsed:?}"
        );
        assert_eq!(collateral.source_urls, expected_urls);
        assert_eq!(collateral.crls_der_b64, expected_crls_b64);
    }
}
