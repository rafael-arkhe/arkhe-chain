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
    find_issuer_cert_der,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::Instrument;

/// Default maximum number of concurrent HTTP/HTTPS CDP CRL downloads per token.
pub const DEFAULT_MAX_CONCURRENT_CRL_FETCHES: usize = 4;

/// Timeout padrão de conexão TCP/TLS para downloads de CRL/OCSP.
pub const DEFAULT_REVOCATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Tamanho máximo permitido (4 MiB) para corpo de resposta de CRL.
pub const MAX_CRL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Tamanho máximo permitido (256 KiB) para corpo de resposta OCSP.
pub const MAX_OCSP_RESPONSE_BYTES: usize = 256 * 1024;

/// Teto máximo de bytes lidos por resposta HTTP de CRL ou OCSP (4 MiB).
pub const MAX_REVOCATION_RESPONSE_BYTES: usize = MAX_CRL_RESPONSE_BYTES;

fn is_metadata_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "metadata.aws.internal"
            | "metadata.azure.internal"
    )
}

fn validate_revocation_ip(ip: IpAddr, allow_loopback_for_tests: bool) -> Result<(), CustodyError> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                return Err(CustodyError::Revocation(format!(
                    "IP não roteável bloqueado por política SSRF de revogação: {v4}"
                )));
            }
            if v4.is_link_local() {
                return Err(CustodyError::Revocation(format!(
                    "IP link-local/metadata bloqueado por política SSRF de revogação: {v4}"
                )));
            }
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            let is_reserved = octets[0] >= 240;
            if v4.is_private() || is_cgnat || is_reserved {
                return Err(CustodyError::Revocation(format!(
                    "IP privado/RFC1918 bloqueado por política SSRF de revogação: {v4}"
                )));
            }
            if !allow_loopback_for_tests && v4.is_loopback() {
                return Err(CustodyError::Revocation(format!(
                    "IP loopback bloqueado em produção pela política SSRF de revogação: {v4}"
                )));
            }
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_revocation_ip(IpAddr::V4(mapped), allow_loopback_for_tests);
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(CustodyError::Revocation(format!(
                    "IPv6 não roteável bloqueado por política SSRF de revogação: {v6}"
                )));
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_aws_ec2_metadata = v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if is_link_local || is_aws_ec2_metadata {
                return Err(CustodyError::Revocation(format!(
                    "IPv6 link-local/metadata bloqueado por política SSRF de revogação: {v6}"
                )));
            }
            if is_ula {
                return Err(CustodyError::Revocation(format!(
                    "IPv6 privado (ULA) bloqueado por política SSRF de revogação: {v6}"
                )));
            }
            if !allow_loopback_for_tests && v6.is_loopback() {
                return Err(CustodyError::Revocation(format!(
                    "IPv6 loopback bloqueado em produção pela política SSRF de revogação: {v6}"
                )));
            }
        }
    }
    Ok(())
}

/// Valida uma URL CDP/OCSP contra SSRF antes de realizar egresso HTTP.
///
/// Em produção (`allow_loopback_for_tests == false`), bloqueia loopback,
/// IPs privados/RFC1918, link-local, hosts de metadados e credenciais embutidas (`user:pass@`).
pub fn validate_revocation_url(
    raw: &str,
    allow_loopback_for_tests: bool,
) -> Result<reqwest::Url, CustodyError> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| CustodyError::Revocation(format!("URL de revogação inválida: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CustodyError::Revocation(format!(
            "esquema não suportado em URL de revogação: {}",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CustodyError::Revocation(
            "credenciais embutidas (user:pass@) são proibidas em URL de revogação".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CustodyError::Revocation("URL de revogação sem host".into()))?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() || is_metadata_hostname(&host_lower) {
        return Err(CustodyError::Revocation(format!(
            "host de metadata bloqueado em URL de revogação: {host_lower}"
        )));
    }
    if !allow_loopback_for_tests
        && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
    {
        return Err(CustodyError::Revocation(format!(
            "host loopback bloqueado em produção em URL de revogação: {host_lower}"
        )));
    }
    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        validate_revocation_ip(ip, allow_loopback_for_tests)?;
    }
    Ok(parsed)
}

/// Resolvedor DNS fail-closed para egresso HTTP de revogação (CRL/OCSP).
///
/// Rejeita IPs privados, loopback (quando `allow_loopback_for_tests == false`),
/// link-local e endereços/hosts de metadata no momento da resolução DNS,
/// mitigando ataques de SSRF por DNS rebinding.
#[derive(Debug, Clone)]
pub struct RevocationEgressResolver {
    allow_loopback_for_tests: Arc<AtomicBool>,
}

impl RevocationEgressResolver {
    /// Cria um resolvedor DNS de egresso seguro para revogação.
    pub fn new(allow_loopback_for_tests: bool) -> Self {
        Self::from_shared_flag(Arc::new(AtomicBool::new(allow_loopback_for_tests)))
    }

    /// Cria um resolvedor DNS compartilhando a flag atômica `allow_loopback_for_tests`.
    pub fn from_shared_flag(allow_loopback_for_tests: Arc<AtomicBool>) -> Self {
        Self {
            allow_loopback_for_tests,
        }
    }

    /// Indica se endereços de loopback são permitidos (apenas em testes locais).
    pub fn allow_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests.load(Ordering::Acquire)
    }

    /// Valida todos os `SocketAddr` retornados por resolução DNS (fail-closed).
    ///
    /// Rejeita a resposta inteira se a lista estiver vazia ou se qualquer endereço
    /// violar `validate_revocation_ip`.
    pub fn validate_addrs(&self, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, CustodyError> {
        if addrs.is_empty() {
            return Err(CustodyError::Revocation(
                "resolução DNS de revogação não retornou endereços válidos".into(),
            ));
        }
        let allow_loopback = self.allow_loopback_for_tests();
        for addr in &addrs {
            validate_revocation_ip(addr.ip(), allow_loopback)?;
        }
        Ok(addrs)
    }
}

impl reqwest::dns::Resolve for RevocationEgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
            if host_lower.is_empty() || is_metadata_hostname(&host_lower) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "host de metadata bloqueado na resolução DNS de revogação: {host_lower}"
                    ),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if !resolver.allow_loopback_for_tests()
                && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
            {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "host loopback bloqueado em produção na resolução DNS de revogação: {host_lower}"
                    ),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
            let resolved: Vec<SocketAddr> = if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect()
            };

            let validated = resolver.validate_addrs(resolved).map_err(|err| {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    err.to_string(),
                )) as Box<dyn std::error::Error + Send + Sync>
            })?;
            let addrs: reqwest::dns::Addrs = Box::new(validated.into_iter());
            Ok(addrs)
        })
    }
}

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
    /// Maximum number of concurrent HTTP/HTTPS CDP CRL downloads.
    max_concurrency: usize,
    /// Allowlist explícita de hosts/domínios homologados para fetch dinâmico de CRL/OCSP.
    allowed_revocation_hosts: BTreeSet<String>,
    /// Permite loopback (`127.0.0.0/8`, `::1`, `localhost`) apenas em suítes de teste locais.
    /// Compartilhada com [`RevocationEgressResolver`] para refletir imediatamente no `reqwest::Client`.
    allow_loopback_for_tests: Arc<AtomicBool>,
}

fn normalize_allowed_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&trimmed);
    let normalized = unbracketed.trim_end_matches('.');
    if normalized.is_empty()
        || normalized.contains(char::is_whitespace)
        || normalized.contains('/')
        || normalized.contains('@')
    {
        return None;
    }
    if let Some(suffix) = normalized.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
            return None;
        }
        return Some(format!("*.{suffix}"));
    }
    if normalized.contains('*') {
        return None;
    }
    Some(normalized.to_string())
}

async fn read_revocation_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
    url: &str,
) -> Result<Vec<u8>, CustodyError> {
    if resp.status().is_redirection() {
        return Err(CustodyError::Revocation(format!(
            "{label} {url} rejected HTTP redirect {}",
            resp.status()
        )));
    }
    if !resp.status().is_success() {
        return Err(CustodyError::Revocation(format!(
            "{label} {url} returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(CustodyError::Revocation(format!(
                "{label} {url} Content-Length {content_len} exceeds limit of {max_bytes} bytes"
            )));
        }
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CustodyError::Revocation(format!("{label} body read {url} failed: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CustodyError::Revocation(format!(
                "{label} {url} response body exceeds limit of {max_bytes} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

impl HttpRevocationFetcher {
    pub fn new(timeout: Duration, require_collateral: bool) -> Result<Self, CustodyError> {
        let connect_timeout = DEFAULT_REVOCATION_CONNECT_TIMEOUT.min(timeout);
        let allow_loopback_for_tests = Arc::new(AtomicBool::new(false));
        let dns_resolver = Arc::new(RevocationEgressResolver::from_shared_flag(Arc::clone(
            &allow_loopback_for_tests,
        )));
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(dns_resolver)
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| CustodyError::Revocation(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            client,
            require_collateral,
            trust_anchors_der: Vec::new(),
            max_concurrency: DEFAULT_MAX_CONCURRENT_CRL_FETCHES,
            allowed_revocation_hosts: BTreeSet::new(),
            allow_loopback_for_tests,
        })
    }

    /// Configura a allowlist explícita de domínios/hosts homologados para fetch dinâmico de CRL/OCSP.
    pub fn with_allowed_revocation_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_revocation_hosts = hosts
            .into_iter()
            .filter_map(|h| normalize_allowed_host(&h.into()))
            .collect();
        self
    }

    fn is_host_allowed(&self, host: &str) -> bool {
        if self.allowed_revocation_hosts.is_empty() {
            return false;
        }
        let Some(normalized) = normalize_allowed_host(host) else {
            return false;
        };
        if self.allowed_revocation_hosts.contains(&normalized) {
            return true;
        }
        self.allowed_revocation_hosts.iter().any(|pattern| {
            pattern.strip_prefix("*.").is_some_and(|suffix| {
                normalized.len() > suffix.len() + 1
                    && normalized.ends_with(suffix)
                    && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.'
            })
        })
    }

    fn validate_revocation_url(&self, raw: &str) -> Result<String, CustodyError> {
        let parsed =
            validate_revocation_url(raw, self.allow_loopback_for_tests.load(Ordering::Acquire))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| CustodyError::Revocation("URL de revogação sem host".into()))?;
        if !self.is_host_allowed(host) {
            return Err(CustodyError::Revocation(format!(
                "revocation URL host '{host}' is not in allowed_revocation_hosts"
            )));
        }
        Ok(parsed.to_string())
    }

    pub fn with_trust_anchors(mut self, trust_anchors_der: Vec<Vec<u8>>) -> Self {
        self.trust_anchors_der = trust_anchors_der;
        self
    }

    /// Configures the bounded concurrency limit for parallel CDP CRL downloads (clamped to >= 1).
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Configura o limite máximo de downloads concorrentes de CRLs via CDP (mínimo 1).
    pub fn with_max_concurrent_fetches(self, max_concurrent_fetches: usize) -> Self {
        self.with_max_concurrency(max_concurrent_fetches)
    }

    /// Habilita explicitamente endereços de loopback para testes locais de integração.
    pub fn with_allow_loopback_for_tests(self, allow: bool) -> Self {
        self.allow_loopback_for_tests
            .store(allow, Ordering::Release);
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
        let mut ocsp_requests = BTreeSet::new();
        for cert_der in &certs {
            for url in extract_crl_distribution_points(cert_der) {
                cdp_urls.insert(self.validate_revocation_url(&url)?);
            }
            let mut cert_ocsp_urls = Vec::new();
            for url in extract_ocsp_urls(cert_der) {
                cert_ocsp_urls.push(self.validate_revocation_url(&url)?);
            }
            if !cert_ocsp_urls.is_empty() {
                let issuer_der =
                    find_issuer_cert_der(cert_der, &all_candidates).ok_or_else(|| {
                        CustodyError::Revocation(
                            "missing issuer certificate for TSA certificate with AIA OCSP URL"
                                .into(),
                        )
                    })?;
                let ocsp_req_der = build_ocsp_request_der(cert_der, issuer_der).map_err(|e| {
                    CustodyError::Revocation(format!("failed to build OCSPRequest DER: {e}"))
                })?;
                for url in cert_ocsp_urls {
                    ocsp_requests.insert((url, ocsp_req_der.clone()));
                }
            }
        }

        enum RevocationFetchItem {
            Crl {
                idx: usize,
                der_b64: String,
                url: String,
            },
            Ocsp {
                idx: usize,
                der_b64: String,
                url: String,
            },
        }

        let ordered_urls: Vec<String> = cdp_urls.into_iter().collect();
        let ordered_ocsp_requests: Vec<(String, Vec<u8>)> = ocsp_requests.into_iter().collect();
        let semaphore = Arc::new(Semaphore::new(self.max_concurrency.max(1)));
        let parent_span = tracing::Span::current();
        let mut join_set = JoinSet::new();

        for (idx, url) in ordered_urls.iter().cloned().enumerate() {
            let client = self.client.clone();
            let sem = Arc::clone(&semaphore);
            let span = parent_span.clone();
            join_set.spawn(
                async move {
                    let _permit = sem.acquire_owned().await.map_err(|_| {
                        CustodyError::Revocation(
                            "revocation fetch concurrency semaphore closed".into(),
                        )
                    })?;
                    let resp = arkhe_telemetry::apply_w3c_trace_headers(
                        client.get(&url),
                        |_, _| false,
                        |req, name, value| req.header(name, value),
                    )
                    .send()
                    .await
                    .map_err(|e| CustodyError::Revocation(format!("CRL GET {url} failed: {e}")))?;
                    let bytes =
                        read_revocation_body_bounded(resp, MAX_CRL_RESPONSE_BYTES, "CRL GET", &url)
                            .await?;
                    let der = normalize_crl_der(&bytes)?;
                    Ok::<_, CustodyError>(RevocationFetchItem::Crl {
                        idx,
                        der_b64: STANDARD.encode(&der),
                        url,
                    })
                }
                .instrument(span),
            );
        }

        for (idx, (url, req_der)) in ordered_ocsp_requests.iter().cloned().enumerate() {
            let client = self.client.clone();
            let sem = Arc::clone(&semaphore);
            let span = parent_span.clone();
            join_set.spawn(
                async move {
                    let _permit = sem.acquire_owned().await.map_err(|_| {
                        CustodyError::Revocation(
                            "revocation fetch concurrency semaphore closed".into(),
                        )
                    })?;
                    let req = client
                        .post(&url)
                        .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
                        .body(req_der);
                    let resp = arkhe_telemetry::apply_w3c_trace_headers(
                        req,
                        |_, _| false,
                        |req, name, value| req.header(name, value),
                    )
                    .send()
                    .await
                    .map_err(|e| {
                        CustodyError::Revocation(format!("OCSP POST {url} failed: {e}"))
                    })?;
                    let bytes = read_revocation_body_bounded(
                        resp,
                        MAX_OCSP_RESPONSE_BYTES,
                        "OCSP POST",
                        &url,
                    )
                    .await?;
                    if bytes.first() != Some(&0x30) {
                        return Err(CustodyError::Revocation(format!(
                            "OCSP POST {url} returned non-DER response body"
                        )));
                    }
                    Ok::<_, CustodyError>(RevocationFetchItem::Ocsp {
                        idx,
                        der_b64: STANDARD.encode(&bytes),
                        url,
                    })
                }
                .instrument(span),
            );
        }

        let mut ordered_crl_results: Vec<Option<(String, String)>> = vec![None; ordered_urls.len()];
        let mut ordered_ocsp_results: Vec<Option<(String, String)>> =
            vec![None; ordered_ocsp_requests.len()];
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(RevocationFetchItem::Crl { idx, der_b64, url })) => {
                    ordered_crl_results[idx] = Some((der_b64, url));
                }
                Ok(Ok(RevocationFetchItem::Ocsp { idx, der_b64, url })) => {
                    ordered_ocsp_results[idx] = Some((der_b64, url));
                }
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(CustodyError::Revocation(format!(
                        "revocation fetch task failed: {join_err}"
                    )));
                }
            }
        }

        let mut crls_der_b64 = Vec::with_capacity(ordered_urls.len());
        let mut ocsp_responses_der_b64 = Vec::with_capacity(ordered_ocsp_requests.len());
        let mut source_url_set = BTreeSet::new();
        for (crl_b64, url) in ordered_crl_results.into_iter().flatten() {
            crls_der_b64.push(crl_b64);
            source_url_set.insert(url);
        }
        for (ocsp_b64, url) in ordered_ocsp_results.into_iter().flatten() {
            ocsp_responses_der_b64.push(ocsp_b64);
            source_url_set.insert(url);
        }
        let source_urls: Vec<String> = source_url_set.into_iter().collect();

        if self.require_collateral && crls_der_b64.is_empty() && ocsp_responses_der_b64.is_empty() {
            return Err(CustodyError::Revocation(
                "no valid DER CRL or OCSP response captured from TSA certificate CDP/AIA URLs"
                    .into(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_core::rfc3161::{
        build_p256_crl_der, build_p256_ocsp_response_der,
        build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds,
        build_p256_tsa_chain_with_cdp_from_seeds, build_rfc3161_cms_token_from_seed,
        verify_cms_ocsp_responses_offline, OcspTestCertStatus,
    };
    use axum::body::Bytes;
    use axum::extract::Path;
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::Router;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;
    use tokio::net::TcpListener;

    type ObservedRevocationTraceHeaders =
        Arc<std::sync::Mutex<Vec<(Option<String>, Option<String>)>>>;

    async fn init_test_telemetry() {
        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-custody-revocation-test", "info").await;
            })
            .await;
    }

    fn assert_valid_w3c_trace(
        label: &str,
        traceparent: Option<&str>,
        tracestate: Option<&str>,
        expected_trace_id: &str,
        expected_tracestate: &str,
    ) {
        let received_tp =
            traceparent.unwrap_or_else(|| panic!("{label} deve receber cabeçalho W3C traceparent"));
        let parts: Vec<&str> = received_tp.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "{label}: traceparent W3C deve ter 4 segmentos, obtido: {received_tp}"
        );
        assert_eq!(parts[0], "00");
        assert_eq!(
            parts[1], expected_trace_id,
            "{label}: traceparent deve preservar o trace_id pai, obtido: {received_tp}"
        );
        assert_eq!(parts[2].len(), 16);
        assert_eq!(parts[3].len(), 2);
        assert_eq!(
            tracestate,
            Some(expected_tracestate),
            "{label} deve receber cabeçalho W3C tracestate"
        );
    }

    #[tokio::test]
    async fn fetches_multiple_cdps_concurrently_within_cap_and_preserves_btreeset_order() {
        init_test_telemetry().await;
        let root_seed = [0x41u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let (root_cert_der, _) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &[0x42u8; 32],
            not_before,
            not_after,
            None,
        )
        .unwrap();

        // Build 5 distinct DER CRLs with staggered delays (earlier alphabetically is slower)
        // so completion order is deliberately reversed relative to BTreeSet order.
        let names = ["crl-5", "crl-1", "crl-4", "crl-2", "crl-3"];
        let mut crl_map: HashMap<String, (Vec<u8>, Duration)> = HashMap::new();
        for (i, name) in ["crl-1", "crl-2", "crl-3", "crl-4", "crl-5"]
            .iter()
            .enumerate()
        {
            let der = build_p256_crl_der(
                &root_cert_der,
                &root_seed,
                gen_time - 600 + (i as u64) * 60,
                gen_time + 86_400,
                &[],
            )
            .unwrap();
            // Staggered delays: all >= 120ms so concurrency is observable, crl-1 slowest.
            let delay = Duration::from_millis(180 - (i as u64) * 15);
            crl_map.insert((*name).to_string(), (der, delay));
        }

        let crl_map = Arc::new(crl_map);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let crl_trace_headers: ObservedRevocationTraceHeaders =
            Arc::new(std::sync::Mutex::new(Vec::new()));

        let map_srv = Arc::clone(&crl_map);
        let in_flight_srv = Arc::clone(&in_flight);
        let max_obs_srv = Arc::clone(&max_observed);
        let crl_trace_srv = Arc::clone(&crl_trace_headers);
        let router = Router::new().route(
            "/{name}",
            get(move |headers: HeaderMap, Path(name): Path<String>| {
                let map = Arc::clone(&map_srv);
                let active = Arc::clone(&in_flight_srv);
                let peak = Arc::clone(&max_obs_srv);
                let traces = Arc::clone(&crl_trace_srv);
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    traces.lock().unwrap().push((tp, ts));
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    let (bytes, delay) = map.get(&name).cloned().unwrap();
                    tokio::time::sleep(delay).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // Construct CMS token with 5 certs in unsorted URL order (crl-5, crl-1, crl-4, crl-2, crl-3).
        let mut certs = Vec::new();
        let leaf_seed_first = [0x50u8; 32];
        for (idx, name) in names.iter().enumerate() {
            let mut seed = [0x50u8; 32];
            seed[0] = 0x50 + idx as u8;
            let url = format!("{base}/{name}");
            let (_, leaf_der) = build_p256_tsa_chain_with_cdp_from_seeds(
                &root_seed,
                &seed,
                not_before,
                not_after,
                Some(&url),
            )
            .unwrap();
            certs.push(leaf_der);
        }
        certs.push(root_cert_der);

        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x77u8; 32],
            99,
            gen_time,
            &leaf_seed_first,
            &certs,
        )
        .unwrap();

        // Cap concurrency at 2 => 5 URLs execute in ceil(5 / 2) = 3 waves.
        // Sequential sum of delays = 180 + 165 + 150 + 135 + 120 = 750ms.
        // 3 bounded waves with max_concurrency=2 should finish well under 600ms.
        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"])
            .with_max_concurrency(2);

        let parent_trace_id = "11223344556677889900aabbccddeeff";
        let mut incoming_trace = HashMap::new();
        incoming_trace.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-0011223344556677-01"),
        );
        incoming_trace.insert("tracestate".to_string(), "arkhe=custody-crl".to_string());
        let crl_span = tracing::info_span!("test.revocation.fetch_crls");
        arkhe_telemetry::restore_parent(&crl_span, &incoming_trace);

        let started = Instant::now();
        let collateral = fetcher
            .fetch_for_cms_token(&token_der)
            .instrument(crl_span)
            .await
            .unwrap();
        let elapsed = started.elapsed();

        {
            let recorded = crl_trace_headers.lock().unwrap();
            assert_eq!(recorded.len(), 5, "deve capturar 5 requisições CRL GET");
            for (idx, (tp, ts)) in recorded.iter().enumerate() {
                assert_valid_w3c_trace(
                    &format!("CRL GET #{idx}"),
                    tp.as_deref(),
                    ts.as_deref(),
                    parent_trace_id,
                    "arkhe=custody-crl",
                );
            }
        }

        let peak_concurrency = max_observed.load(Ordering::SeqCst);
        assert_eq!(
            peak_concurrency, 2,
            "expected concurrent fetches capped at 2, observed peak {peak_concurrency}"
        );
        assert!(
            elapsed < Duration::from_millis(620),
            "expected 3 bounded waves (< 620ms), took {}ms (sequential >= 750ms)",
            elapsed.as_millis()
        );

        let expected_urls: Vec<String> = ["crl-1", "crl-2", "crl-3", "crl-4", "crl-5"]
            .iter()
            .map(|n| format!("{base}/{n}"))
            .collect();
        assert_eq!(
            collateral.source_urls, expected_urls,
            "source_urls must be reassembled in exact BTreeSet sorted order"
        );

        let expected_crls_b64: Vec<String> = ["crl-1", "crl-2", "crl-3", "crl-4", "crl-5"]
            .iter()
            .map(|n| STANDARD.encode(&crl_map.get(*n).unwrap().0))
            .collect();
        assert_eq!(
            collateral.crls_der_b64, expected_crls_b64,
            "crls_der_b64 must match exact BTreeSet sorted URL order"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn fails_closed_when_any_concurrent_cdp_fetch_fails() {
        let root_seed = [0x61u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let (root_cert_der, _) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &[0x62u8; 32],
            not_before,
            not_after,
            None,
        )
        .unwrap();
        let valid_crl = build_p256_crl_der(
            &root_cert_der,
            &root_seed,
            gen_time - 60,
            gen_time + 86_400,
            &[],
        )
        .unwrap();

        let valid_crl_srv = valid_crl.clone();
        let router = Router::new()
            .route(
                "/ok.crl",
                get(move || {
                    let bytes = valid_crl_srv.clone();
                    async move {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes).into_response()
                    }
                }),
            )
            .route(
                "/fail.crl",
                get(|| async { (StatusCode::BAD_GATEWAY, "upstream error").into_response() }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (_, leaf_ok) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &[0x63u8; 32],
            not_before,
            not_after,
            Some(&format!("{base}/ok.crl")),
        )
        .unwrap();
        let (_, leaf_fail) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &[0x64u8; 32],
            not_before,
            not_after,
            Some(&format!("{base}/fail.crl")),
        )
        .unwrap();

        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x88u8; 32],
            100,
            gen_time,
            &[0x63u8; 32],
            &[leaf_ok, leaf_fail, root_cert_der],
        )
        .unwrap();

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"]);
        let err = fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("single failed CDP download must fail closed");
        assert!(
            matches!(err, CustodyError::Revocation(_)),
            "expected CustodyError::Revocation, got: {err:?}"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn fetches_ocsp_only_chain_collateral_and_verifies_offline() {
        init_test_telemetry().await;

        let root_seed = [0x71u8; 32];
        let leaf_seed = [0x72u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let ocsp_resp_holder: Arc<std::sync::Mutex<Vec<u8>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let ocsp_trace_headers: ObservedRevocationTraceHeaders =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let ocsp_resp_srv = Arc::clone(&ocsp_resp_holder);
        let ocsp_trace_srv = Arc::clone(&ocsp_trace_headers);
        let router = Router::new().route(
            "/ocsp",
            post(move |headers: HeaderMap, body: Bytes| {
                let holder = Arc::clone(&ocsp_resp_srv);
                let traces = Arc::clone(&ocsp_trace_srv);
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    traces.lock().unwrap().push((tp, ts));
                    assert_eq!(
                        headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok()),
                        Some("application/ocsp-request")
                    );
                    assert_eq!(body.first(), Some(&0x30));
                    let resp_bytes = holder.lock().unwrap().clone();
                    (
                        [(header::CONTENT_TYPE, "application/ocsp-response")],
                        resp_bytes,
                    )
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ocsp_url = format!("http://127.0.0.1:{}/ocsp", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            None,
            Some(&ocsp_url),
        )
        .unwrap();
        let expected_ocsp_der = build_p256_ocsp_response_der(
            &leaf_cert_der,
            &root_cert_der,
            &root_seed,
            None,
            OcspTestCertStatus::Good,
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        *ocsp_resp_holder.lock().unwrap() = expected_ocsp_der.clone();

        // Only embed leaf cert in CMS token and supply root via trust anchors to test issuer resolution.
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x91u8; 32],
            101,
            gen_time,
            &leaf_seed,
            std::slice::from_ref(&leaf_cert_der),
        )
        .unwrap();

        let parent_trace_id = "fedcba98765432100123456789abcdef";
        let mut incoming_trace = HashMap::new();
        incoming_trace.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-8899aabbccddeeff-01"),
        );
        incoming_trace.insert("tracestate".to_string(), "arkhe=custody-ocsp".to_string());
        let ocsp_span = tracing::info_span!("test.revocation.fetch_ocsp");
        arkhe_telemetry::restore_parent(&ocsp_span, &incoming_trace);

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"])
            .with_trust_anchors(vec![root_cert_der.clone()]);
        let collateral = fetcher
            .fetch_for_cms_token(&token_der)
            .instrument(ocsp_span)
            .await
            .unwrap();
        {
            let recorded = ocsp_trace_headers.lock().unwrap();
            assert_eq!(recorded.len(), 1, "deve capturar 1 requisição OCSP POST");
            assert_valid_w3c_trace(
                "OCSP POST",
                recorded[0].0.as_deref(),
                recorded[0].1.as_deref(),
                parent_trace_id,
                "arkhe=custody-ocsp",
            );
        }
        assert!(collateral.crls_der_b64.is_empty());
        assert_eq!(
            collateral.ocsp_responses_der_b64,
            vec![STANDARD.encode(&expected_ocsp_der)]
        );
        assert_eq!(collateral.source_urls, vec![ocsp_url]);

        let decoded_ocsp = collateral.decode_ocsp_responses().unwrap();
        verify_cms_ocsp_responses_offline(&token_der, &[root_cert_der], &decoded_ocsp, gen_time)
            .expect("captured OCSP response must verify offline");

        // Without trust anchors and without issuer in CMS certs, AIA OCSP URL must fail closed.
        let fetcher_no_issuer = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"]);
        let err = fetcher_no_issuer
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("missing issuer for AIA OCSP URL must fail closed");
        assert!(
            matches!(err, CustodyError::Revocation(_)),
            "expected CustodyError::Revocation, got: {err:?}"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn fails_closed_on_ocsp_responder_http_error() {
        let root_seed = [0x73u8; 32];
        let leaf_seed = [0x74u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let router = Router::new().route(
            "/ocsp",
            post(|| async { (StatusCode::BAD_GATEWAY, "ocsp responder error").into_response() }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ocsp_url = format!("http://127.0.0.1:{}/ocsp", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            None,
            Some(&ocsp_url),
        )
        .unwrap();
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x92u8; 32],
            102,
            gen_time,
            &leaf_seed,
            &[leaf_cert_der, root_cert_der],
        )
        .unwrap();

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"]);
        let err = fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("OCSP responder HTTP error must fail closed");
        assert!(
            matches!(err, CustodyError::Revocation(_)),
            "expected CustodyError::Revocation, got: {err:?}"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn fails_closed_on_malformed_non_der_ocsp_response_body() {
        let root_seed = [0x75u8; 32];
        let leaf_seed = [0x76u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let router = Router::new().route(
            "/ocsp",
            post(|| async {
                (
                    [(header::CONTENT_TYPE, "application/ocsp-response")],
                    b"not-a-der-sequence".to_vec(),
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ocsp_url = format!("http://127.0.0.1:{}/ocsp", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            None,
            Some(&ocsp_url),
        )
        .unwrap();
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x93u8; 32],
            103,
            gen_time,
            &leaf_seed,
            &[leaf_cert_der, root_cert_der],
        )
        .unwrap();

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"]);
        let err = fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("non-DER OCSP response body must fail closed");
        assert!(
            matches!(err, CustodyError::Revocation(_)),
            "expected CustodyError::Revocation, got: {err:?}"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn rejects_crl_and_ocsp_when_allowlist_is_empty_or_host_not_allowed() {
        let root_seed = [0x81u8; 32];
        let leaf_seed = [0x82u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_crl = Arc::clone(&hits);
        let hits_ocsp = Arc::clone(&hits);
        let router = Router::new()
            .route(
                "/blocked.crl",
                get(move || {
                    let c = Arc::clone(&hits_crl);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, vec![0x30u8; 32])
                    }
                }),
            )
            .route(
                "/blocked.ocsp",
                post(move || {
                    let c = Arc::clone(&hits_ocsp);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, vec![0x30u8; 32])
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let crl_url = format!("http://127.0.0.1:{}/blocked.crl", addr.port());
        let ocsp_url = format!("http://127.0.0.1:{}/blocked.ocsp", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            Some(&crl_url),
            Some(&ocsp_url),
        )
        .unwrap();
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x94u8; 32],
            104,
            gen_time,
            &leaf_seed,
            &[leaf_cert_der, root_cert_der],
        )
        .unwrap();

        // 1. Allowlist vazia deve falhar fechado sem disparar requisição HTTP.
        let empty_fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap();
        let err = empty_fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("allowlist vazia deve rejeitar fetch dinâmico de CRL/OCSP");
        assert!(matches!(err, CustodyError::Revocation(_)));

        // 2. Allowlist com outro domínio homologado deve rejeitar 127.0.0.1 sem disparar requisição.
        let other_host_fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allowed_revocation_hosts(["crl.icpbrasil.gov.br"]);
        let err = other_host_fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("host fora da allowlist deve ser rejeitado fail-closed");
        assert!(matches!(err, CustodyError::Revocation(_)));

        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nenhuma requisição HTTP pode ser enviada para host fora da allowlist"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn rejects_http_redirect_and_oversized_revocation_bodies() {
        let root_seed = [0x83u8; 32];
        let leaf_seed = [0x84u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let (root_cert_der, _) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed, &leaf_seed, not_before, not_after, None,
        )
        .unwrap();
        let valid_crl = build_p256_crl_der(
            &root_cert_der,
            &root_seed,
            gen_time - 60,
            gen_time + 86_400,
            &[],
        )
        .unwrap();

        let redirect_target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&redirect_target_hits);
        let valid_crl_srv = valid_crl.clone();

        let router = Router::new()
            .route(
                "/redirect.crl",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/secret-target.crl")],
                        "",
                    )
                }),
            )
            .route(
                "/secret-target.crl",
                get(move || {
                    let hits = Arc::clone(&target_hits_srv);
                    let bytes = valid_crl_srv.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                    }
                }),
            )
            .route(
                "/oversized.ocsp",
                post(|| async {
                    let mut body = vec![0x30u8; MAX_OCSP_RESPONSE_BYTES + 1];
                    body[0] = 0x30;
                    ([(header::CONTENT_TYPE, "application/ocsp-response")], body)
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redirect_url = format!("http://127.0.0.1:{}/redirect.crl", addr.port());
        let oversized_ocsp_url = format!("http://127.0.0.1:{}/oversized.ocsp", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allow_loopback_for_tests(true)
            .with_allowed_revocation_hosts(["127.0.0.1"]);

        // 1. Redirecionamento 302 deve ser rejeitado (Policy::none()) sem seguir para o destino.
        let (root_r, leaf_r) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &[0x85u8; 32],
            not_before,
            not_after,
            Some(&redirect_url),
        )
        .unwrap();
        let token_redirect = build_rfc3161_cms_token_from_seed(
            &[0x95u8; 32],
            105,
            gen_time,
            &[0x85u8; 32],
            &[leaf_r, root_r],
        )
        .unwrap();
        let redirect_err = fetcher
            .fetch_for_cms_token(&token_redirect)
            .await
            .expect_err("Policy::none() deve rejeitar redirecionamento HTTP 302 em CRL");
        assert!(matches!(redirect_err, CustodyError::Revocation(_)));
        assert_eq!(
            redirect_target_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() não pode seguir redirecionamento para /secret-target.crl"
        );

        // 2. Resposta OCSP acima de MAX_OCSP_RESPONSE_BYTES deve ser rejeitada por leitura limitada.
        let (root_o, leaf_o) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &[0x86u8; 32],
            not_before,
            not_after,
            None,
            Some(&oversized_ocsp_url),
        )
        .unwrap();
        let token_oversized = build_rfc3161_cms_token_from_seed(
            &[0x96u8; 32],
            106,
            gen_time,
            &[0x86u8; 32],
            &[leaf_o, root_o],
        )
        .unwrap();
        let oversized_err = fetcher
            .fetch_for_cms_token(&token_oversized)
            .await
            .expect_err("resposta OCSP acima de MAX_OCSP_RESPONSE_BYTES deve falhar fechado");
        assert!(matches!(oversized_err, CustodyError::Revocation(_)));

        server_handle.abort();
    }

    #[test]
    fn validate_revocation_url_enforces_scheme_userinfo_metadata_and_wildcard_allowlist() {
        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allowed_revocation_hosts([
                "crl.icpbrasil.gov.br",
                "*.ca.example.com",
                "169.254.169.254",
                "*",
            ]);

        assert!(fetcher
            .validate_revocation_url("http://crl.icpbrasil.gov.br/ca.crl")
            .is_ok());
        assert!(fetcher
            .validate_revocation_url("https://ocsp.ca.example.com/status")
            .is_ok());

        // Subdomínio curinga não deve aceitar domínio raiz nem sufixo enganoso.
        assert!(fetcher
            .validate_revocation_url("https://ca.example.com/status")
            .is_err());
        assert!(fetcher
            .validate_revocation_url("https://evilca.example.com/status")
            .is_err());

        // Esquema inválido, credenciais userinfo e IP de metadata devem falhar fechado.
        assert!(fetcher
            .validate_revocation_url("file:///etc/passwd")
            .is_err());
        assert!(fetcher
            .validate_revocation_url("https://user:pass@crl.icpbrasil.gov.br/ca.crl")
            .is_err());
        assert!(fetcher
            .validate_revocation_url("http://169.254.169.254/latest/meta-data/")
            .is_err());
        assert!(fetcher
            .validate_revocation_url("http://[fe80::1]/ca.crl")
            .is_err());
        assert!(fetcher
            .validate_revocation_url("http://attacker.invalid/ca.crl")
            .is_err());
    }

    #[test]
    fn revocation_egress_resolver_blocks_dns_rebinding_to_private_and_metadata_ips() {
        let prod_resolver = RevocationEgressResolver::new(false);

        // Lista vazia deve falhar fechado.
        let empty_err = prod_resolver
            .validate_addrs(Vec::new())
            .expect_err("resolução DNS vazia deve falhar fechado");
        assert!(matches!(empty_err, CustodyError::Revocation(_)));

        // IPs de metadata, privados RFC1918, loopback, IPv4-mapped e AWS EC2 IPv6 metadata
        // devem ser bloqueados em produção.
        let blocked_prod_ips = [
            "169.254.169.254:80",
            "10.0.0.1:443",
            "127.0.0.1:8080",
            "[::1]:8080",
            "[::ffff:169.254.169.254]:80",
            "[fd00:ec2::254]:80",
        ];
        for raw in blocked_prod_ips {
            let addr: SocketAddr = raw.parse().unwrap();
            let err = prod_resolver
                .validate_addrs(vec![addr])
                .expect_err(&format!(
                    "DNS resolvendo para {raw} deve ser bloqueado em produção"
                ));
            assert!(
                matches!(err, CustodyError::Revocation(_)),
                "esperado CustodyError::Revocation para {raw}, obtido: {err:?}"
            );
        }

        // Resposta mista (público + privado/metadata) deve falhar fechado na lista inteira.
        let public_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let metadata_addr: SocketAddr = "169.254.169.254:80".parse().unwrap();
        assert!(prod_resolver
            .validate_addrs(vec![public_addr, metadata_addr])
            .is_err());

        // IP público roteável deve ser aceito em produção.
        let accepted = prod_resolver
            .validate_addrs(vec![public_addr])
            .expect("IP público roteável deve ser permitido");
        assert_eq!(accepted, vec![public_addr]);

        // Com allow_loopback_for_tests == true, apenas loopback passa a ser permitido;
        // metadata e IPs privados continuam bloqueados.
        let flag = Arc::new(AtomicBool::new(false));
        let shared_resolver = RevocationEgressResolver::from_shared_flag(Arc::clone(&flag));
        let loopback_v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let loopback_v6: SocketAddr = "[::1]:8080".parse().unwrap();
        assert!(shared_resolver.validate_addrs(vec![loopback_v4]).is_err());

        flag.store(true, Ordering::Release);
        assert!(shared_resolver.allow_loopback_for_tests());
        assert_eq!(
            shared_resolver
                .validate_addrs(vec![loopback_v4, loopback_v6])
                .expect("loopback deve ser permitido quando allow_loopback_for_tests == true"),
            vec![loopback_v4, loopback_v6]
        );

        for raw in [
            "169.254.169.254:80",
            "10.0.0.1:443",
            "[::ffff:169.254.169.254]:80",
            "[fd00:ec2::254]:80",
        ] {
            let addr: SocketAddr = raw.parse().unwrap();
            assert!(
                shared_resolver.validate_addrs(vec![addr]).is_err(),
                "{raw} deve permanecer bloqueado mesmo com allow_loopback_for_tests == true"
            );
        }
    }

    #[tokio::test]
    async fn http_revocation_fetcher_rejects_loopback_dns_when_tests_flag_disabled() {
        let root_seed = [0x91u8; 32];
        let leaf_seed = [0x92u8; 32];
        let not_before = 1_760_000_000u64;
        let not_after = 1_800_000_000u64;
        let gen_time = 1_770_000_000u64;

        let (root_cert_der, _) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed, &leaf_seed, not_before, not_after, None,
        )
        .unwrap();
        let valid_crl = build_p256_crl_der(
            &root_cert_der,
            &root_seed,
            gen_time - 60,
            gen_time + 86_400,
            &[],
        )
        .unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let crl_srv = valid_crl.clone();
        let router = Router::new().route(
            "/test.crl",
            get(move || {
                let counter = Arc::clone(&hits_srv);
                let bytes = crl_srv.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let localhost_url = format!("http://localhost:{}/test.crl", addr.port());
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            Some(&localhost_url),
        )
        .unwrap();
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0x97u8; 32],
            107,
            gen_time,
            &leaf_seed,
            &[leaf_cert_der, root_cert_der],
        )
        .unwrap();

        // 1. Em produção (allow_loopback_for_tests == false), o próprio reqwest::Client
        //    deve bloquear a resolução DNS de `localhost` e de hosts de metadata.
        let prod_fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
            .unwrap()
            .with_allowed_revocation_hosts(["localhost"]);

        let direct_loopback_err = prod_fetcher
            .client
            .get(&localhost_url)
            .send()
            .await
            .expect_err("dns_resolver deve rejeitar resolução DNS de localhost em produção");
        assert!(
            direct_loopback_err.is_connect() || direct_loopback_err.is_request(),
            "erro inesperado ao bloquear DNS loopback: {direct_loopback_err:?}"
        );

        let metadata_err = prod_fetcher
            .client
            .get("http://metadata.google.internal/latest/meta-data/")
            .send()
            .await
            .expect_err("dns_resolver deve rejeitar host de metadata em produção");
        assert!(
            metadata_err.is_connect() || metadata_err.is_request(),
            "erro inesperado ao bloquear host de metadata: {metadata_err:?}"
        );

        let fetch_err = prod_fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("fetch_for_cms_token deve rejeitar CDP localhost em produção");
        assert!(matches!(fetch_err, CustodyError::Revocation(_)));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nenhuma requisição HTTP pode atingir loopback quando allow_loopback_for_tests == false"
        );

        // 2. Habilitar with_allow_loopback_for_tests(true) no fetcher já construído deve
        //    refletir imediatamente no reqwest::Client via Arc<AtomicBool> compartilhado.
        let test_fetcher = prod_fetcher.with_allow_loopback_for_tests(true);
        let direct_resp =
            test_fetcher.client.get(&localhost_url).send().await.expect(
                "dns_resolver deve refletir with_allow_loopback_for_tests(true) imediatamente",
            );
        assert!(direct_resp.status().is_success());

        let collateral = test_fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect("fetch_for_cms_token deve funcionar em localhost com flag de teste habilitada");
        assert_eq!(collateral.crls_der_b64, vec![STANDARD.encode(&valid_crl)]);
        assert_eq!(collateral.source_urls, vec![localhost_url]);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        server_handle.abort();
    }
}
