//! PSP transport abstraction and BCB Pix API v2.10.0 contracts
//! (`POST /oauth/token`, `POST /cob`, `PUT /cob/{txid}`, `GET /cob/{txid}`, `GET /pix/{e2eid}`).
//!
//! All PSP channel calls require an authorized `Purpose::CertpicChannel`
//! credential in `Environment::Pix`.

pub use arkhe_pix_bcb::cob::{
    CobCalendario, CobCalendarioResponse, CobDevedor, CobInfoAdicional, CobRequest, CobResponse,
    CobStatus, CobValor,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Configuration for BCB Pix OAuth2 `client_credentials` token acquisition over mTLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth2Config {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scope: Option<String>,
    pub refresh_margin_secs: u64,
}

/// OAuth2 bearer token response returned by the PSP authorization server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub token_type: String,
    pub expires_in: u64,
    #[serde(default)]
    pub scope: Option<String>,
}

impl OAuth2TokenResponse {
    pub fn validate(&self) -> Result<(), String> {
        if self.access_token.trim().is_empty() {
            return Err("OAuth2 access_token must not be empty".into());
        }
        if self.expires_in == 0 {
            return Err("OAuth2 expires_in must be greater than zero".into());
        }
        Ok(())
    }
}

/// BCB Pix API v2.10.0 refund entry (`devolucoes[]`) inside a `GET /pix/{e2eid}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixDevolucao {
    pub id: String,
    #[serde(rename = "rtrId")]
    pub rtr_id: String,
    pub valor: String,
    pub status: String,
}

/// BCB Pix API v2.10.0 settled Pix transaction response (`GET /pix/{e2eid}`).
///
/// Per `docs/adr/ADR-011-receipt-not-settlement.md`, this PSP API response represents
/// bank-reported settlement state and remains strictly distinct from synthetic
/// Ed25519 receipts produced by `arkhe-pix-receipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixSettlementResponse {
    #[serde(rename = "endToEndId")]
    pub end_to_end_id: String,
    #[serde(default)]
    pub txid: Option<String>,
    pub valor: String,
    pub horario: String,
    #[serde(default)]
    pub chave: Option<String>,
    #[serde(rename = "infoPagador", default)]
    pub info_pagador: Option<String>,
    #[serde(default)]
    pub devolucoes: Vec<PixDevolucao>,
}

impl PixSettlementResponse {
    pub fn validate(&self, expected_e2eid: Option<&str>) -> Result<(), String> {
        validate_e2eid(&self.end_to_end_id)?;
        if let Some(expected) = expected_e2eid {
            if self.end_to_end_id != expected {
                return Err(format!(
                    "response endToEndId {} does not match requested {}",
                    self.end_to_end_id, expected
                ));
            }
        }
        let valor = CobValor {
            original: self.valor.clone(),
        };
        valor.validate().map_err(|err| err.to_string())?;
        if self.horario.trim().is_empty() {
            return Err("Pix settlement horario must not be empty".into());
        }
        Ok(())
    }
}

/// Validates a BCB Pix `txid` (`26..=35` ASCII alphanumeric characters).
pub fn validate_txid(txid: &str) -> Result<(), String> {
    if !(26..=35).contains(&txid.len()) || !txid.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("txid must be 26..=35 ASCII alphanumeric characters".into());
    }
    Ok(())
}

/// Validates a BCB Pix `endToEndId` (32 ASCII alphanumeric characters starting with `'E'`).
pub fn validate_e2eid(e2eid: &str) -> Result<(), String> {
    if e2eid.len() != 32
        || !e2eid.starts_with('E')
        || !e2eid.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err("endToEndId must be 32 ASCII alphanumeric characters starting with 'E'".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PspHttpRequest {
    pub method: String,
    pub url: String,
    pub channel_certificate_sha256: [u8; 32],
    pub bearer_token: Option<String>,
    pub content_type: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PspHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TransportError {
    #[error("invalid mTLS configuration: {0}")]
    InvalidConfig(String),
    #[error("insecure URL rejected: PSP transport requires https://")]
    InsecureUrl,
    #[error("egress URL blocked by anti-SSRF policy: {0}")]
    BlockedEgressUrl(String),
    #[error("channel certificate fingerprint does not match configured mTLS client credential")]
    ChannelCredentialMismatch,
    #[error("PSP HTTP request failed or timed out: {0}")]
    RequestFailed(String),
    #[error("PSP returned HTTP error status {status}: {body}")]
    HttpStatus { status: u16, body: String },
}

/// Transport abstraction for authenticated `CERTPIC` mTLS calls to a BCB-compatible PSP.
pub trait PspTransport: Send + Sync {
    fn send(&self, request: &PspHttpRequest) -> Result<PspHttpResponse, TransportError>;
}

/// `rustls` mTLS HTTP client (`psp-http` feature) for BCB Pix API v2.10.0 endpoints.
#[cfg(feature = "psp-http")]
pub mod rustls_http {
    use super::{PspHttpRequest, PspHttpResponse, PspTransport, TransportError};
    use rustls::crypto::aws_lc_rs;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::sync::Arc;
    use std::time::Duration;
    use ureq::tls::{ClientCert, RootCerts, TlsConfig, TlsProvider};
    use ureq::Agent;

    const MAX_PSP_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

    #[derive(Debug, Clone)]
    pub struct RustlsPspTransportConfig {
        /// PEM-encoded client certificate chain (leaf CERTPIC first, followed by intermediates).
        pub client_cert_chain_pem: Vec<u8>,
        /// PEM-encoded private key matching the CERTPIC leaf certificate.
        pub client_private_key_pem: Vec<u8>,
        /// Expected SHA-256 fingerprint of the CERTPIC leaf certificate.
        pub channel_certificate_sha256: [u8; 32],
        /// PEM-encoded trusted server CA certificates (pinned PSP / ICP-Brasil roots).
        pub server_ca_certs_pem: Vec<u8>,
        /// Strict end-to-end timeout; requests fail closed if exceeded.
        pub timeout: Duration,
        /// Allows loopback targets (`127.0.0.0/8`, `::1`, `localhost`).
        /// Must remain `false` in production (fail-closed); enable only for local/loopback tests.
        pub allow_loopback: bool,
    }

    /// Alias for [`RustlsPspTransportConfig`].
    pub type PspTransportConfig = RustlsPspTransportConfig;

    pub struct RustlsPspTransport {
        agent: Agent,
        channel_certificate_sha256: [u8; 32],
        allow_loopback: bool,
    }

    impl RustlsPspTransport {
        pub fn new(config: RustlsPspTransportConfig) -> Result<Self, TransportError> {
            if config.timeout.is_zero() {
                return Err(TransportError::InvalidConfig(
                    "timeout must be non-zero".into(),
                ));
            }
            if config.channel_certificate_sha256 == [0; 32] {
                return Err(TransportError::InvalidConfig(
                    "channel_certificate_sha256 must not be all zeros".into(),
                ));
            }

            let client_certs: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut Cursor::new(&config.client_cert_chain_pem))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| {
                        TransportError::InvalidConfig(format!("parse client cert PEM: {err}"))
                    })?;
            if client_certs.is_empty() {
                return Err(TransportError::InvalidConfig(
                    "client_cert_chain_pem contains no certificates".into(),
                ));
            }

            // Pin the loaded leaf CERTPIC certificate SHA-256 against the expected fingerprint.
            let leaf_sha256: [u8; 32] = Sha256::digest(client_certs[0].as_ref()).into();
            if leaf_sha256 != config.channel_certificate_sha256 {
                return Err(TransportError::ChannelCredentialMismatch);
            }

            let private_key: PrivateKeyDer<'static> =
                rustls_pemfile::private_key(&mut Cursor::new(&config.client_private_key_pem))
                    .map_err(|err| {
                        TransportError::InvalidConfig(format!("parse client key PEM: {err}"))
                    })?
                    .ok_or_else(|| {
                        TransportError::InvalidConfig(
                            "client_private_key_pem contains no private key".into(),
                        )
                    })?;

            let server_roots: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut Cursor::new(&config.server_ca_certs_pem))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| {
                        TransportError::InvalidConfig(format!("parse server CA PEM: {err}"))
                    })?;
            if server_roots.is_empty() {
                return Err(TransportError::InvalidConfig(
                    "server_ca_certs_pem contains no CA certificates".into(),
                ));
            }

            let ureq_client_certs: Vec<ureq::tls::Certificate<'static>> = client_certs
                .into_iter()
                .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()).to_owned())
                .collect();
            let ureq_private_key = ureq::tls::PrivateKey::from_pem(&config.client_private_key_pem)
                .map_err(|err| {
                    TransportError::InvalidConfig(format!("parse client key for TLS: {err}"))
                })?;
            let _ = private_key;
            let ureq_roots: Vec<ureq::tls::Certificate<'static>> = server_roots
                .into_iter()
                .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()).to_owned())
                .collect();

            let crypto_provider = Arc::new(aws_lc_rs::default_provider());
            let tls = TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(crypto_provider)
                .root_certs(RootCerts::new_with_certs(&ureq_roots))
                .client_cert(Some(ClientCert::new_with_certs(
                    &ureq_client_certs,
                    ureq_private_key,
                )))
                .build();

            let agent_config = Agent::config_builder()
                .tls_config(tls)
                .timeout_global(Some(config.timeout))
                .max_redirects(0)
                .max_redirects_will_error(true)
                .http_status_as_error(false)
                .proxy(None)
                .build();

            Ok(Self {
                agent: arkhe_core::egress::build_hardened_ureq_agent(
                    agent_config,
                    config.allow_loopback,
                ),
                channel_certificate_sha256: config.channel_certificate_sha256,
                allow_loopback: config.allow_loopback,
            })
        }

        /// Returns whether loopback targets are permitted by this transport.
        pub const fn allow_loopback(&self) -> bool {
            self.allow_loopback
        }
    }

    impl PspTransport for RustlsPspTransport {
        fn send(&self, request: &PspHttpRequest) -> Result<PspHttpResponse, TransportError> {
            let validated_uri =
                arkhe_core::egress::validate_ureq_endpoint(&request.url, self.allow_loopback)
                    .map_err(|err| match err {
                        arkhe_core::egress::EgressError::CleartextNonLoopback(_) => {
                            TransportError::InsecureUrl
                        }
                        other => TransportError::BlockedEgressUrl(other.to_string()),
                    })?;
            if !validated_uri
                .scheme_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("https"))
            {
                return Err(TransportError::InsecureUrl);
            }
            if request.channel_certificate_sha256 != self.channel_certificate_sha256 {
                return Err(TransportError::ChannelCredentialMismatch);
            }

            let content_type = request
                .content_type
                .as_deref()
                .unwrap_or("application/json");

            let mut response = match request.method.as_str() {
                "GET" => {
                    let mut req = self
                        .agent
                        .get(&request.url)
                        .header("Accept", "application/json");
                    if let Some(token) = &request.bearer_token {
                        req = req.header("Authorization", &format!("Bearer {token}"));
                    }
                    for (name, value) in &request.extra_headers {
                        req = req.header(name.as_str(), value.as_str());
                    }
                    req.call()
                        .map_err(|err| TransportError::RequestFailed(err.to_string()))?
                }
                "POST" => {
                    let mut req = self
                        .agent
                        .post(&request.url)
                        .header("Content-Type", content_type)
                        .header("Accept", "application/json");
                    if let Some(token) = &request.bearer_token {
                        req = req.header("Authorization", &format!("Bearer {token}"));
                    }
                    for (name, value) in &request.extra_headers {
                        req = req.header(name.as_str(), value.as_str());
                    }
                    req.send(request.body.as_slice())
                        .map_err(|err| TransportError::RequestFailed(err.to_string()))?
                }
                "PUT" => {
                    let mut req = self
                        .agent
                        .put(&request.url)
                        .header("Content-Type", content_type)
                        .header("Accept", "application/json");
                    if let Some(token) = &request.bearer_token {
                        req = req.header("Authorization", &format!("Bearer {token}"));
                    }
                    for (name, value) in &request.extra_headers {
                        req = req.header(name.as_str(), value.as_str());
                    }
                    req.send(request.body.as_slice())
                        .map_err(|err| TransportError::RequestFailed(err.to_string()))?
                }
                "PATCH" => {
                    let mut req = self
                        .agent
                        .patch(&request.url)
                        .header("Content-Type", content_type)
                        .header("Accept", "application/json");
                    if let Some(token) = &request.bearer_token {
                        req = req.header("Authorization", &format!("Bearer {token}"));
                    }
                    for (name, value) in &request.extra_headers {
                        req = req.header(name.as_str(), value.as_str());
                    }
                    req.send(request.body.as_slice())
                        .map_err(|err| TransportError::RequestFailed(err.to_string()))?
                }
                other => {
                    return Err(TransportError::InvalidConfig(format!(
                        "unsupported HTTP method: {other}"
                    )));
                }
            };

            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                return Err(TransportError::BlockedEgressUrl(format!(
                    "HTTP {status} redirect rejected by fail-closed PSP transport"
                )));
            }
            let body = response
                .body_mut()
                .with_config()
                .limit(MAX_PSP_RESPONSE_BYTES)
                .read_to_vec()
                .map_err(|err| TransportError::RequestFailed(format!("read body: {err}")))?;

            Ok(PspHttpResponse { status, body })
        }
    }
}
