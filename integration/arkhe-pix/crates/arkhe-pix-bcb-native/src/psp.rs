//! PSP transport abstraction and BCB Pix API v2.10.0 `POST /cob` contract.
//!
//! All PSP channel calls require an authorized `Purpose::CertpicChannel`
//! credential in `Environment::Pix`.

pub use arkhe_pix_bcb::cob::{
    CobCalendario, CobCalendarioResponse, CobDevedor, CobInfoAdicional, CobRequest, CobResponse,
    CobStatus, CobValor,
};
use thiserror::Error;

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
    use rustls::crypto::ring;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::sync::Arc;
    use std::time::Duration;
    use ureq::tls::{ClientCert, RootCerts, TlsConfig, TlsProvider};
    use ureq::Agent;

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
    }

    pub struct RustlsPspTransport {
        agent: Agent,
        channel_certificate_sha256: [u8; 32],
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

            #[allow(deprecated)]
            let crypto_provider = Arc::new(ring::default_provider());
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
                .http_status_as_error(false)
                .build();

            Ok(Self {
                agent: Agent::new_with_config(agent_config),
                channel_certificate_sha256: config.channel_certificate_sha256,
            })
        }
    }

    impl PspTransport for RustlsPspTransport {
        fn send(&self, request: &PspHttpRequest) -> Result<PspHttpResponse, TransportError> {
            if !request.url.starts_with("https://") {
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
                        req = req.header(name, value);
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
                        req = req.header(name, value);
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
                        req = req.header(name, value);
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
                        req = req.header(name, value);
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
            let body = response
                .body_mut()
                .read_to_vec()
                .map_err(|err| TransportError::RequestFailed(format!("read body: {err}")))?;

            Ok(PspHttpResponse { status, body })
        }
    }
}
