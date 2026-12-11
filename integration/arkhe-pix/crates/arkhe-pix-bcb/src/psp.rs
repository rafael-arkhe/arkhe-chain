//! PSP transport abstraction and BCB Pix API v2.10.0 `POST /cob` contract.
//!
//! All PSP channel calls require an authorized `Purpose::CertpicChannel`
//! credential in `Environment::Pix`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// BCB Pix API v2.10.0 `calendario` object in `POST /cob` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobCalendario {
    pub expiracao: u32,
}

/// Optional debtor identification (`cpf` or `cnpj`, mutually exclusive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobDevedor {
    pub nome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnpj: Option<String>,
}

/// Monetary value formatted as decimal string with two fractional digits (e.g. `"125.00"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobValor {
    pub original: String,
}

impl CobValor {
    pub fn from_cents(amount_cents: u64) -> Self {
        Self {
            original: format!("{}.{:02}", amount_cents / 100, amount_cents % 100),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let Some((reais, centavos)) = self.original.split_once('.') else {
            return Err("valor.original must have two decimal places".into());
        };
        if reais.is_empty()
            || centavos.len() != 2
            || !reais.bytes().all(|b| b.is_ascii_digit())
            || !centavos.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("valor.original must match ^\\d+\\.\\d{2}$".into());
        }
        let reais_num: u64 = reais
            .parse()
            .map_err(|_| "valor.original reais overflow".to_string())?;
        let centavos_num: u64 = centavos
            .parse()
            .map_err(|_| "valor.original centavos overflow".to_string())?;
        if reais_num == 0 && centavos_num == 0 {
            return Err("valor.original must be greater than 0.00".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobInfoAdicional {
    pub nome: String,
    pub valor: String,
}

/// BCB Pix API v2.10.0 `POST /cob` immediate charge creation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobRequest {
    pub calendario: CobCalendario,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devedor: Option<CobDevedor>,
    pub valor: CobValor,
    pub chave: String,
    #[serde(rename = "solicitacaoPagador", skip_serializing_if = "Option::is_none")]
    pub solicitacao_pagador: Option<String>,
    #[serde(
        rename = "infoAdicionais",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub info_adicionais: Vec<CobInfoAdicional>,
}

impl CobRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.calendario.expiracao == 0 {
            return Err("calendario.expiracao must be greater than zero".into());
        }
        self.valor.validate()?;
        if self.chave.trim().is_empty() || self.chave.len() > 77 {
            return Err("chave must be non-empty and at most 77 characters".into());
        }
        if let Some(msg) = &self.solicitacao_pagador {
            if msg.len() > 140 {
                return Err("solicitacaoPagador must be at most 140 characters".into());
            }
        }
        if let Some(devedor) = &self.devedor {
            if devedor.nome.trim().is_empty() {
                return Err("devedor.nome must not be empty".into());
            }
            match (&devedor.cpf, &devedor.cnpj) {
                (Some(cpf), None) => {
                    if cpf.len() != 11 || !cpf.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("devedor.cpf must be 11 ASCII digits".into());
                    }
                }
                (None, Some(cnpj)) => {
                    if cnpj.len() != 14 || !cnpj.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("devedor.cnpj must be 14 ASCII digits".into());
                    }
                }
                _ => {
                    return Err("devedor must specify exactly one of cpf or cnpj".into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CobStatus {
    #[serde(rename = "ATIVA")]
    Ativa,
    #[serde(rename = "CONCLUIDA")]
    Concluida,
    #[serde(rename = "REMOVIDA_PELO_USUARIO_RECEBEDOR")]
    RemovidaPeloUsuarioRecebedor,
    #[serde(rename = "REMOVIDA_PELO_PSP")]
    RemovidaPeloPsp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobResponseCalendario {
    pub criacao: String,
    pub expiracao: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobLoc {
    pub id: u64,
    pub location: String,
    #[serde(rename = "tipoCob")]
    pub tipo_cob: String,
}

/// BCB Pix API v2.10.0 `POST /cob` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobResponse {
    pub calendario: CobResponseCalendario,
    pub txid: String,
    pub revisao: u32,
    #[serde(default)]
    pub loc: Option<CobLoc>,
    #[serde(default)]
    pub location: Option<String>,
    pub status: CobStatus,
    pub valor: CobValor,
    pub chave: String,
    #[serde(rename = "pixCopiaECola", default)]
    pub pix_copia_e_cola: Option<String>,
}

impl CobResponse {
    pub fn validate(&self) -> Result<(), String> {
        if !(26..=35).contains(&self.txid.len())
            || !self.txid.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("txid must be 26..=35 ASCII alphanumeric characters".into());
        }
        if self.calendario.criacao.trim().is_empty() {
            return Err("calendario.criacao must not be empty".into());
        }
        self.valor.validate()?;
        if self.chave.trim().is_empty() {
            return Err("chave must not be empty".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PspHttpRequest {
    pub method: String,
    pub url: String,
    pub channel_certificate_sha256: [u8; 32],
    pub bearer_token: Option<String>,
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

            let mut response = match request.method.as_str() {
                "POST" => {
                    let mut req = self
                        .agent
                        .post(&request.url)
                        .header("Content-Type", "application/json")
                        .header("Accept", "application/json");
                    if let Some(token) = &request.bearer_token {
                        req = req.header("Authorization", &format!("Bearer {token}"));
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
