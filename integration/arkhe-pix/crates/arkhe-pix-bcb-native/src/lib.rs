//! Native ICP-Brasil X.509 validator, HSM/KMS message signer (`CERTPIA`),
//! and mTLS PSP adapter (`CERTPIC`) for operator-managed Pix gateways and trust brokers.
//!
//! Application nodes that must remain key-free should depend only on `arkhe-pix-bcb`.
//! Per `ADR-001-receipt-not-settlement.md`, synthetic Ed25519 receipts produced by
//! `arkhe-pix-receipt` remain strictly distinct from PSP settlement proofs.

use std::sync::{Arc, RwLock};
use thiserror::Error;

pub mod certificates;
pub mod psp;
pub mod signer;
#[cfg(feature = "x509")]
pub mod x509;

pub use arkhe_pix_bcb::cob::{
    CobCalendario, CobCalendarioResponse, CobDevedor, CobInfoAdicional, CobRequest, CobResponse,
    CobStatus, CobValor,
};
pub use psp::{OAuth2TokenConfig, OAuth2TokenResponse, PixDevolucao, PixSettlementResponse};

#[derive(Debug, Error)]
pub enum NativeBcbError {
    #[error(transparent)]
    Certificate(#[from] certificates::NativeCertificateError),
    #[error(transparent)]
    Signer(#[from] signer::SignerError),
    #[error(transparent)]
    Transport(#[from] psp::TransportError),
    #[error("invalid PSP request: {0}")]
    InvalidRequest(String),
    #[error("invalid PSP response: {0}")]
    InvalidResponse(String),
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("psp credentials missing")]
    NoCredentials,
}

/// OAuth2 client-credentials configuration for acquiring and refreshing PSP bearer tokens
/// over the mutually authenticated `CERTPIC` mTLS channel.
#[derive(Debug, Clone)]
pub struct OAuth2Config {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scope: Option<String>,
    /// Seconds before token expiry to proactively refresh the cached token.
    pub refresh_margin_secs: u64,
}

#[derive(Debug, Clone)]
struct CachedBearerToken {
    token: String,
    expires_at: Option<u64>,
}

/// Operator-managed native BCB Pix client combining HSM/KMS message signing
/// (`Purpose::CertpiaMessage`) and mTLS PSP transport (`Purpose::CertpicChannel`).
pub struct NativeBcbClient {
    pub base_url: String,
    signer: Option<Arc<dyn signer::MessageSigner>>,
    transport: Option<Arc<dyn psp::PspTransport>>,
    bearer_token: RwLock<Option<CachedBearerToken>>,
    oauth2: Option<OAuth2Config>,
}

impl NativeBcbClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            signer: None,
            transport: None,
            bearer_token: RwLock::new(None),
            oauth2: None,
        }
    }

    pub fn with_signer(mut self, signer: Arc<dyn signer::MessageSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn with_transport(mut self, transport: Arc<dyn psp::PspTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    pub fn with_bearer_token(self, token: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.bearer_token.write() {
            *guard = Some(CachedBearerToken {
                token: token.into(),
                expires_at: None,
            });
        }
        self
    }

    pub fn with_oauth2(mut self, config: OAuth2Config) -> Self {
        self.oauth2 = Some(config);
        self
    }

    fn resolve_bearer_token(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
    ) -> Result<Option<String>, NativeBcbError> {
        if self.oauth2.is_some() {
            let token =
                self.acquire_oauth_token(registry, channel_fingerprint, environment, now)?;
            return Ok(Some(token));
        }
        let guard = self
            .bearer_token
            .read()
            .map_err(|_| NativeBcbError::InvalidRequest("bearer token lock poisoned".into()))?;
        match guard.as_ref() {
            None => Ok(None),
            Some(cached) => {
                if let Some(expires_at) = cached.expires_at {
                    if now >= expires_at {
                        return Err(NativeBcbError::NoCredentials);
                    }
                }
                Ok(Some(cached.token.clone()))
            }
        }
    }

    /// Acquires an OAuth2 `client_credentials` bearer token over the mTLS `CERTPIC` channel
    /// and caches it inside this client with its `expires_in` expiry window.
    pub fn authenticate_oauth2(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        config: &OAuth2TokenConfig,
    ) -> Result<OAuth2TokenResponse, NativeBcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;
        if config.client_id.trim().is_empty() || config.client_secret.trim().is_empty() {
            return Err(NativeBcbError::InvalidRequest(
                "OAuth2 client_id and client_secret must not be empty".into(),
            ));
        }

        let basic = encode_basic_auth(&format!("{}:{}", config.client_id, config.client_secret));
        let mut form = String::from("grant_type=client_credentials");
        if let Some(scope) = &config.scope {
            let trimmed = scope.trim();
            if !trimmed.is_empty() {
                form.push_str("&scope=");
                form.push_str(&percent_encode_form_component(trimmed));
            }
        }

        let http_request = psp::PspHttpRequest {
            method: "POST".to_string(),
            url: config.token_url.clone(),
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token: None,
            content_type: Some("application/x-www-form-urlencoded".to_string()),
            extra_headers: vec![("Authorization".to_string(), format!("Basic {basic}"))],
            body: form.into_bytes(),
        };

        let response = transport.send(&http_request)?;
        if !(200..300).contains(&response.status) {
            return Err(NativeBcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: OAuth2TokenResponse =
            serde_json::from_slice(&response.body).map_err(|err| {
                NativeBcbError::InvalidResponse(format!("parse OAuth2 token response: {err}"))
            })?;
        parsed.validate().map_err(NativeBcbError::InvalidResponse)?;

        let expires_at = now.saturating_add(parsed.expires_in);
        if let Ok(mut guard) = self.bearer_token.write() {
            *guard = Some(CachedBearerToken {
                token: parsed.access_token.clone(),
                expires_at: Some(expires_at),
            });
        }
        Ok(parsed)
    }

    /// Enforces `Purpose::CertpiaMessage` and `Environment::Pix` authorization
    /// before allowing message signing. Fails closed if no [`signer::MessageSigner`]
    /// is configured.
    pub fn prepare_message_signing(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
    ) -> Result<(), NativeBcbError> {
        registry.authorize(
            fingerprint,
            certificates::Purpose::CertpiaMessage,
            environment,
            now,
        )?;
        if self.signer.is_none() {
            return Err(NativeBcbError::NotImplemented(
                "no MessageSigner configured for Pix message signing",
            ));
        }
        Ok(())
    }

    /// Authorizes a `CERTPIA` credential in `Environment::Pix` and signs `payload`
    /// through the configured HSM or KMS [`signer::MessageSigner`].
    pub fn sign_message(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        payload: &[u8],
    ) -> Result<signer::SignedMessage, NativeBcbError> {
        self.prepare_message_signing(registry, fingerprint, environment, now)?;
        let signer = self.signer.as_ref().ok_or(NativeBcbError::NoCredentials)?;
        let signature = signer.sign(fingerprint, payload)?;
        Ok(signer::SignedMessage {
            certificate_sha256: *fingerprint,
            algorithm: signer.algorithm(),
            signature,
        })
    }

    /// Acquires or returns a valid cached OAuth2 bearer token using the configured
    /// `OAuth2Config` over the `CERTPIC` mTLS channel.
    pub fn acquire_oauth_token(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
    ) -> Result<String, NativeBcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        let oauth2 = self.oauth2.as_ref().ok_or(NativeBcbError::NoCredentials)?;
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;

        if let Ok(guard) = self.bearer_token.read() {
            if let Some(cached) = guard.as_ref() {
                if let Some(expires_at) = cached.expires_at {
                    if now.saturating_add(oauth2.refresh_margin_secs) < expires_at {
                        return Ok(cached.token.clone());
                    }
                }
            }
        }

        let mut form = String::from("grant_type=client_credentials");
        if let Some(scope) = &oauth2.scope {
            if !scope.trim().is_empty() {
                form.push_str("&scope=");
                form.push_str(&percent_encode_form_component(scope));
            }
        }

        let mut extra_headers = Vec::new();
        if !oauth2.client_id.is_empty() {
            let credentials = format!("{}:{}", oauth2.client_id, oauth2.client_secret);
            let encoded = encode_basic_auth(&credentials);
            extra_headers.push(("Authorization".to_string(), format!("Basic {encoded}")));
        }

        let http_request = psp::PspHttpRequest {
            method: "POST".to_string(),
            url: oauth2.token_url.clone(),
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token: None,
            content_type: Some("application/x-www-form-urlencoded".to_string()),
            extra_headers,
            body: form.into_bytes(),
        };

        let response = transport.send(&http_request)?;
        if !(200..300).contains(&response.status) {
            return Err(NativeBcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: OAuth2TokenResponse =
            serde_json::from_slice(&response.body).map_err(|err| {
                NativeBcbError::InvalidResponse(format!("parse OAuth2 token response: {err}"))
            })?;
        parsed.validate().map_err(NativeBcbError::InvalidResponse)?;

        let expires_at = now.saturating_add(parsed.expires_in);
        if let Ok(mut guard) = self.bearer_token.write() {
            *guard = Some(CachedBearerToken {
                token: parsed.access_token.clone(),
                expires_at: Some(expires_at),
            });
        }
        Ok(parsed.access_token)
    }

    /// Authorizes a `CERTPIC` mTLS channel credential in `Environment::Pix`,
    /// validates the BCB Pix API v2.10.0 `POST /cob` request, sends it through
    /// the configured [`psp::PspTransport`], and validates the parsed response.
    pub fn create_cob(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        request: &CobRequest,
    ) -> Result<CobResponse, NativeBcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;
        request
            .validate()
            .map_err(|err| NativeBcbError::InvalidRequest(err.to_string()))?;

        let bearer_token =
            self.resolve_bearer_token(registry, channel_fingerprint, environment, now)?;
        let body = serde_json::to_vec(request).map_err(|err| {
            NativeBcbError::InvalidRequest(format!("serialize CobRequest: {err}"))
        })?;
        let url = format!("{}/cob", self.base_url.trim_end_matches('/'));
        let http_request = psp::PspHttpRequest {
            method: "POST".to_string(),
            url,
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token,
            content_type: Some("application/json".to_string()),
            extra_headers: Vec::new(),
            body,
        };

        let response = transport.send(&http_request)?;
        if !(200..300).contains(&response.status) {
            return Err(NativeBcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: CobResponse = serde_json::from_slice(&response.body).map_err(|err| {
            NativeBcbError::InvalidResponse(format!("parse BCB Pix POST /cob response: {err}"))
        })?;
        parsed
            .validate()
            .map_err(|err| NativeBcbError::InvalidResponse(err.to_string()))?;
        Ok(parsed)
    }

    /// Creates an immediate Pix charge with a caller-specified `txid` via
    /// BCB Pix API v2.10.0 `PUT /cob/{txid}`.
    pub fn create_cob_with_txid(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        txid: &str,
        request: &CobRequest,
    ) -> Result<CobResponse, NativeBcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        psp::validate_txid(txid).map_err(NativeBcbError::InvalidRequest)?;
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;
        request
            .validate()
            .map_err(|err| NativeBcbError::InvalidRequest(err.to_string()))?;

        let bearer_token =
            self.resolve_bearer_token(registry, channel_fingerprint, environment, now)?;
        let body = serde_json::to_vec(request).map_err(|err| {
            NativeBcbError::InvalidRequest(format!("serialize CobRequest: {err}"))
        })?;
        let url = format!("{}/cob/{txid}", self.base_url.trim_end_matches('/'));
        let http_request = psp::PspHttpRequest {
            method: "PUT".to_string(),
            url,
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token,
            content_type: Some("application/json".to_string()),
            extra_headers: Vec::new(),
            body,
        };

        let response = transport.send(&http_request)?;
        if !(200..300).contains(&response.status) {
            return Err(NativeBcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: CobResponse = serde_json::from_slice(&response.body).map_err(|err| {
            NativeBcbError::InvalidResponse(format!(
                "parse BCB Pix PUT /cob/{txid} response: {err}"
            ))
        })?;
        parsed
            .validate()
            .map_err(|err| NativeBcbError::InvalidResponse(err.to_string()))?;
        if parsed.txid != txid {
            return Err(NativeBcbError::InvalidResponse(format!(
                "response txid {} does not match requested {txid}",
                parsed.txid
            )));
        }
        Ok(parsed)
    }

    /// Queries an immediate Pix charge by `txid` via BCB Pix API v2.10.0 `GET /cob/{txid}`.
    pub fn get_cob(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        txid: &str,
    ) -> Result<CobResponse, NativeBcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        psp::validate_txid(txid).map_err(NativeBcbError::InvalidRequest)?;
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;

        let bearer_token =
            self.resolve_bearer_token(registry, channel_fingerprint, environment, now)?;
        let url = format!("{}/cob/{txid}", self.base_url.trim_end_matches('/'));
        let http_request = psp::PspHttpRequest {
            method: "GET".to_string(),
            url,
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token,
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::new(),
        };

        let response = transport.send(&http_request)?;
        if !(200..300).contains(&response.status) {
            return Err(NativeBcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: CobResponse = serde_json::from_slice(&response.body).map_err(|err| {
            NativeBcbError::InvalidResponse(format!(
                "parse BCB Pix GET /cob/{txid} response: {err}"
            ))
        })?;
        parsed
            .validate()
            .map_err(|err| NativeBcbError::InvalidResponse(err.to_string()))?;
        if parsed.txid != txid {
            return Err(NativeBcbError::InvalidResponse(format!(
                "response txid {} does not match requested {txid}",
                parsed.txid
            )));
        }
        Ok(parsed)
    }

    /// Queries a settled Pix transaction by `e2eid` via BCB Pix API v2.10.0 `GET /pix/{e2eid}`.
    pub fn get_pix(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        e2eid: &str,
    ) -> Result<PixSettlementResponse, NativeBcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        psp::validate_e2eid(e2eid).map_err(NativeBcbError::InvalidRequest)?;
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;

        let bearer_token =
            self.resolve_bearer_token(registry, channel_fingerprint, environment, now)?;
        let url = format!("{}/pix/{e2eid}", self.base_url.trim_end_matches('/'));
        let http_request = psp::PspHttpRequest {
            method: "GET".to_string(),
            url,
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token,
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::new(),
        };

        let response = transport.send(&http_request)?;
        if !(200..300).contains(&response.status) {
            return Err(NativeBcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: PixSettlementResponse =
            serde_json::from_slice(&response.body).map_err(|err| {
                NativeBcbError::InvalidResponse(format!(
                    "parse BCB Pix GET /pix/{e2eid} response: {err}"
                ))
            })?;
        parsed
            .validate(Some(e2eid))
            .map_err(NativeBcbError::InvalidResponse)?;
        Ok(parsed)
    }

    /// Alias for [`Self::create_cob_with_txid`] (`PUT /cob/{txid}`).
    pub fn put_cob(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        txid: &str,
        request: &CobRequest,
    ) -> Result<CobResponse, NativeBcbError> {
        self.create_cob_with_txid(
            registry,
            channel_fingerprint,
            environment,
            now,
            txid,
            request,
        )
    }

    /// Alias for [`Self::get_pix`] (`GET /pix/{e2eid}`).
    pub fn get_pix_settlement(
        &self,
        registry: &certificates::NativeCertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        e2eid: &str,
    ) -> Result<PixSettlementResponse, NativeBcbError> {
        self.get_pix(registry, channel_fingerprint, environment, now, e2eid)
    }
}

fn encode_basic_auth(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn percent_encode_form_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{other:02X}");
            }
        }
    }
    out
}
