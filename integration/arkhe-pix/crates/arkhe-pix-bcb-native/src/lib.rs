//! Native ICP-Brasil X.509 validator, HSM/KMS message signer (`CERTPIA`),
//! and mTLS PSP adapter (`CERTPIC`) for operator-managed Pix gateways and trust brokers.
//!
//! Application nodes that must remain key-free should depend only on `arkhe-pix-bcb`.
//! Per `ADR-001-receipt-not-settlement.md`, synthetic Ed25519 receipts produced by
//! `arkhe-pix-receipt` remain strictly distinct from PSP settlement proofs.

use serde::Deserialize;
use std::sync::{Arc, Mutex};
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
pub use arkhe_pix_bcb::pix::{
    validate_e2eid, validate_txid, PixDevolucao, PixDevolucaoHorario, PixDevolucaoStatus,
    PixSettlementResponse,
};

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
struct CachedOAuthToken {
    access_token: String,
    expires_at: u64,
}

#[derive(Debug, Deserialize)]
struct OAuth2TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

/// Operator-managed native BCB Pix client combining HSM/KMS message signing
/// (`Purpose::CertpiaMessage`) and mTLS PSP transport (`Purpose::CertpicChannel`).
pub struct NativeBcbClient {
    pub base_url: String,
    signer: Option<Arc<dyn signer::MessageSigner>>,
    transport: Option<Arc<dyn psp::PspTransport>>,
    bearer_token: Option<String>,
    oauth2: Option<OAuth2Config>,
    cached_token: Mutex<Option<CachedOAuthToken>>,
}

impl NativeBcbClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            signer: None,
            transport: None,
            bearer_token: None,
            oauth2: None,
            cached_token: Mutex::new(None),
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

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    pub fn with_oauth2(mut self, config: OAuth2Config) -> Self {
        self.oauth2 = Some(config);
        self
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

        if let Ok(guard) = self.cached_token.lock() {
            if let Some(cached) = guard.as_ref() {
                if now.saturating_add(oauth2.refresh_margin_secs) < cached.expires_at {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let mut form = String::from("grant_type=client_credentials");
        if let Some(scope) = &oauth2.scope {
            if !scope.trim().is_empty() {
                form.push_str("&scope=");
                form.push_str(&percent_encode_form(scope));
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
        if parsed.access_token.trim().is_empty() {
            return Err(NativeBcbError::InvalidResponse(
                "OAuth2 response returned empty access_token".into(),
            ));
        }
        if parsed.expires_in == 0 {
            return Err(NativeBcbError::InvalidResponse(
                "OAuth2 response returned zero expires_in".into(),
            ));
        }

        let expires_at = now.saturating_add(parsed.expires_in);
        if let Ok(mut guard) = self.cached_token.lock() {
            *guard = Some(CachedOAuthToken {
                access_token: parsed.access_token.clone(),
                expires_at,
            });
        }
        Ok(parsed.access_token)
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
            Ok(Some(token))
        } else {
            Ok(self.bearer_token.clone())
        }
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

    /// Authorizes `CERTPIC`, validates `txid` and `CobRequest`, and sends `PUT /cob/{txid}`.
    pub fn put_cob(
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
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;
        validate_txid(txid).map_err(|err| NativeBcbError::InvalidRequest(err.to_string()))?;
        request
            .validate()
            .map_err(|err| NativeBcbError::InvalidRequest(err.to_string()))?;
        if let Some(req_txid) = &request.txid {
            if req_txid != txid {
                return Err(NativeBcbError::InvalidRequest(
                    "CobRequest txid does not match PUT /cob/{txid} path".into(),
                ));
            }
        }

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
                "parse BCB Pix PUT /cob/{{txid}} response: {err}"
            ))
        })?;
        parsed
            .validate()
            .map_err(|err| NativeBcbError::InvalidResponse(err.to_string()))?;
        if parsed.txid != txid {
            return Err(NativeBcbError::InvalidResponse(
                "PSP PUT /cob/{txid} returned mismatched txid".into(),
            ));
        }
        Ok(parsed)
    }

    /// Authorizes `CERTPIC`, validates `txid`, and queries `GET /cob/{txid}`.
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
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;
        validate_txid(txid).map_err(|err| NativeBcbError::InvalidRequest(err.to_string()))?;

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
                "parse BCB Pix GET /cob/{{txid}} response: {err}"
            ))
        })?;
        parsed
            .validate()
            .map_err(|err| NativeBcbError::InvalidResponse(err.to_string()))?;
        if parsed.txid != txid {
            return Err(NativeBcbError::InvalidResponse(
                "PSP GET /cob/{txid} returned mismatched txid".into(),
            ));
        }
        Ok(parsed)
    }

    /// Authorizes `CERTPIC`, validates `e2eid`, and queries `GET /pix/{e2eid}` to confirm
    /// bank settlement at the receiving PSP.
    pub fn get_pix_settlement(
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
        let transport = self
            .transport
            .as_ref()
            .ok_or(NativeBcbError::NoCredentials)?;
        validate_e2eid(e2eid).map_err(|err| NativeBcbError::InvalidRequest(err.to_string()))?;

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
                    "parse BCB Pix GET /pix/{{e2eid}} response: {err}"
                ))
            })?;
        parsed
            .validate()
            .map_err(|err| NativeBcbError::InvalidResponse(err.to_string()))?;
        if parsed.end_to_end_id != e2eid {
            return Err(NativeBcbError::InvalidResponse(
                "PSP GET /pix/{e2eid} returned mismatched endToEndId".into(),
            ));
        }
        Ok(parsed)
    }
}

fn percent_encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push_str(&format!("{other:02X}"));
            }
        }
    }
    out
}

fn encode_basic_auth(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
