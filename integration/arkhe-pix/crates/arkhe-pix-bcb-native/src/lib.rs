//! Native ICP-Brasil X.509 validator, HSM/KMS message signer (`CERTPIA`),
//! and mTLS PSP adapter (`CERTPIC`) for operator-managed Pix gateways and trust brokers.
//!
//! Application nodes that must remain key-free should depend only on `arkhe-pix-bcb`.
//! Per `ADR-001-receipt-not-settlement.md`, synthetic Ed25519 receipts produced by
//! `arkhe-pix-receipt` remain strictly distinct from PSP settlement proofs.

use std::sync::Arc;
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

/// Operator-managed native BCB Pix client combining HSM/KMS message signing
/// (`Purpose::CertpiaMessage`) and mTLS PSP transport (`Purpose::CertpicChannel`).
pub struct NativeBcbClient {
    pub base_url: String,
    signer: Option<Arc<dyn signer::MessageSigner>>,
    transport: Option<Arc<dyn psp::PspTransport>>,
    bearer_token: Option<String>,
}

impl NativeBcbClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            signer: None,
            transport: None,
            bearer_token: None,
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

        let body = serde_json::to_vec(request).map_err(|err| {
            NativeBcbError::InvalidRequest(format!("serialize CobRequest: {err}"))
        })?;
        let url = format!("{}/cob", self.base_url.trim_end_matches('/'));
        let http_request = psp::PspHttpRequest {
            method: "POST".to_string(),
            url,
            channel_certificate_sha256: *channel_fingerprint,
            bearer_token: self.bearer_token.clone(),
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
}
