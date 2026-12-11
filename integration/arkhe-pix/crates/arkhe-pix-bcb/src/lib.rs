//! BCB Pix credential policy gate, delegated trust-broker / PSP gateway client,
//! native X.509 ICP-Brasil validator (`x509` feature), HSM/KMS message signing
//! (`CERTPIA`), and direct mTLS PSP adapter (`CERTPIC`).
//!
//! Two deployment topologies are supported:
//! - [`BcbClient`]: verifies signed trust-broker attestations locally and delegates
//!   HSM signing and BCB Pix API v2.10.0 `POST /cob` calls to an operator-managed
//!   internal gateway over a mutually authenticated transport.
//! - [`DirectBcbClient`]: enforces local certificate policy (backed by either
//!   trust-broker attestations or native X.509 ICP-Brasil validation) and invokes
//!   a [`signer::MessageSigner`] (HSM/KMS) and [`psp::PspTransport`] (mTLS) directly.
//!
//! Per `ADR-001-receipt-not-settlement.md`, synthetic Ed25519 receipts produced by
//! `arkhe-pix-receipt` remain strictly distinct from PSP settlement proofs.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::sync::Arc;
use thiserror::Error;

pub mod certificates;
pub mod gateway;
pub mod psp;
pub mod signer;
#[cfg(feature = "x509")]
pub mod x509;

pub use gateway::{
    compute_request_digest, compute_response_digest, sign_gateway_response, verify_gateway_request,
    CobCalendario, CobCalendarioResponse, CobDevedor, CobInfoAdicional, CobRequest, CobResponse,
    CobStatus, CobValor, GatewayClientAuth, GatewayClientConfig, GatewayCobRequest,
    GatewayEndpoint, GatewayHttpClient, PixGatewayClient, SignMessageRequest,
    SignedMessageResponse, DEFAULT_CONNECT_TIMEOUT, DEFAULT_IO_TIMEOUT,
    DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_RESPONSE_BYTES, HEADER_CLIENT_KEY_ID,
    HEADER_GATEWAY_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};

#[derive(Debug, Error)]
pub enum BcbError {
    #[error(transparent)]
    Certificate(#[from] certificates::CertificateError),
    #[error(transparent)]
    Signer(#[from] signer::SignerError),
    #[error(transparent)]
    Transport(#[from] psp::TransportError),
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("psp credentials missing")]
    NoCredentials,
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    #[error("invalid PSP request: {0}")]
    InvalidPspRequest(String),
    #[error("invalid PSP response: {0}")]
    InvalidResponse(String),
    #[error("gateway request timed out")]
    GatewayTimeout,
    #[error("gateway transport error: {0}")]
    GatewayTransport(String),
    #[error("gateway mutual authentication failed: {0}")]
    GatewayAuthFailed(&'static str),
    #[error("gateway returned HTTP status {status}: {body}")]
    GatewayHttpStatus { status: u16, body: String },
    #[error("invalid gateway response: {0}")]
    InvalidGatewayResponse(String),
}

pub struct BcbClient<G: PixGatewayClient> {
    pub base_url: String,
    gateway: G,
}

impl<G: PixGatewayClient> BcbClient<G> {
    pub fn new(base_url: impl Into<String>, gateway: G) -> Self {
        Self {
            base_url: base_url.into(),
            gateway,
        }
    }

    pub fn gateway(&self) -> &G {
        &self.gateway
    }

    /// Authorizes `Purpose::CertpiaMessage` locally against the verified `CertificateRegistry`
    /// and delegates message signing to the operator-managed signing gateway using the
    /// verified certificate fingerprint.
    pub fn prepare_message_signing(
        &self,
        registry: &certificates::CertificateRegistry,
        fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        payload: &[u8],
    ) -> Result<SignedMessageResponse, BcbError> {
        registry.authorize(
            fingerprint,
            certificates::Purpose::CertpiaMessage,
            environment,
            now,
        )?;
        if payload.is_empty() {
            return Err(BcbError::InvalidRequest(
                "signing payload must not be empty",
            ));
        }
        let expected_fingerprint = hex::encode(fingerprint);
        let request = SignMessageRequest {
            certificate_sha256: expected_fingerprint.clone(),
            environment,
            payload_b64: URL_SAFE_NO_PAD.encode(payload),
        };
        let response = self.gateway.sign_message(&request)?;
        if response.certificate_sha256 != expected_fingerprint {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway signed with unexpected certificate fingerprint".into(),
            ));
        }
        if response.algorithm.is_empty() || response.signature_b64.is_empty() {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway returned empty algorithm or signature".into(),
            ));
        }
        Ok(response)
    }

    /// Authorizes `Purpose::CertpicChannel` locally against the verified `CertificateRegistry`,
    /// validates the BCB Pix API v2.10.0 `POST /cob` request, and submits it through the
    /// operator-managed mTLS PSP gateway.
    pub fn create_cob(
        &self,
        registry: &certificates::CertificateRegistry,
        fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        request: &CobRequest,
    ) -> Result<CobResponse, BcbError> {
        registry.authorize(
            fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        request.validate()?;
        let gateway_request = GatewayCobRequest {
            certificate_sha256: hex::encode(fingerprint),
            environment,
            cob: request.clone(),
        };
        let response = self.gateway.create_cob(&gateway_request)?;
        if response.txid.is_empty() {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway returned empty cob txid".into(),
            ));
        }
        if let Some(expected_txid) = &request.txid {
            if &response.txid != expected_txid {
                return Err(BcbError::InvalidGatewayResponse(
                    "gateway returned mismatched cob txid".into(),
                ));
            }
        }
        if response.chave != request.chave || response.valor.original != request.valor.original {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway returned mismatched cob chave or valor".into(),
            ));
        }
        Ok(response)
    }
}

/// Direct BCB Pix client invoking a local HSM/KMS [`signer::MessageSigner`] and
/// mTLS [`psp::PspTransport`] after enforcing [`certificates::CertificateRegistry`] policy.
pub struct DirectBcbClient {
    pub base_url: String,
    signer: Option<Arc<dyn signer::MessageSigner>>,
    transport: Option<Arc<dyn psp::PspTransport>>,
    bearer_token: Option<String>,
}

impl DirectBcbClient {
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
        registry: &certificates::CertificateRegistry,
        fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
    ) -> Result<(), BcbError> {
        registry.authorize(
            fingerprint,
            certificates::Purpose::CertpiaMessage,
            environment,
            now,
        )?;
        if self.signer.is_none() {
            return Err(BcbError::NotImplemented(
                "no MessageSigner configured for Pix message signing",
            ));
        }
        Ok(())
    }

    /// Authorizes a `CERTPIA` credential in `Environment::Pix` and signs `payload`
    /// through the configured HSM or KMS [`signer::MessageSigner`].
    pub fn sign_message(
        &self,
        registry: &certificates::CertificateRegistry,
        fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        payload: &[u8],
    ) -> Result<signer::SignedMessage, BcbError> {
        self.prepare_message_signing(registry, fingerprint, environment, now)?;
        let signer = self.signer.as_ref().ok_or(BcbError::NoCredentials)?;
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
        registry: &certificates::CertificateRegistry,
        channel_fingerprint: &[u8; 32],
        environment: certificates::Environment,
        now: u64,
        request: &psp::CobRequest,
    ) -> Result<psp::CobResponse, BcbError> {
        registry.authorize(
            channel_fingerprint,
            certificates::Purpose::CertpicChannel,
            environment,
            now,
        )?;
        let transport = self.transport.as_ref().ok_or(BcbError::NoCredentials)?;
        request.validate().map_err(BcbError::InvalidPspRequest)?;

        let body = serde_json::to_vec(request)
            .map_err(|err| BcbError::InvalidPspRequest(format!("serialize CobRequest: {err}")))?;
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
            return Err(BcbError::Transport(psp::TransportError::HttpStatus {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }));
        }

        let parsed: psp::CobResponse = serde_json::from_slice(&response.body).map_err(|err| {
            BcbError::InvalidResponse(format!("parse BCB Pix POST /cob response: {err}"))
        })?;
        parsed.validate().map_err(BcbError::InvalidResponse)?;
        Ok(parsed)
    }
}
