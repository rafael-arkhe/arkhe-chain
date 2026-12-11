//! Local BCB Pix credential policy gate and delegated trust-broker / PSP gateway client.
//!
//! Application nodes running `arkhe-pix-bcb` verify signed trust-broker attestations
//! locally and enforce CERTPIC/CERTPIA segregation before delegating HSM message signing
//! and BCB Pix API v2.10.0 `POST /cob` calls to an operator-managed internal gateway.
//!
//! Per `ADR-001-receipt-not-settlement.md`, synthetic Ed25519 receipts produced by
//! `arkhe-pix-receipt` remain strictly distinct from PSP settlement proofs.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use thiserror::Error;

pub mod certificates;
pub mod gateway;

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
    #[error("invalid PSP request: {0}")]
    InvalidRequest(String),
    #[error("invalid PSP response: {0}")]
    InvalidResponse(String),
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("psp credentials missing")]
    NoCredentials,
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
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
