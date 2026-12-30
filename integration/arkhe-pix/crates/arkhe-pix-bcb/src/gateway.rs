//! Operator-managed signing and PSP gateway boundary for `arkhe-pix-bcb`.
//!
//! Application nodes running `arkhe-pix-bcb` hold no CERTPIC or CERTPIA private keys
//! and require no PKCS#11 HSM dependencies. Instead, `BcbClient` enforces local
//! CERTPIC/CERTPIA segregation and delegates HSM signing and BCB Pix API v2.10.0
//! `POST /cob` calls to an internal gateway over a mutually authenticated, strictly
//! time-bounded HTTP/1.1 (Unix socket or TCP) transport.
//!
//! Per `docs/adr/ADR-011-receipt-not-settlement.md`, PSP charge responses (`CobResponse`) are
//! distinct from synthetic Ed25519 receipts (`arkhe-pix-receipt`) and do not by
//! themselves constitute final settlement proofs.

use crate::certificates::{Environment, Purpose, TrustAttestation, TrustBrokerKeySet};
use crate::pix::PixSettlementResponse;
use crate::BcbError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const REQUEST_AUTH_DOMAIN: &[u8] = b"arkhe-pix-bcb:gateway-req:v1\0";
const RESPONSE_AUTH_DOMAIN: &[u8] = b"arkhe-pix-bcb:gateway-resp:v1\0";

pub const HEADER_CLIENT_KEY_ID: &str = "X-Arkhe-Client-Key-Id";
pub const HEADER_GATEWAY_KEY_ID: &str = "X-Arkhe-Gateway-Key-Id";
pub const HEADER_TIMESTAMP: &str = "X-Arkhe-Timestamp";
pub const HEADER_NONCE: &str = "X-Arkhe-Nonce";
pub const HEADER_SIGNATURE: &str = "X-Arkhe-Signature";

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 60;
/// Tamanho máximo padrão do bloco de cabeçalhos HTTP/1.1 aceito pelo gateway.
pub const DEFAULT_MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Número máximo padrão de cabeçalhos HTTP/1.1 aceitos por mensagem.
pub const DEFAULT_MAX_HTTP_HEADERS: usize = 64;

/// Limites estruturais aplicados pela camada HTTP/1.1 estrita do gateway Pix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictHttpLimits {
    /// Limite máximo em bytes para a linha inicial e cabeçalhos HTTP/1.1.
    pub max_header_bytes: usize,
    /// Número máximo de cabeçalhos HTTP/1.1 permitidos na mensagem.
    pub max_headers: usize,
    /// Limite máximo em bytes para o corpo HTTP/1.1 declarado em `Content-Length`.
    pub max_body_bytes: usize,
}

impl StrictHttpLimits {
    /// Cria limites estritos com o teto padrão de cabeçalhos e o limite informado de corpo.
    pub const fn new(max_body_bytes: usize) -> Self {
        Self {
            max_header_bytes: DEFAULT_MAX_HTTP_HEADER_BYTES,
            max_headers: DEFAULT_MAX_HTTP_HEADERS,
            max_body_bytes,
        }
    }
}

/// Requisição HTTP/1.1 validada pela camada estrita do gateway Pix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Resposta HTTP/1.1 validada pela camada estrita do cliente de gateway Pix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictHttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Erros fail-closed emitidos pela camada HTTP/1.1 estrita.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StrictHttpError {
    #[error("unexpected EOF while reading HTTP/1.1 message")]
    UnexpectedEof,
    #[error("incomplete HTTP/1.1 headers")]
    IncompleteHeaders,
    #[error("HTTP/1.1 headers exceeded maximum size")]
    HeadersTooLarge,
    #[error("HTTP/1.1 message exceeded maximum header count")]
    TooManyHeaders,
    #[error("malformed HTTP/1.1 message: {0}")]
    MalformedHttp(String),
    #[error("unsupported HTTP version (expected HTTP/1.1)")]
    UnsupportedHttpVersion,
    #[error("duplicate HTTP/1.1 header: {0}")]
    DuplicateHeader(String),
    #[error("Transfer-Encoding is not supported")]
    UnsupportedTransferEncoding,
    #[error("missing Content-Length header")]
    MissingContentLength,
    #[error("invalid Content-Length header")]
    InvalidContentLength,
    #[error("HTTP/1.1 body exceeds maximum allowed size")]
    BodyTooLarge,
    #[error("HTTP/1.1 body length does not match Content-Length")]
    ContentLengthMismatch,
    #[error("unexpected trailing bytes after HTTP/1.1 body")]
    TrailingBytes,
    #[error("HTTP/1.1 I/O error: {0}")]
    Io(String),
}

/// Contrato da camada HTTP/1.1 estrita para leitura de requisições e respostas
/// sem alterar o protocolo wire Ed25519 definido neste módulo.
pub trait StrictHttpCodec {
    /// Lê e valida uma requisição HTTP/1.1 estrita a partir de `stream`.
    fn read_request<S: Read>(
        &self,
        stream: &mut S,
        limits: StrictHttpLimits,
    ) -> Result<StrictHttpRequest, StrictHttpError>;

    /// Analisa e valida uma resposta HTTP/1.1 estrita a partir de `raw`.
    fn parse_response(
        &self,
        raw: &[u8],
        limits: StrictHttpLimits,
    ) -> Result<StrictHttpResponse, StrictHttpError>;
}

/// Implementação estrita de [`StrictHttpCodec`] baseada em `httparse`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttparseStrictCodec;

/// Faz parsing JSON estrito F0.1 rejeitando chaves duplicadas em qualquer profundidade
/// via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`] antes de desserializar `T`.
pub fn parse_strict_json_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(bytes)
        .map_err(|err| err.to_string())?;
    serde_json::from_value(value).map_err(|err| err.to_string())
}

/// Request sent to the operator-managed signing gateway for CERTPIA HSM signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignMessageRequest {
    /// Lowercase hex SHA-256 fingerprint of the locally authorized CERTPIA certificate.
    pub certificate_sha256: String,
    /// Locally verified Pix environment.
    pub environment: Environment,
    /// Base64url-encoded (no pad) Pix message payload to be signed by the gateway HSM.
    pub payload_b64: String,
}

/// Signed artifact returned by the operator-managed signing gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMessageResponse {
    /// Lowercase hex SHA-256 fingerprint of the CERTPIA certificate used to sign.
    pub certificate_sha256: String,
    /// Signature algorithm reported by the gateway (e.g. `RS256`, `PS256`, `ES256`).
    pub algorithm: String,
    /// Base64url-encoded (no pad) signature or signed message artifact from the HSM.
    pub signature_b64: String,
    /// Unix timestamp (seconds) when the gateway produced the signature.
    pub signed_at: u64,
}

pub use crate::cob::{
    CobCalendario, CobCalendarioResponse, CobDevedor, CobInfoAdicional, CobRequest, CobResponse,
    CobStatus, CobValor,
};

/// Authenticated gateway request binding a validated `CobRequest` to a locally authorized
/// `Purpose::CertpicChannel` certificate fingerprint for PSP mTLS channel selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayCobRequest {
    pub certificate_sha256: String,
    pub environment: Environment,
    pub cob: CobRequest,
}

/// Authenticated gateway request for `PUT /cob/{txid}` with a caller-chosen `txid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPutCobRequest {
    pub certificate_sha256: String,
    pub environment: Environment,
    pub txid: String,
    pub cob: CobRequest,
}

/// Authenticated gateway request for `GET /cob/{txid}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayCobLookupRequest {
    pub certificate_sha256: String,
    pub environment: Environment,
    pub txid: String,
}

/// Authenticated gateway request for `GET /pix/{e2eid}` settlement verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySettlementRequest {
    pub certificate_sha256: String,
    pub environment: Environment,
    pub end_to_end_id: String,
}

/// Authenticated gateway request to fetch signed trust-broker attestations for registered
/// `CERTPIC` and `CERTPIA` credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayAttestationsRequest {
    pub environment: Environment,
}

/// Bundle of signed trust-broker attestations returned by the operator gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayAttestationsResponse {
    pub attestations: Vec<TrustAttestation>,
}

/// Authenticated gateway request to verify an ICP-Brasil e-CNPJ or scoped power-of-attorney
/// certificate chain and OCSP/CRL revocation status under `IcpBrasilPolicy::default()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayIcpBrasilVerifyRequest {
    /// Representation kind: `"ECnpj"` or `"PowerOfAttorney"`.
    pub kind: String,
    /// Leaf X.509 certificate in PEM format.
    pub certificate_pem: String,
    /// Optional intermediate CA certificates in PEM format.
    #[serde(default)]
    pub intermediate_pems: Vec<String>,
    /// Expected 14-character CNPJ bound to the organization.
    pub cnpj: String,
    /// Optional explicit BCB purpose (defaults to `Purpose::CertpiaMessage`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<Purpose>,
    /// Required 64-hex SHA-256 digest of the scoped power-of-attorney document when `kind == "PowerOfAttorney"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_document_sha256: Option<String>,
}

/// Verified ICP-Brasil chain and revocation proof returned by `/v1/icp-brasil/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayIcpBrasilVerifyResponse {
    pub verified: bool,
    pub kind: String,
    pub cnpj: String,
    pub certificate_sha256: String,
    pub public_key_sha256: String,
    pub chain_checked: bool,
    pub revocation_good_until: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub policy_oid_prefix: String,
}

/// Transport boundary between `BcbClient` and the operator-managed signing / PSP gateway.
pub trait PixGatewayClient {
    fn sign_message(&self, request: &SignMessageRequest)
        -> Result<SignedMessageResponse, BcbError>;

    fn create_cob(&self, request: &GatewayCobRequest) -> Result<CobResponse, BcbError>;

    fn put_cob(&self, _request: &GatewayPutCobRequest) -> Result<CobResponse, BcbError> {
        Err(BcbError::GatewayTransport(
            "gateway client does not implement put_cob".into(),
        ))
    }

    fn get_cob(&self, _request: &GatewayCobLookupRequest) -> Result<CobResponse, BcbError> {
        Err(BcbError::GatewayTransport(
            "gateway client does not implement get_cob".into(),
        ))
    }

    fn get_pix_settlement(
        &self,
        _request: &GatewaySettlementRequest,
    ) -> Result<PixSettlementResponse, BcbError> {
        Err(BcbError::GatewayTransport(
            "gateway client does not implement get_pix_settlement".into(),
        ))
    }

    fn get_attestations(
        &self,
        _request: &GatewayAttestationsRequest,
    ) -> Result<GatewayAttestationsResponse, BcbError> {
        Err(BcbError::GatewayTransport(
            "gateway client does not implement get_attestations".into(),
        ))
    }

    fn verify_icp_brasil(
        &self,
        _request: &GatewayIcpBrasilVerifyRequest,
    ) -> Result<GatewayIcpBrasilVerifyResponse, BcbError> {
        Err(BcbError::GatewayTransport(
            "gateway client does not implement verify_icp_brasil".into(),
        ))
    }
}

/// Internal gateway endpoint address (Unix domain socket or TCP socket).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    Tcp(SocketAddr),
}

/// Node-level Ed25519 identity used to mutually authenticate requests to the internal gateway.
/// This key is strictly for node-to-gateway authentication and is NOT a CERTPIC/CERTPIA key.
#[derive(Clone)]
pub struct GatewayClientAuth {
    client_key_id: String,
    signing_key: SigningKey,
}

impl GatewayClientAuth {
    pub fn new(
        client_key_id: impl Into<String>,
        signing_key: SigningKey,
    ) -> Result<Self, BcbError> {
        let client_key_id = client_key_id.into();
        if !is_safe_header_value(&client_key_id) {
            return Err(BcbError::InvalidRequest(
                "gateway client_key_id must be non-empty ASCII without control characters",
            ));
        }
        Ok(Self {
            client_key_id,
            signing_key,
        })
    }

    pub fn client_key_id(&self) -> &str {
        &self.client_key_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// Configuration for `GatewayHttpClient`.
#[derive(Clone)]
pub struct GatewayClientConfig {
    pub endpoint: GatewayEndpoint,
    pub host_header: String,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub max_response_bytes: usize,
    pub max_clock_skew_secs: u64,
    pub client_auth: GatewayClientAuth,
    pub gateway_keys: TrustBrokerKeySet,
}

/// Mutually authenticated, strictly time-bounded HTTP/1.1 client for the internal gateway.
pub struct GatewayHttpClient {
    config: GatewayClientConfig,
    nonce_counter: AtomicU64,
}

impl GatewayHttpClient {
    pub fn new(config: GatewayClientConfig) -> Result<Self, BcbError> {
        if !is_safe_header_value(&config.host_header) {
            return Err(BcbError::InvalidRequest(
                "gateway host_header must be non-empty ASCII without control characters",
            ));
        }
        if config.connect_timeout.is_zero() || config.io_timeout.is_zero() {
            return Err(BcbError::InvalidRequest(
                "gateway timeouts must be strictly greater than zero",
            ));
        }
        if config.max_response_bytes == 0 {
            return Err(BcbError::InvalidRequest(
                "gateway max_response_bytes must be greater than zero",
            ));
        }
        Ok(Self {
            config,
            nonce_counter: AtomicU64::new(1),
        })
    }

    fn current_unix_secs() -> Result<u64, BcbError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| BcbError::GatewayTransport("system clock before unix epoch".into()))
    }

    fn next_nonce(&self, timestamp: u64, body_digest: &[u8; 32]) -> String {
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&timestamp.to_be_bytes());
        hasher.update(&seq.to_be_bytes());
        hasher.update(body_digest);
        hex::encode(&hasher.finalize().as_bytes()[..16])
    }

    fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        payload: &Req,
    ) -> Result<Resp, BcbError> {
        let body = serde_jcs::to_vec(payload)
            .map_err(|_| BcbError::InvalidRequest("failed to serialize gateway request body"))?;
        let now = Self::current_unix_secs()?;
        let body_digest = *blake3::hash(&body).as_bytes();
        let nonce = self.next_nonce(now, &body_digest);
        let req_digest = compute_request_digest(
            "POST",
            path,
            self.config.client_auth.client_key_id(),
            now,
            &nonce,
            &body,
        );
        let sig = self.config.client_auth.signing_key.sign(&req_digest);
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

        let mut wire = Vec::with_capacity(256 + body.len());
        let header_block = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             {h_key}: {key_id}\r\n\
             {h_ts}: {now}\r\n\
             {h_nonce}: {nonce}\r\n\
             {h_sig}: {sig_b64}\r\n\
             \r\n",
            host = self.config.host_header,
            len = body.len(),
            h_key = HEADER_CLIENT_KEY_ID,
            key_id = self.config.client_auth.client_key_id(),
            h_ts = HEADER_TIMESTAMP,
            h_nonce = HEADER_NONCE,
            h_sig = HEADER_SIGNATURE,
        );
        wire.extend_from_slice(header_block.as_bytes());
        wire.extend_from_slice(&body);

        let raw_response = self.exchange(&wire)?;
        let parsed = HttparseStrictCodec
            .parse_response(
                &raw_response,
                StrictHttpLimits::new(self.config.max_response_bytes),
            )
            .map_err(|err| BcbError::InvalidGatewayResponse(err.to_string()))?;

        let verify_now = Self::current_unix_secs()?;
        verify_gateway_response(
            parsed.status,
            &parsed.headers,
            &parsed.body,
            &nonce,
            &self.config.gateway_keys,
            verify_now,
            self.config.max_clock_skew_secs,
        )?;

        if !(200..300).contains(&parsed.status) {
            return Err(BcbError::GatewayHttpStatus {
                status: parsed.status,
                body: String::from_utf8_lossy(&parsed.body).into_owned(),
            });
        }

        parse_strict_json_slice(&parsed.body).map_err(|err| {
            BcbError::InvalidGatewayResponse(format!("failed to parse gateway JSON body: {err}"))
        })
    }

    fn exchange(&self, request_bytes: &[u8]) -> Result<Vec<u8>, BcbError> {
        match &self.config.endpoint {
            #[cfg(unix)]
            GatewayEndpoint::UnixSocket(path) => {
                let mut stream = UnixStream::connect(path).map_err(map_io_error)?;
                stream
                    .set_write_timeout(Some(self.config.io_timeout))
                    .map_err(map_io_error)?;
                stream
                    .set_read_timeout(Some(self.config.io_timeout))
                    .map_err(map_io_error)?;
                write_and_read_bounded(&mut stream, request_bytes, self.config.max_response_bytes)
            }
            GatewayEndpoint::Tcp(addr) => {
                let mut stream = TcpStream::connect_timeout(addr, self.config.connect_timeout)
                    .map_err(map_io_error)?;
                stream
                    .set_write_timeout(Some(self.config.io_timeout))
                    .map_err(map_io_error)?;
                stream
                    .set_read_timeout(Some(self.config.io_timeout))
                    .map_err(map_io_error)?;
                write_and_read_bounded(&mut stream, request_bytes, self.config.max_response_bytes)
            }
        }
    }
}

impl PixGatewayClient for GatewayHttpClient {
    fn sign_message(
        &self,
        request: &SignMessageRequest,
    ) -> Result<SignedMessageResponse, BcbError> {
        self.post_json("/v1/sign", request)
    }

    fn create_cob(&self, request: &GatewayCobRequest) -> Result<CobResponse, BcbError> {
        self.post_json("/v1/cob", request)
    }

    fn put_cob(&self, request: &GatewayPutCobRequest) -> Result<CobResponse, BcbError> {
        self.post_json("/v1/cob/put", request)
    }

    fn get_cob(&self, request: &GatewayCobLookupRequest) -> Result<CobResponse, BcbError> {
        self.post_json("/v1/cob/get", request)
    }

    fn get_pix_settlement(
        &self,
        request: &GatewaySettlementRequest,
    ) -> Result<PixSettlementResponse, BcbError> {
        self.post_json("/v1/pix/settlement", request)
    }

    fn get_attestations(
        &self,
        request: &GatewayAttestationsRequest,
    ) -> Result<GatewayAttestationsResponse, BcbError> {
        self.post_json("/v1/attestations", request)
    }

    fn verify_icp_brasil(
        &self,
        request: &GatewayIcpBrasilVerifyRequest,
    ) -> Result<GatewayIcpBrasilVerifyResponse, BcbError> {
        self.post_json("/v1/icp-brasil/verify", request)
    }
}

/// Computes the domain-separated BLAKE3 digest signed by a client on outgoing gateway requests.
pub fn compute_request_digest(
    method: &str,
    path: &str,
    client_key_id: &str,
    timestamp: u64,
    nonce: &str,
    body: &[u8],
) -> [u8; 32] {
    let body_hash = hex::encode(blake3::hash(body).as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(REQUEST_AUTH_DOMAIN);
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    hasher.update(path.as_bytes());
    hasher.update(b"\0");
    hasher.update(client_key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(timestamp.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(body_hash.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes the domain-separated BLAKE3 digest signed by the gateway on HTTP responses.
pub fn compute_response_digest(
    status: u16,
    gateway_key_id: &str,
    timestamp: u64,
    nonce: &str,
    body: &[u8],
) -> [u8; 32] {
    let body_hash = hex::encode(blake3::hash(body).as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(RESPONSE_AUTH_DOMAIN);
    hasher.update(status.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(gateway_key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(timestamp.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(body_hash.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Verifies an incoming client request signature on the gateway side.
pub fn verify_gateway_request(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    client_keys: &TrustBrokerKeySet,
    now: u64,
    max_clock_skew_secs: u64,
) -> Result<String, BcbError> {
    let client_key_id = lookup_header(headers, HEADER_CLIENT_KEY_ID)?;
    let ts_str = lookup_header(headers, HEADER_TIMESTAMP)?;
    let nonce = lookup_header(headers, HEADER_NONCE)?;
    let sig_str = lookup_header(headers, HEADER_SIGNATURE)?;

    let timestamp: u64 = ts_str
        .parse()
        .map_err(|_| BcbError::GatewayAuthFailed("invalid request timestamp header"))?;
    if timestamp.abs_diff(now) > max_clock_skew_secs {
        return Err(BcbError::GatewayAuthFailed(
            "request timestamp outside allowed clock skew",
        ));
    }
    let verifying_key = client_keys
        .resolve(client_key_id, now)
        .map_err(|_| BcbError::GatewayAuthFailed("unknown or expired client key"))?;
    let sig = decode_canonical_signature(sig_str)?;
    let digest = compute_request_digest(method, path, client_key_id, timestamp, nonce, body);
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|_| BcbError::GatewayAuthFailed("invalid client request signature"))?;
    Ok(nonce.to_owned())
}

/// Signs a gateway HTTP response so `GatewayHttpClient` can mutually authenticate it.
pub fn sign_gateway_response(
    status: u16,
    gateway_key_id: &str,
    timestamp: u64,
    nonce: &str,
    body: &[u8],
    signing_key: &SigningKey,
) -> String {
    let digest = compute_response_digest(status, gateway_key_id, timestamp, nonce, body);
    let sig = signing_key.sign(&digest);
    URL_SAFE_NO_PAD.encode(sig.to_bytes())
}

fn verify_gateway_response(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    expected_nonce: &str,
    gateway_keys: &TrustBrokerKeySet,
    now: u64,
    max_clock_skew_secs: u64,
) -> Result<(), BcbError> {
    let gateway_key_id = lookup_header(headers, HEADER_GATEWAY_KEY_ID)?;
    let ts_str = lookup_header(headers, HEADER_TIMESTAMP)?;
    let nonce = lookup_header(headers, HEADER_NONCE)?;
    let sig_str = lookup_header(headers, HEADER_SIGNATURE)?;

    if nonce != expected_nonce {
        return Err(BcbError::GatewayAuthFailed(
            "gateway response nonce mismatch",
        ));
    }
    let timestamp: u64 = ts_str
        .parse()
        .map_err(|_| BcbError::GatewayAuthFailed("invalid gateway timestamp header"))?;
    if timestamp.abs_diff(now) > max_clock_skew_secs {
        return Err(BcbError::GatewayAuthFailed(
            "gateway response timestamp outside allowed clock skew",
        ));
    }
    let verifying_key = gateway_keys
        .resolve(gateway_key_id, now)
        .map_err(|_| BcbError::GatewayAuthFailed("unknown or expired gateway key"))?;
    let sig = decode_canonical_signature(sig_str)?;
    let digest = compute_response_digest(status, gateway_key_id, timestamp, nonce, body);
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|_| BcbError::GatewayAuthFailed("invalid gateway response signature"))?;
    Ok(())
}

fn lookup_header<'a>(
    headers: &'a HashMap<String, String>,
    name: &str,
) -> Result<&'a str, BcbError> {
    headers
        .get(&name.to_ascii_lowercase())
        .map(String::as_str)
        .ok_or(BcbError::GatewayAuthFailed("missing authentication header"))
}

fn decode_canonical_signature(encoded: &str) -> Result<Signature, BcbError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| BcbError::GatewayAuthFailed("malformed signature encoding"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        return Err(BcbError::GatewayAuthFailed(
            "non-canonical signature encoding",
        ));
    }
    Signature::from_slice(&bytes).map_err(|_| BcbError::GatewayAuthFailed("invalid signature size"))
}

fn is_safe_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

fn map_io_error(err: std::io::Error) -> BcbError {
    match err.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => BcbError::GatewayTimeout,
        _ => BcbError::GatewayTransport(err.to_string()),
    }
}

fn write_and_read_bounded<S: Read + Write>(
    stream: &mut S,
    request_bytes: &[u8],
    max_response_bytes: usize,
) -> Result<Vec<u8>, BcbError> {
    stream.write_all(request_bytes).map_err(map_io_error)?;
    stream.flush().map_err(map_io_error)?;

    // Allow up to DEFAULT_MAX_HTTP_HEADER_BYTES of HTTP headers plus max_response_bytes of body.
    let limit = max_response_bytes.saturating_add(DEFAULT_MAX_HTTP_HEADER_BYTES);
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).map_err(map_io_error)?;
        if n == 0 {
            break;
        }
        if response.len().saturating_add(n) > limit {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway response exceeded maximum allowed size".into(),
            ));
        }
        response.extend_from_slice(&chunk[..n]);
    }
    if response.is_empty() {
        return Err(BcbError::InvalidGatewayResponse(
            "empty response from gateway".into(),
        ));
    }
    Ok(response)
}

impl StrictHttpCodec for HttparseStrictCodec {
    fn read_request<S: Read>(
        &self,
        stream: &mut S,
        limits: StrictHttpLimits,
    ) -> Result<StrictHttpRequest, StrictHttpError> {
        if limits.max_header_bytes == 0 || limits.max_headers == 0 {
            return Err(StrictHttpError::MalformedHttp(
                "strict HTTP header limits must be non-zero".into(),
            ));
        }

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];

        let (method, path, headers, header_end) = loop {
            let n = match stream.read(&mut tmp) {
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(StrictHttpError::Io(err.to_string())),
            };
            if n == 0 {
                return Err(StrictHttpError::UnexpectedEof);
            }
            buf.extend_from_slice(&tmp[..n]);

            let mut raw_headers = vec![httparse::EMPTY_HEADER; limits.max_headers];
            let mut req = httparse::Request::new(&mut raw_headers);
            match req.parse(&buf) {
                Ok(httparse::Status::Complete(header_end)) => {
                    if header_end > limits.max_header_bytes {
                        return Err(StrictHttpError::HeadersTooLarge);
                    }
                    if req.version != Some(1) {
                        return Err(StrictHttpError::UnsupportedHttpVersion);
                    }
                    let method = req
                        .method
                        .filter(|m| !m.is_empty())
                        .ok_or_else(|| {
                            StrictHttpError::MalformedHttp("missing HTTP method".into())
                        })?
                        .to_owned();
                    let path = req
                        .path
                        .filter(|p| !p.is_empty() && p.starts_with('/'))
                        .ok_or_else(|| {
                            StrictHttpError::MalformedHttp("invalid HTTP request target".into())
                        })?
                        .to_owned();
                    let headers = collect_strict_headers(req.headers)?;
                    break (method, path, headers, header_end);
                }
                Ok(httparse::Status::Partial) => {
                    if buf.len() > limits.max_header_bytes {
                        return Err(StrictHttpError::HeadersTooLarge);
                    }
                }
                Err(httparse::Error::TooManyHeaders) => {
                    return Err(StrictHttpError::TooManyHeaders);
                }
                Err(err) => {
                    return Err(StrictHttpError::MalformedHttp(err.to_string()));
                }
            }
        };

        let content_length = validate_strict_body_headers(&headers, limits.max_body_bytes)?;

        let mut body = buf[header_end..].to_vec();
        if body.len() > content_length {
            return Err(StrictHttpError::TrailingBytes);
        }
        while body.len() < content_length {
            let n = match stream.read(&mut tmp) {
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(StrictHttpError::Io(err.to_string())),
            };
            if n == 0 {
                return Err(StrictHttpError::UnexpectedEof);
            }
            if body.len().saturating_add(n) > content_length {
                return Err(StrictHttpError::TrailingBytes);
            }
            body.extend_from_slice(&tmp[..n]);
        }

        Ok(StrictHttpRequest {
            method,
            path,
            headers,
            body,
        })
    }

    fn parse_response(
        &self,
        raw: &[u8],
        limits: StrictHttpLimits,
    ) -> Result<StrictHttpResponse, StrictHttpError> {
        if limits.max_header_bytes == 0 || limits.max_headers == 0 {
            return Err(StrictHttpError::MalformedHttp(
                "strict HTTP header limits must be non-zero".into(),
            ));
        }

        let mut raw_headers = vec![httparse::EMPTY_HEADER; limits.max_headers];
        let mut resp = httparse::Response::new(&mut raw_headers);
        let header_end = match resp.parse(raw) {
            Ok(httparse::Status::Complete(header_end)) => header_end,
            Ok(httparse::Status::Partial) => {
                if raw.len() > limits.max_header_bytes {
                    return Err(StrictHttpError::HeadersTooLarge);
                }
                return Err(StrictHttpError::IncompleteHeaders);
            }
            Err(httparse::Error::TooManyHeaders) => {
                return Err(StrictHttpError::TooManyHeaders);
            }
            Err(err) => {
                return Err(StrictHttpError::MalformedHttp(err.to_string()));
            }
        };

        if header_end > limits.max_header_bytes {
            return Err(StrictHttpError::HeadersTooLarge);
        }
        if resp.version != Some(1) {
            return Err(StrictHttpError::UnsupportedHttpVersion);
        }
        let status = resp
            .code
            .ok_or_else(|| StrictHttpError::MalformedHttp("missing HTTP status code".into()))?;
        let headers = collect_strict_headers(resp.headers)?;
        let content_length = validate_strict_body_headers(&headers, limits.max_body_bytes)?;

        let body_slice = &raw[header_end..];
        if body_slice.len() > content_length {
            return Err(StrictHttpError::TrailingBytes);
        }
        if body_slice.len() < content_length {
            return Err(StrictHttpError::ContentLengthMismatch);
        }

        Ok(StrictHttpResponse {
            status,
            headers,
            body: body_slice.to_vec(),
        })
    }
}

fn collect_strict_headers(
    raw_headers: &[httparse::Header<'_>],
) -> Result<HashMap<String, String>, StrictHttpError> {
    let mut headers = HashMap::with_capacity(raw_headers.len());
    for header in raw_headers {
        if header.name.is_empty() {
            return Err(StrictHttpError::MalformedHttp("empty header name".into()));
        }
        let name = header.name.to_ascii_lowercase();
        let value = std::str::from_utf8(header.value)
            .map_err(|_| StrictHttpError::MalformedHttp("non-UTF-8 HTTP header value".into()))?;
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(StrictHttpError::MalformedHttp(
                "control character in HTTP header value".into(),
            ));
        }
        let trimmed = value.trim_matches(|c| c == ' ' || c == '\t').to_owned();
        if headers.insert(name.clone(), trimmed).is_some() {
            return Err(StrictHttpError::DuplicateHeader(name));
        }
    }
    Ok(headers)
}

fn validate_strict_body_headers(
    headers: &HashMap<String, String>,
    max_body_bytes: usize,
) -> Result<usize, StrictHttpError> {
    if headers.contains_key("transfer-encoding") {
        return Err(StrictHttpError::UnsupportedTransferEncoding);
    }
    let len_str = headers
        .get("content-length")
        .ok_or(StrictHttpError::MissingContentLength)?;
    if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StrictHttpError::InvalidContentLength);
    }
    let content_length: usize = len_str
        .parse()
        .map_err(|_| StrictHttpError::InvalidContentLength)?;
    if content_length > max_body_bytes {
        return Err(StrictHttpError::BodyTooLarge);
    }
    Ok(content_length)
}
