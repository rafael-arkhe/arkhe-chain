//! Operator-managed signing and PSP gateway boundary for `arkhe-pix-bcb`.
//!
//! Application nodes running `arkhe-pix-bcb` hold no CERTPIC or CERTPIA private keys
//! and require no PKCS#11 HSM dependencies. Instead, `BcbClient` enforces local
//! CERTPIC/CERTPIA segregation and delegates HSM signing and BCB Pix API v2.10.0
//! `POST /cob` calls to an internal gateway over a mutually authenticated, strictly
//! time-bounded HTTP/1.1 (Unix socket or TCP) transport.
//!
//! Per `ADR-001-receipt-not-settlement.md`, PSP charge responses (`CobResponse`) are
//! distinct from synthetic Ed25519 receipts (`arkhe-pix-receipt`) and do not by
//! themselves constitute final settlement proofs.

use crate::certificates::{Environment, TrustBrokerKeySet};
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

/// BCB Pix API v2.10.0 `calendario` object for immediate charge requests (`CobSolicitada`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobCalendario {
    /// Lifetime of the charge in seconds from creation.
    pub expiracao: u32,
}

/// BCB Pix API v2.10.0 `devedor` object (CPF or CNPJ, mutually exclusive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobDevedor {
    pub nome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnpj: Option<String>,
}

/// BCB Pix API v2.10.0 `valor` object (`\d{1,10}\.\d{2}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobValor {
    pub original: String,
}

impl CobValor {
    /// Formats a non-zero cent amount into the BCB Pix API `original` decimal string.
    pub fn from_cents(amount_cents: u64) -> Result<Self, BcbError> {
        if amount_cents == 0 || amount_cents > 999_999_999_999 {
            return Err(BcbError::InvalidRequest(
                "cob amount_cents must be between 1 and 999_999_999_999",
            ));
        }
        Ok(Self {
            original: format!("{}.{:02}", amount_cents / 100, amount_cents % 100),
        })
    }

    pub fn validate(&self) -> Result<(), BcbError> {
        let Some((reais, centavos)) = self.original.split_once('.') else {
            return Err(BcbError::InvalidRequest(
                "cob valor.original must match \\d{1,10}\\.\\d{2}",
            ));
        };
        if reais.is_empty()
            || reais.len() > 10
            || centavos.len() != 2
            || !reais.bytes().all(|b| b.is_ascii_digit())
            || !centavos.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BcbError::InvalidRequest(
                "cob valor.original must match \\d{1,10}\\.\\d{2}",
            ));
        }
        let all_zero = reais.bytes().all(|b| b == b'0') && centavos.bytes().all(|b| b == b'0');
        if all_zero {
            return Err(BcbError::InvalidRequest(
                "cob valor.original must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// BCB Pix API v2.10.0 `infoAdicionais` key-value entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobInfoAdicional {
    pub nome: String,
    pub valor: String,
}

/// BCB Pix API v2.10.0 `POST /cob` immediate charge request (`CobSolicitada`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub calendario: CobCalendario,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devedor: Option<CobDevedor>,
    pub valor: CobValor,
    pub chave: String,
    #[serde(rename = "solicitacaoPagador", skip_serializing_if = "Option::is_none")]
    pub solicitacao_pagador: Option<String>,
    #[serde(rename = "infoAdicionais", skip_serializing_if = "Option::is_none")]
    pub info_adicionais: Option<Vec<CobInfoAdicional>>,
}

impl CobRequest {
    pub fn validate(&self) -> Result<(), BcbError> {
        if let Some(txid) = &self.txid {
            if !(26..=35).contains(&txid.len()) || !txid.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(BcbError::InvalidRequest(
                    "cob txid must be 26..=35 ASCII alphanumeric characters",
                ));
            }
        }
        if self.calendario.expiracao == 0 {
            return Err(BcbError::InvalidRequest(
                "cob calendario.expiracao must be greater than zero",
            ));
        }
        self.valor.validate()?;
        if self.chave.is_empty() || self.chave.len() > 77 {
            return Err(BcbError::InvalidRequest(
                "cob chave must be 1..=77 characters",
            ));
        }
        if let Some(devedor) = &self.devedor {
            if devedor.nome.is_empty() || devedor.nome.len() > 200 {
                return Err(BcbError::InvalidRequest(
                    "cob devedor.nome must be 1..=200 characters",
                ));
            }
            match (&devedor.cpf, &devedor.cnpj) {
                (Some(cpf), None) => {
                    if cpf.len() != 11 || !cpf.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(BcbError::InvalidRequest(
                            "cob devedor.cpf must be exactly 11 digits",
                        ));
                    }
                }
                (None, Some(cnpj)) => {
                    if cnpj.len() != 14 || !cnpj.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(BcbError::InvalidRequest(
                            "cob devedor.cnpj must be exactly 14 digits",
                        ));
                    }
                }
                _ => {
                    return Err(BcbError::InvalidRequest(
                        "cob devedor must specify exactly one of cpf or cnpj",
                    ));
                }
            }
        }
        if let Some(msg) = &self.solicitacao_pagador {
            if msg.len() > 140 {
                return Err(BcbError::InvalidRequest(
                    "cob solicitacaoPagador must be at most 140 characters",
                ));
            }
        }
        if let Some(info) = &self.info_adicionais {
            if info.len() > 50 {
                return Err(BcbError::InvalidRequest(
                    "cob infoAdicionais must contain at most 50 entries",
                ));
            }
            for item in info {
                if item.nome.is_empty()
                    || item.nome.len() > 50
                    || item.valor.is_empty()
                    || item.valor.len() > 200
                {
                    return Err(BcbError::InvalidRequest(
                        "cob infoAdicionais entry exceeds BCB Pix length bounds",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Authenticated gateway request binding a validated `CobRequest` to a locally authorized
/// `Purpose::CertpicChannel` certificate fingerprint for PSP mTLS channel selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayCobRequest {
    pub certificate_sha256: String,
    pub environment: Environment,
    pub cob: CobRequest,
}

/// BCB Pix API v2.10.0 `calendario` object in `CobGerada` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobCalendarioResponse {
    pub criacao: String,
    pub expiracao: u32,
}

/// BCB Pix API v2.10.0 immediate charge status (`CobGerada.status`).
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

/// BCB Pix API v2.10.0 `POST /cob` charge creation response (`CobGerada`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobResponse {
    pub txid: String,
    pub revisao: u32,
    pub status: CobStatus,
    pub calendario: CobCalendarioResponse,
    pub valor: CobValor,
    pub chave: String,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(rename = "pixCopiaECola", default)]
    pub pix_copia_e_cola: Option<String>,
    #[serde(rename = "solicitacaoPagador", default)]
    pub solicitacao_pagador: Option<String>,
}

/// Transport boundary between `BcbClient` and the operator-managed signing / PSP gateway.
pub trait PixGatewayClient {
    fn sign_message(&self, request: &SignMessageRequest)
        -> Result<SignedMessageResponse, BcbError>;

    fn create_cob(&self, request: &GatewayCobRequest) -> Result<CobResponse, BcbError>;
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
        let parsed = parse_http_response(&raw_response, self.config.max_response_bytes)?;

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

        serde_json::from_slice(&parsed.body).map_err(|err| {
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

    // Allow up to 16 KiB of HTTP headers plus max_response_bytes of body.
    let limit = max_response_bytes.saturating_add(16 * 1024);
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

struct ParsedHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_response(raw: &[u8], max_body_bytes: usize) -> Result<ParsedHttpResponse, BcbError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| BcbError::InvalidGatewayResponse("missing HTTP header terminator".into()))?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| BcbError::InvalidGatewayResponse("non-UTF-8 HTTP response headers".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| BcbError::InvalidGatewayResponse("missing HTTP status line".into()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| BcbError::InvalidGatewayResponse("missing HTTP version".into()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(BcbError::InvalidGatewayResponse(
            "unsupported HTTP response version".into(),
        ));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| BcbError::InvalidGatewayResponse("invalid HTTP status code".into()))?;

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            BcbError::InvalidGatewayResponse("malformed HTTP response header".into())
        })?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }

    if headers.contains_key("transfer-encoding") {
        return Err(BcbError::InvalidGatewayResponse(
            "chunked transfer-encoding is not supported by the gateway client".into(),
        ));
    }

    let body_slice = &raw[header_end + 4..];
    let body = if let Some(len_str) = headers.get("content-length") {
        let content_length: usize = len_str.parse().map_err(|_| {
            BcbError::InvalidGatewayResponse("invalid Content-Length header".into())
        })?;
        if content_length > max_body_bytes {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway Content-Length exceeds maximum allowed size".into(),
            ));
        }
        if body_slice.len() != content_length {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway body length does not match Content-Length".into(),
            ));
        }
        body_slice.to_vec()
    } else {
        if body_slice.len() > max_body_bytes {
            return Err(BcbError::InvalidGatewayResponse(
                "gateway body exceeds maximum allowed size".into(),
            ));
        }
        body_slice.to_vec()
    };

    Ok(ParsedHttpResponse {
        status,
        headers,
        body,
    })
}
