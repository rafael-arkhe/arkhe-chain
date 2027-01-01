//! Operator-managed Pix signing and mTLS PSP gateway daemon.
//!
//! Wraps `arkhe-pix-bcb-native` (`NativeBcbClient` and `NativeCertificateRegistry`) and
//! serves the mutually authenticated Ed25519 HTTP/1.1 protocol defined in
//! `arkhe-pix-bcb::gateway`, keeping application nodes completely free of `CERTPIC` and
//! `CERTPIA` private keys.

use arkhe_pix_bcb::certificates::{Environment, Purpose, TrustAttestation, TrustBrokerKeySet};
use arkhe_pix_bcb::{
    sign_gateway_response, verify_gateway_request, GatewayAttestationsRequest,
    GatewayAttestationsResponse, GatewayCobLookupRequest, GatewayCobRequest,
    GatewayIcpBrasilVerifyRequest, GatewayIcpBrasilVerifyResponse, GatewayPutCobRequest,
    GatewaySettlementRequest, HttparseStrictCodec, SignMessageRequest, SignedMessageResponse,
    StrictHttpCodec, StrictHttpLimits, DEFAULT_MAX_CLOCK_SKEW_SECS, HEADER_GATEWAY_KEY_ID,
    HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use arkhe_pix_bcb_native::certificates::{
    NativeCertificateError, NativeCertificateRegistry, RevocationChecker,
};
use arkhe_pix_bcb_native::signer::SigningAlgorithm;
use arkhe_pix_bcb_native::x509::{
    verify_certificate_for_registration, verify_icp_brasil_cnpj_binding,
    HttpOcspCrlRevocationChecker, IcpBrasilPolicy, TrustAnchorStore, ICP_BRASIL_POLICY_OID_PREFIX,
};
use arkhe_pix_bcb_native::{NativeBcbClient, NativeBcbError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_MAX_REQUEST_BYTES: usize = 256 * 1024;
pub const DEFAULT_SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_ATTESTATION_TTL_SECS: u64 = 900;
/// Teto padrão de nonces ativos mantidos em memória na janela de anti-replay.
pub const DEFAULT_MAX_SEEN_NONCES: usize = 65_536;

/// Faz parsing JSON estrito F0.1 rejeitando chaves duplicadas em qualquer profundidade
/// via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`] antes de desserializar `T`.
pub fn parse_strict_json_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    parse_strict_json_body(bytes)
}

#[derive(Debug, Error)]
pub enum GatewayServerError {
    #[error("invalid gateway server configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("system clock before unix epoch")]
    ClockError,
}

#[derive(Clone)]
pub struct PixGatewayConfig {
    pub gateway_key_id: String,
    pub gateway_signing_key: SigningKey,
    pub broker_key_id: String,
    pub broker_signing_key: SigningKey,
    pub client_keys: TrustBrokerKeySet,
    pub max_request_bytes: usize,
    pub max_clock_skew_secs: u64,
    pub io_timeout: Duration,
    pub attestation_ttl_secs: u64,
    /// Teto máximo de nonces ativos mantidos em `seen_nonces` dentro da janela de replay.
    pub max_seen_nonces: usize,
}

/// Alias canônico de configuração do servidor de gateway Pix.
pub type GatewayServerConfig = PixGatewayConfig;

impl PixGatewayConfig {
    pub fn validate(&self) -> Result<(), GatewayServerError> {
        if self.gateway_key_id.trim().is_empty() || self.broker_key_id.trim().is_empty() {
            return Err(GatewayServerError::InvalidConfig(
                "gateway_key_id and broker_key_id must be non-empty",
            ));
        }
        if self.max_request_bytes == 0 || self.io_timeout.is_zero() {
            return Err(GatewayServerError::InvalidConfig(
                "max_request_bytes and io_timeout must be non-zero",
            ));
        }
        if self.attestation_ttl_secs == 0 {
            return Err(GatewayServerError::InvalidConfig(
                "attestation_ttl_secs must be non-zero",
            ));
        }
        if self.max_seen_nonces == 0 {
            return Err(GatewayServerError::InvalidConfig(
                "max_seen_nonces must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Operator-managed Pix gateway server wrapping `NativeBcbClient` and
/// `NativeCertificateRegistry`.
pub struct PixGatewayServer {
    config: PixGatewayConfig,
    client: Arc<NativeBcbClient>,
    registry: Arc<NativeCertificateRegistry>,
    icp_anchors: TrustAnchorStore,
    icp_policy: IcpBrasilPolicy,
    icp_revocation: Arc<dyn RevocationChecker>,
    seen_nonces: Mutex<HashMap<String, u64>>,
}

impl PixGatewayServer {
    pub fn new(
        config: PixGatewayConfig,
        client: Arc<NativeBcbClient>,
        registry: Arc<NativeCertificateRegistry>,
    ) -> Result<Self, GatewayServerError> {
        config.validate()?;
        let icp_revocation =
            HttpOcspCrlRevocationChecker::new(config.io_timeout).map_err(|_| {
                GatewayServerError::InvalidConfig("failed to initialize OCSP/CRL client")
            })?;
        Ok(Self {
            config,
            client,
            registry,
            icp_anchors: TrustAnchorStore::default(),
            icp_policy: IcpBrasilPolicy::default(),
            icp_revocation: Arc::new(icp_revocation),
            seen_nonces: Mutex::new(HashMap::new()),
        })
    }

    /// Configures the ICP-Brasil AC-Raiz trust anchors, policy, and OCSP/CRL revocation checker
    /// used by `POST /v1/icp-brasil/verify`.
    pub fn with_icp_brasil_verifier(
        mut self,
        anchors: TrustAnchorStore,
        policy: IcpBrasilPolicy,
        revocation: Arc<dyn RevocationChecker>,
    ) -> Self {
        self.icp_anchors = anchors;
        self.icp_policy = policy;
        self.icp_revocation = revocation;
        self
    }

    /// Accepts and handles connections on `listener`. When `max_requests` is `Some(n)`,
    /// stops cleanly after serving `n` requests (useful for deterministic tests).
    pub fn serve_tcp(
        &self,
        listener: TcpListener,
        max_requests: Option<usize>,
    ) -> Result<(), GatewayServerError> {
        let mut served = 0usize;
        for incoming in listener.incoming() {
            let mut stream = incoming?;
            let _ = stream.set_read_timeout(Some(self.config.io_timeout));
            let _ = stream.set_write_timeout(Some(self.config.io_timeout));
            let now = current_unix_secs()?;
            let _ = self.handle_stream(&mut stream, now);
            served += 1;
            if let Some(limit) = max_requests {
                if served >= limit {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Aceita e processa conexões no socket Unix `listener`, restringindo peers via `SO_PEERCRED`
    /// à lista `allowed_peer_uids` (quando `None`, restringe ao UID/GID efetivo do processo).
    #[cfg(unix)]
    pub fn serve_unix(
        &self,
        listener: UnixListener,
        max_requests: Option<usize>,
        allowed_peer_uids: Option<&[u32]>,
    ) -> Result<(), GatewayServerError> {
        if let Some(uids) = allowed_peer_uids {
            if uids.is_empty() {
                return Err(GatewayServerError::InvalidConfig(
                    "allowed_peer_uids must not be empty",
                ));
            }
        }
        if max_requests == Some(0) {
            return Ok(());
        }
        let mut served = 0usize;
        for incoming in listener.incoming() {
            let mut stream = incoming?;
            let peer_allowed = match read_unix_peer_credentials(&stream) {
                Ok((uid, gid)) => match allowed_peer_uids {
                    Some(uids) => uids.contains(&uid),
                    None => uid == current_effective_uid() && gid == current_effective_gid(),
                },
                Err(_) => false,
            };
            if !peer_allowed {
                let _ = stream.shutdown(Shutdown::Both);
                drop(stream);
                served += 1;
                if let Some(limit) = max_requests {
                    if served >= limit {
                        break;
                    }
                }
                continue;
            }
            let _ = stream.set_read_timeout(Some(self.config.io_timeout));
            let _ = stream.set_write_timeout(Some(self.config.io_timeout));
            let now = current_unix_secs()?;
            let _ = self.handle_stream(&mut stream, now);
            served += 1;
            if let Some(limit) = max_requests {
                if served >= limit {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Processes a single mutually authenticated HTTP/1.1 request on `stream`.
    pub fn handle_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        now: u64,
    ) -> Result<(), GatewayServerError> {
        let parsed = match HttparseStrictCodec
            .read_request(stream, StrictHttpLimits::new(self.config.max_request_bytes))
        {
            Ok(req) => req,
            Err(err) => {
                let body = error_json(&err.to_string());
                let _ = write_unsigned_error(stream, 400, &body);
                return Ok(());
            }
        };

        let nonce = match verify_gateway_request(
            &parsed.method,
            &parsed.path,
            &parsed.headers,
            &parsed.body,
            &self.config.client_keys,
            now,
            self.config.max_clock_skew_secs,
        ) {
            Ok(nonce) => nonce,
            Err(err) => {
                let body = error_json(&err.to_string());
                let _ = write_unsigned_error(stream, 401, &body);
                return Ok(());
            }
        };

        match self.record_nonce(&nonce, now) {
            Ok(()) => {}
            Err(NonceRejection::Replayed) => {
                let body = error_json("replayed gateway request nonce");
                self.write_signed_response(stream, 401, now, &nonce, &body)?;
                return Ok(());
            }
            Err(NonceRejection::CapacityExceeded) => {
                let body = error_json("gateway nonce cache capacity exceeded");
                self.write_signed_response(stream, 429, now, &nonce, &body)?;
                return Ok(());
            }
        }

        let (status, resp_body) = if parsed.method != "POST" {
            (405u16, error_json("only POST is supported"))
        } else {
            self.dispatch_post(&parsed.path, &parsed.body, now)
        };

        self.write_signed_response(stream, status, now, &nonce, &resp_body)
    }

    fn record_nonce(&self, nonce: &str, now: u64) -> Result<(), NonceRejection> {
        let Ok(mut map) = self.seen_nonces.lock() else {
            return Err(NonceRejection::CapacityExceeded);
        };
        let window = self.config.max_clock_skew_secs.saturating_mul(2).max(60);
        let cutoff = now.saturating_sub(window);
        map.retain(|_, ts| *ts >= cutoff);
        if map.contains_key(nonce) {
            return Err(NonceRejection::Replayed);
        }
        if map.len() >= self.config.max_seen_nonces {
            return Err(NonceRejection::CapacityExceeded);
        }
        map.insert(nonce.to_owned(), now);
        Ok(())
    }

    fn dispatch_post(&self, path: &str, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        match path {
            "/v1/sign" => self.handle_sign(body, now),
            "/v1/cob" => self.handle_create_cob(body, now),
            "/v1/cob/put" => self.handle_put_cob(body, now),
            "/v1/cob/get" => self.handle_get_cob(body, now),
            "/v1/pix/settlement" => self.handle_get_settlement(body, now),
            "/v1/attestations" => self.handle_attestations(body, now),
            "/v1/icp-brasil/verify" => self.handle_verify_icp_brasil(body, now),
            _ => (404, error_json("unknown gateway route")),
        }
    }

    fn handle_sign(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: SignMessageRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid SignMessageRequest: {err}")),
                )
            }
        };
        let fp = match decode_fingerprint(&req.certificate_sha256) {
            Ok(fp) => fp,
            Err(msg) => return (400, error_json(msg)),
        };
        let payload = match URL_SAFE_NO_PAD.decode(req.payload_b64.as_bytes()) {
            Ok(p) => p,
            Err(err) => return (400, error_json(&format!("invalid payload_b64: {err}"))),
        };

        match self
            .client
            .sign_message(&self.registry, &fp, req.environment, now, &payload)
        {
            Ok(signed) => {
                let resp = SignedMessageResponse {
                    certificate_sha256: hex::encode(signed.certificate_sha256),
                    algorithm: algorithm_label(signed.algorithm).to_owned(),
                    signature_b64: URL_SAFE_NO_PAD.encode(&signed.signature),
                    signed_at: now,
                };
                json_response(200, &resp)
            }
            Err(err) => map_native_error(err),
        }
    }

    fn handle_create_cob(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: GatewayCobRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid GatewayCobRequest: {err}")),
                )
            }
        };
        let fp = match decode_fingerprint(&req.certificate_sha256) {
            Ok(fp) => fp,
            Err(msg) => return (400, error_json(msg)),
        };
        match self
            .client
            .create_cob(&self.registry, &fp, req.environment, now, &req.cob)
        {
            Ok(resp) => json_response(201, &resp),
            Err(err) => map_native_error(err),
        }
    }

    fn handle_put_cob(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: GatewayPutCobRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid GatewayPutCobRequest: {err}")),
                )
            }
        };
        let fp = match decode_fingerprint(&req.certificate_sha256) {
            Ok(fp) => fp,
            Err(msg) => return (400, error_json(msg)),
        };
        match self.client.create_cob_with_txid(
            &self.registry,
            &fp,
            req.environment,
            now,
            &req.txid,
            &req.cob,
        ) {
            Ok(resp) => json_response(200, &resp),
            Err(err) => map_native_error(err),
        }
    }

    fn handle_get_cob(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: GatewayCobLookupRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid GatewayCobLookupRequest: {err}")),
                )
            }
        };
        let fp = match decode_fingerprint(&req.certificate_sha256) {
            Ok(fp) => fp,
            Err(msg) => return (400, error_json(msg)),
        };
        match self
            .client
            .get_cob(&self.registry, &fp, req.environment, now, &req.txid)
        {
            Ok(resp) => json_response(200, &resp),
            Err(err) => map_native_error(err),
        }
    }

    fn handle_get_settlement(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: GatewaySettlementRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid GatewaySettlementRequest: {err}")),
                )
            }
        };
        let fp = match decode_fingerprint(&req.certificate_sha256) {
            Ok(fp) => fp,
            Err(msg) => return (400, error_json(msg)),
        };
        match self.client.get_pix(
            &self.registry,
            &fp,
            req.environment,
            now,
            &req.end_to_end_id,
        ) {
            Ok(resp) => json_response(200, &resp),
            Err(err) => map_native_error(err),
        }
    }

    fn handle_attestations(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: GatewayAttestationsRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid GatewayAttestationsRequest: {err}")),
                )
            }
        };

        let mut attestations = Vec::new();
        for entry in self.registry.entries() {
            if entry.environment != req.environment {
                continue;
            }
            if self
                .registry
                .authorize(
                    &entry.certificate_sha256,
                    entry.purpose,
                    req.environment,
                    now,
                )
                .is_err()
            {
                continue;
            }
            let max_expiry = entry
                .revocation_good_until
                .unwrap_or(entry.valid_until)
                .min(entry.valid_until);
            let expires_at = now
                .saturating_add(self.config.attestation_ttl_secs)
                .min(max_expiry);
            if expires_at <= now {
                continue;
            }
            match TrustAttestation::sign(
                entry.clone(),
                &self.config.broker_key_id,
                now,
                expires_at,
                &self.config.broker_signing_key,
            ) {
                Ok(att) => attestations.push(att),
                Err(err) => {
                    return (
                        500,
                        error_json(&format!("failed to sign trust attestation: {err}")),
                    );
                }
            }
        }

        json_response(200, &GatewayAttestationsResponse { attestations })
    }

    fn handle_verify_icp_brasil(&self, body: &[u8], now: u64) -> (u16, Vec<u8>) {
        let req: GatewayIcpBrasilVerifyRequest = match parse_strict_json_body(body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    400,
                    error_json(&format!("invalid GatewayIcpBrasilVerifyRequest: {err}")),
                )
            }
        };
        if req.kind != "ECnpj" && req.kind != "PowerOfAttorney" {
            return (400, error_json("kind must be 'ECnpj' or 'PowerOfAttorney'"));
        }
        if req.cnpj.len() != 14 || !req.cnpj.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return (
                400,
                error_json("cnpj must be 14 ASCII alphanumeric characters"),
            );
        }
        if req.kind == "PowerOfAttorney" {
            let valid_scope = req.scope_document_sha256.as_deref().is_some_and(|h| {
                h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
            if !valid_scope {
                return (
                    400,
                    error_json(
                        "PowerOfAttorney requires a 64-char lowercase hex scope_document_sha256",
                    ),
                );
            }
        }
        let intermediate_slices: Vec<&[u8]> = req
            .intermediate_pems
            .iter()
            .map(|pem| pem.as_bytes())
            .collect();
        let purpose = req.purpose.unwrap_or(Purpose::CertpiaMessage);
        match verify_certificate_for_registration(
            req.certificate_pem.as_bytes(),
            &intermediate_slices,
            purpose,
            Environment::Pix,
            &self.icp_anchors,
            &self.icp_policy,
            self.icp_revocation.as_ref(),
            now,
        ) {
            Ok(reg) => {
                let Some(revocation_good_until) = reg.revocation_good_until else {
                    return (503, error_json("revocation freshness indeterminate"));
                };
                if req.kind == "ECnpj" {
                    if let Err(err) =
                        verify_icp_brasil_cnpj_binding(req.certificate_pem.as_bytes(), &req.cnpj)
                    {
                        return (422, error_json(&err.to_string()));
                    }
                }
                let policy_oid_prefix = self
                    .icp_policy
                    .required_policy_oid_prefix
                    .clone()
                    .unwrap_or_else(|| ICP_BRASIL_POLICY_OID_PREFIX.to_owned());
                let resp = GatewayIcpBrasilVerifyResponse {
                    verified: true,
                    kind: req.kind,
                    cnpj: req.cnpj,
                    certificate_sha256: hex::encode(reg.certificate_sha256),
                    public_key_sha256: hex::encode(reg.public_key_sha256),
                    chain_checked: reg.chain_checked,
                    revocation_good_until,
                    valid_from: reg.valid_from,
                    valid_until: reg.valid_until,
                    policy_oid_prefix,
                };
                json_response(200, &resp)
            }
            Err(
                NativeCertificateError::TrustNotChecked
                | NativeCertificateError::RevocationCheckFailed(_),
            ) => (
                503,
                error_json("ICP-Brasil revocation status indeterminate or unavailable"),
            ),
            Err(err) => (422, error_json(&err.to_string())),
        }
    }

    fn write_signed_response<S: Write>(
        &self,
        stream: &mut S,
        status: u16,
        now: u64,
        nonce: &str,
        body: &[u8],
    ) -> Result<(), GatewayServerError> {
        let sig = sign_gateway_response(
            status,
            &self.config.gateway_key_id,
            now,
            nonce,
            body,
            &self.config.gateway_signing_key,
        );
        let reason = status_reason(status);
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             {HEADER_GATEWAY_KEY_ID}: {key_id}\r\n\
             {HEADER_TIMESTAMP}: {now}\r\n\
             {HEADER_NONCE}: {nonce}\r\n\
             {HEADER_SIGNATURE}: {sig}\r\n\
             \r\n",
            len = body.len(),
            key_id = self.config.gateway_key_id,
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        Ok(())
    }
}

pub fn default_max_clock_skew_secs() -> u64 {
    DEFAULT_MAX_CLOCK_SKEW_SECS
}

fn current_unix_secs() -> Result<u64, GatewayServerError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| GatewayServerError::ClockError)
}

fn algorithm_label(alg: SigningAlgorithm) -> &'static str {
    match alg {
        SigningAlgorithm::RsaPkcs1v15Sha256 => "RS256",
        SigningAlgorithm::EcdsaP256Sha256 => "ES256",
        SigningAlgorithm::EcdsaP384Sha384 => "ES384",
    }
}

fn decode_fingerprint(hex_str: &str) -> Result<[u8; 32], &'static str> {
    if hex_str.len() != 64 {
        return Err("certificate_sha256 must be 64 hex characters");
    }
    let bytes = hex::decode(hex_str).map_err(|_| "certificate_sha256 must be valid hex")?;
    <[u8; 32]>::try_from(bytes).map_err(|_| "certificate_sha256 must decode to 32 bytes")
}

fn json_response<T: Serialize>(status: u16, value: &T) -> (u16, Vec<u8>) {
    match serde_json::to_vec(value) {
        Ok(bytes) => (status, bytes),
        Err(err) => (500, error_json(&format!("serialize response: {err}"))),
    }
}

fn error_json(message: &str) -> Vec<u8> {
    serde_json::json!({ "error": message })
        .to_string()
        .into_bytes()
}

fn map_native_error(err: NativeBcbError) -> (u16, Vec<u8>) {
    match err {
        NativeBcbError::Certificate(_) => (403, error_json(&err.to_string())),
        NativeBcbError::InvalidRequest(_) => (400, error_json(&err.to_string())),
        NativeBcbError::Transport(arkhe_pix_bcb_native::psp::TransportError::HttpStatus {
            status,
            body,
        }) => (status, error_json(&format!("PSP HTTP {status}: {body}"))),
        NativeBcbError::Transport(_)
        | NativeBcbError::InvalidResponse(_)
        | NativeBcbError::Signer(_) => (502, error_json(&err.to_string())),
        NativeBcbError::NotImplemented(_) | NativeBcbError::NoCredentials => {
            (503, error_json(&err.to_string()))
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_unsigned_error<S: Write>(
    stream: &mut S,
    status: u16,
    body: &[u8],
) -> Result<(), std::io::Error> {
    let reason = status_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceRejection {
    Replayed,
    CapacityExceeded,
}

/// Decodifica um corpo JSON sob a camada F0.1 estrita, rejeitando chaves duplicadas
/// em qualquer profundidade via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`]
/// antes de desserializar `T`.
pub fn parse_strict_json_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(body)
        .map_err(|err| err.to_string())?;
    serde_json::from_value(value).map_err(|err| err.to_string())
}

/// Retorna o UID efetivo do processo atual em plataformas Unix.
#[cfg(unix)]
pub fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(unix)]
fn current_effective_gid() -> u32 {
    rustix::process::getegid().as_raw()
}

#[cfg(unix)]
fn read_unix_peer_credentials(stream: &UnixStream) -> Result<(u32, u32), std::io::Error> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let cred = rustix::net::sockopt::socket_peercred(stream)
            .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        Ok((cred.uid.as_raw(), cred.gid.as_raw()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = stream;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "SO_PEERCRED nao suportado nesta plataforma Unix",
        ))
    }
}

/// Vincula um [`UnixListener`] endurecido em `path`:
/// - valida que o diretório pai existe, não é symlink, pertence ao UID efetivo e possui modo `0o700`;
/// - inspeciona `symlink_metadata(path)` antes de remover, rejeitando symlinks e arquivos regulares
///   e removendo apenas sockets Unix (`is_socket()`);
/// - cria o socket sob `umask(0o177)` (sem janela aberta), aplica `0o600` e confirma via
///   `symlink_metadata` pós-bind que o caminho é um socket com permissão estrita `0o600`.
#[cfg(unix)]
pub fn bind_hardened_unix_listener(path: &Path) -> Result<UnixListener, GatewayServerError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    static UMASK_LOCK: Mutex<()> = Mutex::new(());

    struct UmaskGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        previous: rustix::fs::Mode,
    }

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            rustix::process::umask(self.previous);
        }
    }

    let raw_parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "caminho de socket Unix sem diretório pai válido: {}",
                path.display()
            ),
        )
    })?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };

    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(GatewayServerError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "diretório pai do socket Unix deve ser um diretório real (não symlink): {}",
                parent.display()
            ),
        )));
    }
    let parent_mode = parent_meta.permissions().mode() & 0o777;
    if parent_mode != 0o700 {
        return Err(GatewayServerError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "diretório pai do socket Unix {} deve possuir permissão 0o700 (obtido 0o{parent_mode:03o})",
                parent.display()
            ),
        )));
    }
    let euid = current_effective_uid();
    if parent_meta.uid() != euid {
        return Err(GatewayServerError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "diretório pai do socket Unix {} pertence ao UID {} (esperado UID efetivo {euid})",
                parent.display(),
                parent_meta.uid()
            ),
        )));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GatewayServerError::Io(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "recusado remover symlink no caminho do socket Unix: {}",
                        path.display()
                    ),
                )));
            }
            if !meta.file_type().is_socket() {
                return Err(GatewayServerError::Io(std::io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "recusado remover caminho não-socket existente: {}",
                        path.display()
                    ),
                )));
            }
            std::fs::remove_file(path)?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(GatewayServerError::Io(err)),
    }

    let listener = {
        let lock = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
        let _guard = UmaskGuard {
            _lock: lock,
            previous,
        };
        UnixListener::bind(path)?
    };

    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(GatewayServerError::Io(err));
    }

    let bound_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            let _ = std::fs::remove_file(path);
            return Err(GatewayServerError::Io(err));
        }
    };
    let bound_mode = bound_meta.permissions().mode() & 0o777;
    if !bound_meta.file_type().is_socket() || bound_mode != 0o600 {
        let _ = std::fs::remove_file(path);
        return Err(GatewayServerError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "socket Unix {} não atende permissão estrita 0o600 (obtido 0o{bound_mode:03o})",
                path.display()
            ),
        )));
    }

    Ok(listener)
}
