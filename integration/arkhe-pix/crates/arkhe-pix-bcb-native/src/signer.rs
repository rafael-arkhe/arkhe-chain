//! Message signing abstractions for `Purpose::CertpiaMessage` operations.
//!
//! Private keys must remain non-exportable inside an HSM (PKCS#11) or cloud KMS
//! and must never be shared with `Purpose::CertpicChannel` mTLS keys.

use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    RsaPkcs1v15Sha256,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMessage {
    pub certificate_sha256: [u8; 32],
    pub algorithm: SigningAlgorithm,
    pub signature: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignerError {
    #[error("no signing key registered for certificate fingerprint")]
    UnknownKey,
    #[error("signing payload must not be empty")]
    EmptyPayload,
    #[error("HSM or KMS signing operation failed: {0}")]
    BackendError(String),
}

/// Trait implemented by HSM or KMS backends that sign Pix messages with a
/// non-exportable `CERTPIA` private key.
pub trait MessageSigner: Send + Sync {
    fn algorithm(&self) -> SigningAlgorithm;

    fn sign(&self, certificate_sha256: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// Low-level cloud KMS signing backend (e.g. AWS KMS, GCP Cloud KMS, Azure Key Vault).
pub trait KmsSigningBackend: Send + Sync {
    fn sign_with_key_id(
        &self,
        key_id: &str,
        algorithm: SigningAlgorithm,
        payload: &[u8],
    ) -> Result<Vec<u8>, SignerError>;
}

/// Cloud KMS [`MessageSigner`] adapter that maps authorized `CERTPIA` certificate
/// fingerprints to non-exportable KMS key identifiers.
pub struct KmsMessageSigner {
    algorithm: SigningAlgorithm,
    key_bindings: HashMap<[u8; 32], String>,
    backend: Arc<dyn KmsSigningBackend>,
}

impl KmsMessageSigner {
    pub fn new(algorithm: SigningAlgorithm, backend: Arc<dyn KmsSigningBackend>) -> Self {
        Self {
            algorithm,
            key_bindings: HashMap::new(),
            backend,
        }
    }

    pub fn bind_key(mut self, certificate_sha256: [u8; 32], kms_key_id: impl Into<String>) -> Self {
        self.key_bindings
            .insert(certificate_sha256, kms_key_id.into());
        self
    }
}

impl MessageSigner for KmsMessageSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    fn sign(&self, certificate_sha256: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.is_empty() {
            return Err(SignerError::EmptyPayload);
        }
        let key_id = self
            .key_bindings
            .get(certificate_sha256)
            .ok_or(SignerError::UnknownKey)?;
        self.backend
            .sign_with_key_id(key_id, self.algorithm, payload)
    }
}

/// PKCS#11 HSM signing adapter (`hsm-pkcs11` feature).
///
/// Signs directly inside the HSM token via `C_Sign` without ever exporting private
/// key material.
#[cfg(feature = "hsm-pkcs11")]
pub mod pkcs11 {
    use super::{MessageSigner, SignerError, SigningAlgorithm};
    use cryptoki::context::{CInitializeArgs, Pkcs11};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, ObjectClass};
    use cryptoki::session::UserType;
    use cryptoki::slot::Slot;
    use cryptoki::types::AuthPin;
    use std::collections::HashMap;
    use std::path::PathBuf;

    #[derive(Debug, Clone)]
    pub struct Pkcs11KeyRef {
        pub label: String,
        pub id: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone)]
    pub struct Pkcs11Config {
        pub module_path: PathBuf,
        pub slot_index: usize,
        pub user_pin: String,
        pub algorithm: SigningAlgorithm,
    }

    pub struct Pkcs11MessageSigner {
        config: Pkcs11Config,
        key_bindings: HashMap<[u8; 32], Pkcs11KeyRef>,
    }

    impl Pkcs11MessageSigner {
        pub fn new(config: Pkcs11Config) -> Self {
            Self {
                config,
                key_bindings: HashMap::new(),
            }
        }

        pub fn bind_key(mut self, certificate_sha256: [u8; 32], key_ref: Pkcs11KeyRef) -> Self {
            self.key_bindings.insert(certificate_sha256, key_ref);
            self
        }

        fn mechanism(&self) -> Mechanism<'static> {
            match self.config.algorithm {
                SigningAlgorithm::RsaPkcs1v15Sha256 => Mechanism::Sha256RsaPkcs,
                SigningAlgorithm::EcdsaP256Sha256 => Mechanism::EcdsaSha256,
                SigningAlgorithm::EcdsaP384Sha384 => Mechanism::EcdsaSha384,
            }
        }
    }

    impl MessageSigner for Pkcs11MessageSigner {
        fn algorithm(&self) -> SigningAlgorithm {
            self.config.algorithm
        }

        fn sign(
            &self,
            certificate_sha256: &[u8; 32],
            payload: &[u8],
        ) -> Result<Vec<u8>, SignerError> {
            if payload.is_empty() {
                return Err(SignerError::EmptyPayload);
            }
            let key_ref = self
                .key_bindings
                .get(certificate_sha256)
                .ok_or(SignerError::UnknownKey)?;

            let pkcs11 = Pkcs11::new(&self.config.module_path)
                .map_err(|err| SignerError::BackendError(format!("load PKCS#11 module: {err}")))?;
            pkcs11
                .initialize(CInitializeArgs::OsThreads)
                .map_err(|err| SignerError::BackendError(format!("init PKCS#11: {err}")))?;

            let slots: Vec<Slot> = pkcs11
                .get_slots_with_token()
                .map_err(|err| SignerError::BackendError(format!("list PKCS#11 slots: {err}")))?;
            let slot = *slots.get(self.config.slot_index).ok_or_else(|| {
                SignerError::BackendError(format!(
                    "PKCS#11 slot index {} out of range",
                    self.config.slot_index
                ))
            })?;

            let session = pkcs11
                .open_ro_session(slot)
                .map_err(|err| SignerError::BackendError(format!("open PKCS#11 session: {err}")))?;
            let pin = AuthPin::new(self.config.user_pin.clone());
            session
                .login(UserType::User, Some(&pin))
                .map_err(|err| SignerError::BackendError(format!("PKCS#11 login: {err}")))?;

            let mut template = vec![
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Sign(true),
                Attribute::Label(key_ref.label.as_bytes().to_vec()),
            ];
            if let Some(id) = &key_ref.id {
                template.push(Attribute::Id(id.clone()));
            }

            let objects = session
                .find_objects(&template)
                .map_err(|err| SignerError::BackendError(format!("find private key: {err}")))?;
            let key_handle = *objects.first().ok_or(SignerError::UnknownKey)?;

            let mechanism = self.mechanism();
            let signature = session
                .sign(&mechanism, key_handle, payload)
                .map_err(|err| SignerError::BackendError(format!("PKCS#11 sign: {err}")))?;

            let _ = session.logout();
            Ok(signature)
        }
    }
}

/// Production AWS KMS `TrentService.Sign` backend (`kms-aws` feature) using
/// AWS Signature Version 4 (`AWS4-HMAC-SHA256`) over HTTPS.
#[cfg(feature = "kms-aws")]
pub mod aws_kms {
    use super::{KmsSigningBackend, SignerError, SigningAlgorithm};
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use rustls::crypto::aws_lc_rs;
    use rustls_pki_types::CertificateDer;
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    use ureq::Agent;

    type HmacSha256 = Hmac<Sha256>;
    const MAX_KMS_RESPONSE_BYTES: u64 = 1024 * 1024;

    #[derive(Debug, Clone)]
    pub struct AwsKmsConfig {
        /// AWS region (e.g. `"sa-east-1"`).
        pub region: String,
        /// AWS IAM access key ID.
        pub access_key_id: String,
        /// AWS IAM secret access key.
        pub secret_access_key: String,
        /// Optional AWS STS session token for IAM role credentials.
        pub session_token: Option<String>,
        /// Optional custom HTTPS endpoint URL (defaults to `https://kms.<region>.amazonaws.com`).
        pub endpoint_url: Option<String>,
        /// PEM-encoded server CA certificates for pinning AWS / custom KMS TLS endpoints.
        pub server_ca_certs_pem: Vec<u8>,
        /// Strict end-to-end timeout; operations fail closed if exceeded.
        pub timeout: Duration,
    }

    pub struct AwsKmsSigningBackend {
        agent: Agent,
        region: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        endpoint_url: String,
        host_header: String,
    }

    #[derive(Serialize)]
    struct KmsSignRequest<'a> {
        #[serde(rename = "KeyId")]
        key_id: &'a str,
        #[serde(rename = "Message")]
        message: String,
        #[serde(rename = "MessageType")]
        message_type: &'static str,
        #[serde(rename = "SigningAlgorithm")]
        signing_algorithm: &'static str,
    }

    #[derive(Deserialize)]
    struct KmsSignResponse {
        #[serde(rename = "Signature")]
        signature: String,
        #[serde(rename = "SigningAlgorithm")]
        signing_algorithm: String,
    }

    impl AwsKmsSigningBackend {
        pub fn new(config: AwsKmsConfig) -> Result<Self, SignerError> {
            if config.timeout.is_zero() {
                return Err(SignerError::BackendError(
                    "AWS KMS timeout must be non-zero".into(),
                ));
            }
            if config.region.trim().is_empty()
                || config.access_key_id.trim().is_empty()
                || config.secret_access_key.trim().is_empty()
            {
                return Err(SignerError::BackendError(
                    "AWS KMS region and credentials must not be empty".into(),
                ));
            }

            let endpoint_url = config
                .endpoint_url
                .unwrap_or_else(|| format!("https://kms.{}.amazonaws.com", config.region));
            let validated_uri = arkhe_core::egress::validate_ureq_endpoint(&endpoint_url, true)
                .map_err(|err| {
                    SignerError::BackendError(format!("AWS KMS endpoint_url rejected: {err}"))
                })?;
            if !validated_uri
                .scheme_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("https"))
            {
                return Err(SignerError::BackendError(
                    "AWS KMS endpoint_url must use https://".into(),
                ));
            }
            let host_header = super::extract_host_header(&endpoint_url)?;

            let server_roots: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut Cursor::new(&config.server_ca_certs_pem))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| {
                        SignerError::BackendError(format!("parse KMS server CA PEM: {err}"))
                    })?;
            if server_roots.is_empty() {
                return Err(SignerError::BackendError(
                    "KMS server_ca_certs_pem contains no CA certificates".into(),
                ));
            }
            let ureq_roots: Vec<ureq::tls::Certificate<'static>> = server_roots
                .into_iter()
                .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()).to_owned())
                .collect();

            let crypto_provider = Arc::new(aws_lc_rs::default_provider());
            let tls = TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(crypto_provider)
                .root_certs(RootCerts::new_with_certs(&ureq_roots))
                .build();

            let agent_config = Agent::config_builder()
                .tls_config(tls)
                .timeout_global(Some(config.timeout))
                .max_redirects(0)
                .max_redirects_will_error(true)
                .http_status_as_error(false)
                .proxy(None)
                .build();

            Ok(Self {
                agent: arkhe_core::egress::build_hardened_ureq_agent(agent_config, true),
                region: config.region,
                access_key_id: config.access_key_id,
                secret_access_key: config.secret_access_key,
                session_token: config.session_token,
                endpoint_url,
                host_header,
            })
        }

        fn aws_algorithm(algorithm: SigningAlgorithm) -> &'static str {
            match algorithm {
                SigningAlgorithm::RsaPkcs1v15Sha256 => "RSASSA_PKCS1_V1_5_SHA_256",
                SigningAlgorithm::EcdsaP256Sha256 => "ECDSA_SHA_256",
                SigningAlgorithm::EcdsaP384Sha384 => "ECDSA_SHA_384",
            }
        }
    }

    impl KmsSigningBackend for AwsKmsSigningBackend {
        fn sign_with_key_id(
            &self,
            key_id: &str,
            algorithm: SigningAlgorithm,
            payload: &[u8],
        ) -> Result<Vec<u8>, SignerError> {
            if payload.is_empty() {
                return Err(SignerError::EmptyPayload);
            }
            if key_id.trim().is_empty() {
                return Err(SignerError::UnknownKey);
            }

            let aws_alg = Self::aws_algorithm(algorithm);
            let body = serde_json::to_vec(&KmsSignRequest {
                key_id,
                message: BASE64_STANDARD.encode(payload),
                message_type: "RAW",
                signing_algorithm: aws_alg,
            })
            .map_err(|err| SignerError::BackendError(format!("serialize KMS request: {err}")))?;

            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|err| SignerError::BackendError(format!("system clock error: {err}")))?
                .as_secs();
            let (amz_date, date_stamp) = format_sigv4_timestamps(now_secs);
            let payload_hash = hex::encode(Sha256::digest(&body));

            let content_type = "application/x-amz-json-1.1";
            let amz_target = "TrentService.Sign";
            let (canonical_headers, signed_headers) = match &self.session_token {
                Some(token) => (
                    format!(
                        "content-type:{content_type}\nhost:{}\nx-amz-date:{amz_date}\nx-amz-security-token:{token}\nx-amz-target:{amz_target}\n",
                        self.host_header
                    ),
                    "content-type;host;x-amz-date;x-amz-security-token;x-amz-target",
                ),
                None => (
                    format!(
                        "content-type:{content_type}\nhost:{}\nx-amz-date:{amz_date}\nx-amz-target:{amz_target}\n",
                        self.host_header
                    ),
                    "content-type;host;x-amz-date;x-amz-target",
                ),
            };

            let canonical_request =
                format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
            let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
            let credential_scope = format!("{date_stamp}/{}/kms/aws4_request", self.region);
            let string_to_sign =
                format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

            let signing_key = derive_sigv4_signing_key(
                &self.secret_access_key,
                &date_stamp,
                &self.region,
                "kms",
            )?;
            let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
            let authorization = format!(
                "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
                self.access_key_id
            );

            let url = format!("{}/", self.endpoint_url.trim_end_matches('/'));
            let mut req = self
                .agent
                .post(&url)
                .header("Content-Type", content_type)
                .header("X-Amz-Date", &amz_date)
                .header("X-Amz-Target", amz_target)
                .header("Authorization", &authorization);
            if let Some(token) = &self.session_token {
                req = req.header("X-Amz-Security-Token", token);
            }

            let mut response = req
                .send(body.as_slice())
                .map_err(|err| SignerError::BackendError(format!("AWS KMS HTTP error: {err}")))?;
            let status = response.status().as_u16();
            let resp_bytes = response
                .body_mut()
                .with_config()
                .limit(MAX_KMS_RESPONSE_BYTES)
                .read_to_vec()
                .map_err(|err| {
                    SignerError::BackendError(format!("AWS KMS read response body: {err}"))
                })?;

            if status != 200 {
                return Err(SignerError::BackendError(format!(
                    "AWS KMS returned HTTP {status}: {}",
                    String::from_utf8_lossy(&resp_bytes)
                )));
            }

            let parsed: KmsSignResponse = serde_json::from_slice(&resp_bytes).map_err(|err| {
                SignerError::BackendError(format!("parse AWS KMS Sign response: {err}"))
            })?;
            if parsed.signing_algorithm != aws_alg {
                return Err(SignerError::BackendError(format!(
                    "AWS KMS returned algorithm {}, expected {aws_alg}",
                    parsed.signing_algorithm
                )));
            }
            let sig_bytes = BASE64_STANDARD
                .decode(parsed.signature.as_bytes())
                .map_err(|err| {
                    SignerError::BackendError(format!("decode AWS KMS base64 signature: {err}"))
                })?;
            if sig_bytes.is_empty() {
                return Err(SignerError::BackendError(
                    "AWS KMS returned an empty signature".into(),
                ));
            }
            Ok(sig_bytes)
        }
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SignerError> {
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|err| SignerError::BackendError(format!("HMAC init failed: {err}")))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn derive_sigv4_signing_key(
        secret_key: &str,
        date_stamp: &str,
        region: &str,
        service: &str,
    ) -> Result<Vec<u8>, SignerError> {
        let k_date = hmac_sha256(
            format!("AWS4{secret_key}").as_bytes(),
            date_stamp.as_bytes(),
        )?;
        let k_region = hmac_sha256(&k_date, region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, service.as_bytes())?;
        hmac_sha256(&k_service, b"aws4_request")
    }

    fn format_sigv4_timestamps(unix_secs: u64) -> (String, String) {
        let days = (unix_secs / 86_400) as i64;
        let secs_of_day = unix_secs % 86_400;
        let hour = secs_of_day / 3_600;
        let minute = (secs_of_day % 3_600) / 60;
        let second = secs_of_day % 60;

        // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + if month <= 2 { 1 } else { 0 };

        let date_stamp = format!("{year:04}{month:02}{day:02}");
        let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
        (amz_date, date_stamp)
    }
}

/// Vendor-neutral remote `CERTPIA` signing sidecar client (`psp-http` feature).
///
/// Delegates `MessageSigner::sign` to an operator-managed local Unix domain socket
/// or TLS-pinned HTTPS (or loopback-only HTTP) sidecar daemon without linking
/// native PKCS#11 C libraries or vendor-specific cloud KMS SDKs into the gateway binary.
#[cfg(feature = "psp-http")]
pub mod remote {
    use super::{MessageSigner, SignerError, SigningAlgorithm};
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use rustls::crypto::aws_lc_rs;
    use rustls_pki_types::CertificateDer;
    use serde::{Deserialize, Serialize};
    use std::io::Cursor;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    use ureq::Agent;

    const MAX_REMOTE_SIGNER_RESPONSE_BYTES: u64 = 1024 * 1024;

    /// Endpoint of the operator-managed `CERTPIA` signing sidecar.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RemoteSignerEndpoint {
        /// HTTPS URL (requires pinned CA bundle) or loopback-only HTTP URL.
        Url(String),
        /// Local Unix domain socket path (sends HTTP/1.1 `POST /v1/sign`).
        #[cfg(unix)]
        UnixSocket(PathBuf),
    }

    impl RemoteSignerEndpoint {
        /// Parses an endpoint string (`https://...`, loopback `http://...`,
        /// `unix:///path/to/socket`, or an absolute Unix socket path).
        pub fn parse(raw: &str) -> Result<Self, SignerError> {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(SignerError::BackendError(
                    "remote signer endpoint must not be empty".into(),
                ));
            }
            #[cfg(unix)]
            if let Some(path) = trimmed.strip_prefix("unix://") {
                if path.trim().is_empty() {
                    return Err(SignerError::BackendError(
                        "remote signer unix:// endpoint path must not be empty".into(),
                    ));
                }
                return Ok(Self::UnixSocket(PathBuf::from(path)));
            }
            #[cfg(unix)]
            if trimmed.starts_with('/') {
                return Ok(Self::UnixSocket(PathBuf::from(trimmed)));
            }
            if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                return Ok(Self::Url(trimmed.to_owned()));
            }
            Err(SignerError::BackendError(
                "remote signer endpoint must use https://, loopback http://, or unix://".into(),
            ))
        }
    }

    /// Configuration for [`RemoteMessageSigner`].
    #[derive(Debug, Clone)]
    pub struct RemoteSignerConfig {
        pub endpoint: RemoteSignerEndpoint,
        pub algorithm: SigningAlgorithm,
        /// PEM-encoded CA certificates required to pin `https://` sidecar endpoints.
        pub server_ca_certs_pem: Option<Vec<u8>>,
        /// Strict end-to-end timeout; operations fail closed if exceeded.
        pub timeout: Duration,
    }

    enum RemoteTransport {
        Http {
            agent: Agent,
            url: String,
        },
        #[cfg(unix)]
        Unix {
            socket_path: PathBuf,
            timeout: Duration,
        },
    }

    /// [`MessageSigner`] that forwards `CERTPIA` signing payloads to an operator-managed
    /// local Unix socket or TLS-pinned HTTPS signing sidecar.
    pub struct RemoteMessageSigner {
        algorithm: SigningAlgorithm,
        transport: RemoteTransport,
    }

    #[derive(Serialize)]
    struct RemoteSignRequest<'a> {
        certificate_sha256: &'a str,
        algorithm: &'static str,
        payload_b64: String,
    }

    #[derive(Deserialize)]
    struct RemoteSignResponse {
        signature_b64: String,
        #[serde(default)]
        certificate_sha256: Option<String>,
        #[serde(default)]
        algorithm: Option<String>,
    }

    impl RemoteMessageSigner {
        pub fn new(config: RemoteSignerConfig) -> Result<Self, SignerError> {
            if config.timeout.is_zero() {
                return Err(SignerError::BackendError(
                    "remote signer timeout must be non-zero".into(),
                ));
            }

            let transport = match config.endpoint {
                RemoteSignerEndpoint::Url(url) => {
                    let is_https = super::validate_remote_signer_url(&url)?;
                    let _ =
                        arkhe_core::egress::validate_ureq_endpoint(&url, true).map_err(|err| {
                            SignerError::BackendError(format!(
                                "remote signer URL rejected by egress policy: {err}"
                            ))
                        })?;
                    if is_https {
                        let ca_pem = config.server_ca_certs_pem.ok_or_else(|| {
                            SignerError::BackendError(
                                "HTTPS remote signer requires pinned server_ca_certs_pem".into(),
                            )
                        })?;
                        let server_roots: Vec<CertificateDer<'static>> =
                            rustls_pemfile::certs(&mut Cursor::new(&ca_pem))
                                .collect::<Result<Vec<_>, _>>()
                                .map_err(|err| {
                                    SignerError::BackendError(format!(
                                        "parse remote signer CA PEM: {err}"
                                    ))
                                })?;
                        if server_roots.is_empty() {
                            return Err(SignerError::BackendError(
                                "remote signer server_ca_certs_pem contains no CA certificates"
                                    .into(),
                            ));
                        }
                        let ureq_roots: Vec<ureq::tls::Certificate<'static>> = server_roots
                            .into_iter()
                            .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()).to_owned())
                            .collect();

                        #[allow(deprecated)]
                        let crypto_provider = Arc::new(aws_lc_rs::default_provider());
                        let tls = TlsConfig::builder()
                            .provider(TlsProvider::Rustls)
                            .unversioned_rustls_crypto_provider(crypto_provider)
                            .root_certs(RootCerts::new_with_certs(&ureq_roots))
                            .build();

                        let agent_config = Agent::config_builder()
                            .tls_config(tls)
                            .timeout_global(Some(config.timeout))
                            .max_redirects(0)
                            .max_redirects_will_error(true)
                            .http_status_as_error(false)
                            .proxy(None)
                            .build();

                        RemoteTransport::Http {
                            agent: arkhe_core::egress::build_hardened_ureq_agent(
                                agent_config,
                                true,
                            ),
                            url,
                        }
                    } else {
                        let agent_config = Agent::config_builder()
                            .timeout_global(Some(config.timeout))
                            .max_redirects(0)
                            .max_redirects_will_error(true)
                            .http_status_as_error(false)
                            .proxy(None)
                            .build();
                        RemoteTransport::Http {
                            agent: arkhe_core::egress::build_hardened_ureq_agent(
                                agent_config,
                                true,
                            ),
                            url,
                        }
                    }
                }
                #[cfg(unix)]
                RemoteSignerEndpoint::UnixSocket(socket_path) => {
                    if socket_path.as_os_str().is_empty() {
                        return Err(SignerError::BackendError(
                            "remote signer Unix socket path must not be empty".into(),
                        ));
                    }
                    RemoteTransport::Unix {
                        socket_path,
                        timeout: config.timeout,
                    }
                }
            };

            Ok(Self {
                algorithm: config.algorithm,
                transport,
            })
        }

        fn send_request(&self, body: &[u8]) -> Result<(u16, Vec<u8>), SignerError> {
            match &self.transport {
                RemoteTransport::Http { agent, url } => {
                    let mut response = agent
                        .post(url)
                        .header("Content-Type", "application/json")
                        .header("Accept", "application/json")
                        .send(body)
                        .map_err(|err| {
                            SignerError::BackendError(format!("remote signer HTTP error: {err}"))
                        })?;
                    let status = response.status().as_u16();
                    let resp_bytes = response
                        .body_mut()
                        .with_config()
                        .limit(MAX_REMOTE_SIGNER_RESPONSE_BYTES)
                        .read_to_vec()
                        .map_err(|err| {
                            SignerError::BackendError(format!(
                                "remote signer read response body: {err}"
                            ))
                        })?;
                    Ok((status, resp_bytes))
                }
                #[cfg(unix)]
                RemoteTransport::Unix {
                    socket_path,
                    timeout,
                } => send_unix_http_post(socket_path, *timeout, body),
            }
        }
    }

    impl MessageSigner for RemoteMessageSigner {
        fn algorithm(&self) -> SigningAlgorithm {
            self.algorithm
        }

        fn sign(
            &self,
            certificate_sha256: &[u8; 32],
            payload: &[u8],
        ) -> Result<Vec<u8>, SignerError> {
            if payload.is_empty() {
                return Err(SignerError::EmptyPayload);
            }

            let cert_hex = hex::encode(certificate_sha256);
            let alg_label = algorithm_label(self.algorithm);
            let body = serde_json::to_vec(&RemoteSignRequest {
                certificate_sha256: &cert_hex,
                algorithm: alg_label,
                payload_b64: BASE64_STANDARD.encode(payload),
            })
            .map_err(|err| {
                SignerError::BackendError(format!("serialize remote signer request: {err}"))
            })?;

            let (status, resp_bytes) = self.send_request(&body)?;
            if status != 200 {
                return Err(SignerError::BackendError(format!(
                    "remote signer returned HTTP {status}: {}",
                    String::from_utf8_lossy(&resp_bytes)
                )));
            }

            let parsed: RemoteSignResponse =
                serde_json::from_slice(&resp_bytes).map_err(|err| {
                    SignerError::BackendError(format!("parse remote signer response: {err}"))
                })?;
            if let Some(resp_fp) = &parsed.certificate_sha256 {
                if !resp_fp.eq_ignore_ascii_case(&cert_hex) {
                    return Err(SignerError::BackendError(
                        "remote signer returned mismatched certificate_sha256".into(),
                    ));
                }
            }
            if let Some(resp_alg) = &parsed.algorithm {
                if resp_alg != alg_label {
                    return Err(SignerError::BackendError(format!(
                        "remote signer returned algorithm {resp_alg}, expected {alg_label}"
                    )));
                }
            }

            let sig_bytes = BASE64_STANDARD
                .decode(parsed.signature_b64.as_bytes())
                .map_err(|err| {
                    SignerError::BackendError(format!(
                        "decode remote signer base64 signature: {err}"
                    ))
                })?;
            if sig_bytes.is_empty() {
                return Err(SignerError::BackendError(
                    "remote signer returned an empty signature".into(),
                ));
            }
            Ok(sig_bytes)
        }
    }

    pub fn algorithm_label(algorithm: SigningAlgorithm) -> &'static str {
        match algorithm {
            SigningAlgorithm::RsaPkcs1v15Sha256 => "RS256",
            SigningAlgorithm::EcdsaP256Sha256 => "ES256",
            SigningAlgorithm::EcdsaP384Sha384 => "ES384",
        }
    }

    #[cfg(unix)]
    fn send_unix_http_post(
        socket_path: &std::path::Path,
        timeout: Duration,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), SignerError> {
        let mut stream = UnixStream::connect(socket_path).map_err(|err| {
            SignerError::BackendError(format!(
                "connect remote signer Unix socket {}: {err}",
                socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .map_err(|err| {
                SignerError::BackendError(format!("configure Unix socket timeout: {err}"))
            })?;

        let head = format!(
            "POST /v1/sign HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|err| {
                SignerError::BackendError(format!("write remote signer Unix request: {err}"))
            })?;

        let mut raw = Vec::new();
        let max_total = (MAX_REMOTE_SIGNER_RESPONSE_BYTES as usize) + 16 * 1024;
        let mut tmp = [0u8; 4096];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > max_total {
                        return Err(SignerError::BackendError(
                            "remote signer response exceeded size limit".into(),
                        ));
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                Err(err) => {
                    return Err(SignerError::BackendError(format!(
                        "read remote signer Unix response: {err}"
                    )));
                }
            }
        }

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                SignerError::BackendError(
                    "remote signer Unix response missing HTTP header terminator".into(),
                )
            })?;
        let head_str = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
            SignerError::BackendError("remote signer returned non-UTF-8 HTTP headers".into())
        })?;
        let status_line = head_str.lines().next().ok_or_else(|| {
            SignerError::BackendError("remote signer returned empty HTTP response".into())
        })?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                SignerError::BackendError(format!(
                    "remote signer returned invalid HTTP status line: {status_line}"
                ))
            })?;

        Ok((status, raw[header_end + 4..].to_vec()))
    }
}

#[cfg(any(feature = "psp-http", feature = "kms-aws"))]
fn parse_and_validate_signer_url(
    endpoint_url: &str,
    policy: arkhe_core::egress::EgressUrlPolicy,
) -> Result<(url::Url, String, bool), SignerError> {
    if endpoint_url.is_empty()
        || endpoint_url
            .bytes()
            .any(|b| b <= 0x1F || b == 0x7F || b.is_ascii_whitespace())
    {
        return Err(SignerError::BackendError(
            "signer endpoint_url empty or contains control characters".into(),
        ));
    }
    let parsed = url::Url::parse(endpoint_url)
        .map_err(|err| SignerError::BackendError(format!("invalid signer endpoint_url: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SignerError::BackendError(
            "signer endpoint_url must not contain userinfo credentials".into(),
        ));
    }
    if !policy.allow_query_and_fragment && (parsed.query().is_some() || parsed.fragment().is_some())
    {
        return Err(SignerError::BackendError(
            "signer endpoint_url must not contain query or fragment".into(),
        ));
    }

    let scheme = parsed.scheme();
    let is_https = match scheme {
        "https" => true,
        "http" if policy.allow_loopback_http => false,
        _ => {
            return Err(SignerError::BackendError(
                "signer endpoint_url scheme not permitted by egress policy".into(),
            ));
        }
    };

    let (host_str, is_loopback) = match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            let host_lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if host_lower.is_empty() {
                return Err(SignerError::BackendError(
                    "signer endpoint_url missing host".into(),
                ));
            }
            if arkhe_core::egress::is_metadata_hostname(&host_lower) {
                return Err(SignerError::BackendError(format!(
                    "signer endpoint_url metadata host blocked: {host_lower}"
                )));
            }
            let is_localhost = host_lower == "localhost" || host_lower.ends_with(".localhost");
            (domain.to_string(), is_localhost)
        }
        Some(url::Host::Ipv4(v4)) => {
            let ip = std::net::IpAddr::V4(v4);
            arkhe_core::egress::validate_outbound_ip(ip, true)
                .map_err(SignerError::BackendError)?;
            (v4.to_string(), arkhe_core::egress::is_loopback_ip(ip))
        }
        Some(url::Host::Ipv6(v6)) => {
            let ip = std::net::IpAddr::V6(v6);
            arkhe_core::egress::validate_outbound_ip(ip, true)
                .map_err(SignerError::BackendError)?;
            (format!("[{v6}]"), arkhe_core::egress::is_loopback_ip(ip))
        }
        None => {
            return Err(SignerError::BackendError(
                "signer endpoint_url missing host".into(),
            ));
        }
    };

    if !is_https && !is_loopback {
        return Err(SignerError::BackendError(
            "remote signer rejects plain http:// on non-loopback hosts".into(),
        ));
    }

    let host_header = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str,
    };
    Ok((parsed, host_header, is_https))
}

#[cfg(any(feature = "kms-aws", all(test, feature = "psp-http")))]
pub(crate) fn extract_host_header(endpoint_url: &str) -> Result<String, SignerError> {
    let (_, host_header, _) = parse_and_validate_signer_url(
        endpoint_url,
        arkhe_core::egress::EgressUrlPolicy::STRICT_HTTPS_NO_QUERY,
    )?;
    Ok(host_header)
}

#[cfg(feature = "psp-http")]
pub(crate) fn validate_remote_signer_url(endpoint_url: &str) -> Result<bool, SignerError> {
    let (_, _, is_https) = parse_and_validate_signer_url(
        endpoint_url,
        arkhe_core::egress::EgressUrlPolicy::HTTPS_OR_LOOPBACK_HTTP,
    )?;
    Ok(is_https)
}

#[cfg(feature = "psp-http")]
pub use remote::{RemoteMessageSigner, RemoteSignerConfig, RemoteSignerEndpoint};

#[cfg(all(test, feature = "psp-http"))]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_kms_and_remote_signer_disable_redirects_and_reject_ssrf_host() {
        // 1. Valida que extract_host_header rejeita @, ?, #, caracteres de controle e hosts/IPs de metadata/link-local.
        for bad_endpoint in [
            "https://kms.us-east-1.amazonaws.com@169.254.169.254",
            "https://kms.us-east-1.amazonaws.com?x=1",
            "https://kms.us-east-1.amazonaws.com#frag",
            "https://kms.us-east-1.amazonaws.com\r\nX-Injected: 1",
            "https://169.254.169.254",
            "https://[::ffff:169.254.169.254]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
        ] {
            assert!(
                extract_host_header(bad_endpoint).is_err(),
                "extract_host_header deve rejeitar endpoint SSRF/malformado: {bad_endpoint}"
            );
        }

        // 2. Valida que RemoteMessageSigner desabilita redirecionamentos (.max_redirects(0))
        //    contra 302 Location: http://169.254.169.254/ e contra um destino local.
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        target_listener.set_nonblocking(true).unwrap();
        let target_hits_clone = Arc::clone(&target_hits);
        let target_server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while std::time::Instant::now() < deadline {
                if let Ok((mut stream, _)) = target_listener.accept() {
                    target_hits_clone.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let resp_body = serde_json::json!({
                        "signature_b64": BASE64_STANDARD.encode(b"redirected-sig"),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_server = thread::spawn(move || {
            // Primeira requisição: 302 para metadata 169.254.169.254
            if let Ok((mut stream, _)) = redirect_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            }
            // Segunda requisição: 302 para alvo local controlável
            if let Ok((mut stream, _)) = redirect_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/v1/sign\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let signer = RemoteMessageSigner::new(RemoteSignerConfig {
            endpoint: RemoteSignerEndpoint::parse(&format!("http://{redirect_addr}/v1/sign"))
                .unwrap(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            server_ca_certs_pem: None,
            timeout: Duration::from_secs(1),
        })
        .unwrap();

        let err_meta = signer.sign(&[0x11u8; 32], b"pix-payload-meta").expect_err(
            "redirect 302 para http://169.254.169.254/ deve falhar sem seguir redirect",
        );
        assert!(
            matches!(err_meta, SignerError::BackendError(_)),
            "esperado BackendError em redirect 302, obteve {err_meta:?}"
        );

        let err_local = signer
            .sign(&[0x22u8; 32], b"pix-payload-local")
            .expect_err("redirect 302 para alvo local deve falhar sem seguir redirect");
        assert!(
            matches!(err_local, SignerError::BackendError(_)),
            "esperado BackendError em redirect 302, obteve {err_local:?}"
        );

        redirect_server.join().unwrap();
        target_server.join().unwrap();
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "RemoteMessageSigner com .max_redirects(0) não pode seguir redirect 302 para outro destino"
        );
    }
}
