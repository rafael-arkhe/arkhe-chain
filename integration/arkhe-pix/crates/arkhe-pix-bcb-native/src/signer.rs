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
    use rustls::crypto::ring;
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
            if !endpoint_url.starts_with("https://") {
                return Err(SignerError::BackendError(
                    "AWS KMS endpoint_url must use https://".into(),
                ));
            }
            let host_header = extract_host_header(&endpoint_url)?;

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

            #[allow(deprecated)]
            let crypto_provider = Arc::new(ring::default_provider());
            let tls = TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(crypto_provider)
                .root_certs(RootCerts::new_with_certs(&ureq_roots))
                .build();

            let agent_config = Agent::config_builder()
                .tls_config(tls)
                .timeout_global(Some(config.timeout))
                .http_status_as_error(false)
                .build();

            Ok(Self {
                agent: Agent::new_with_config(agent_config),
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

    fn extract_host_header(endpoint_url: &str) -> Result<String, SignerError> {
        let rest = endpoint_url.strip_prefix("https://").ok_or_else(|| {
            SignerError::BackendError("AWS KMS endpoint_url must use https://".into())
        })?;
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(SignerError::BackendError(
                "AWS KMS endpoint_url missing host".into(),
            ));
        }
        Ok(authority.to_string())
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
