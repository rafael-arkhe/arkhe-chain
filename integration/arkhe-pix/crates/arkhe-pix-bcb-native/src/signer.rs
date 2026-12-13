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

/// Production cloud KMS signing backend (`cloud-kms` feature) using AWS KMS
/// `TrentService.Sign` over HTTPS with AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
///
/// Private keys never leave the cloud KMS boundary. All timeouts, HTTP errors, and
/// malformed responses fail closed.
#[cfg(feature = "cloud-kms")]
pub mod cloud_kms {
    use super::{KmsSigningBackend, SignerError, SigningAlgorithm};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256, Sha384};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use ureq::Agent;

    type HmacSha256 = Hmac<Sha256>;

    #[derive(Debug, Clone)]
    pub struct AwsKmsConfig {
        /// AWS KMS endpoint URL (e.g. `https://kms.sa-east-1.amazonaws.com`).
        pub endpoint_url: String,
        /// AWS region (e.g. `sa-east-1`).
        pub region: String,
        /// AWS access key ID.
        pub access_key_id: String,
        /// AWS secret access key.
        pub secret_access_key: String,
        /// Optional temporary STS session token.
        pub session_token: Option<String>,
        /// Strict end-to-end timeout; requests fail closed if exceeded.
        pub timeout: Duration,
        /// Explicitly allows `http://127.0.0.1` or `http://localhost` for local KMS
        /// sandboxes and tests. Must be `false` in production.
        pub allow_insecure_loopback: bool,
    }

    pub struct AwsKmsSigningBackend {
        config: AwsKmsConfig,
        host: String,
        path: String,
        agent: Agent,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct AwsKmsSignRequest<'a> {
        key_id: &'a str,
        message: String,
        message_type: &'static str,
        signing_algorithm: &'static str,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct AwsKmsSignResponse {
        signature: String,
    }

    impl AwsKmsSigningBackend {
        pub fn new(config: AwsKmsConfig) -> Result<Self, SignerError> {
            if config.timeout.is_zero() {
                return Err(SignerError::BackendError(
                    "KMS timeout must be non-zero".into(),
                ));
            }
            if config.region.trim().is_empty()
                || config.access_key_id.trim().is_empty()
                || config.secret_access_key.trim().is_empty()
            {
                return Err(SignerError::BackendError(
                    "KMS region, access_key_id, and secret_access_key must be non-empty".into(),
                ));
            }

            let is_https = config.endpoint_url.starts_with("https://");
            let is_loopback_http = config.endpoint_url.starts_with("http://127.0.0.1")
                || config.endpoint_url.starts_with("http://localhost");
            if !is_https && !(config.allow_insecure_loopback && is_loopback_http) {
                return Err(SignerError::BackendError(
                    "KMS endpoint_url must use https://".into(),
                ));
            }

            let without_scheme = config
                .endpoint_url
                .strip_prefix("https://")
                .or_else(|| config.endpoint_url.strip_prefix("http://"))
                .ok_or_else(|| SignerError::BackendError("invalid KMS endpoint URL".into()))?;
            let (host, path) = match without_scheme.split_once('/') {
                Some((h, p)) => (h.to_string(), format!("/{p}")),
                None => (without_scheme.to_string(), "/".to_string()),
            };
            if host.is_empty() {
                return Err(SignerError::BackendError(
                    "KMS endpoint URL missing host".into(),
                ));
            }

            let agent_config = Agent::config_builder()
                .timeout_global(Some(config.timeout))
                .http_status_as_error(false)
                .build();
            Ok(Self {
                config,
                host,
                path,
                agent: Agent::new_with_config(agent_config),
            })
        }

        fn aws_algorithm(algorithm: SigningAlgorithm) -> &'static str {
            match algorithm {
                SigningAlgorithm::RsaPkcs1v15Sha256 => "RSASSA_PKCS1_V1_5_SHA_256",
                SigningAlgorithm::EcdsaP256Sha256 => "ECDSA_SHA_256",
                SigningAlgorithm::EcdsaP384Sha384 => "ECDSA_SHA_384",
            }
        }

        fn compute_digest(algorithm: SigningAlgorithm, payload: &[u8]) -> Vec<u8> {
            match algorithm {
                SigningAlgorithm::RsaPkcs1v15Sha256 | SigningAlgorithm::EcdsaP256Sha256 => {
                    Sha256::digest(payload).to_vec()
                }
                SigningAlgorithm::EcdsaP384Sha384 => Sha384::digest(payload).to_vec(),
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

            let digest = Self::compute_digest(algorithm, payload);
            let req_body = serde_json::to_vec(&AwsKmsSignRequest {
                key_id,
                message: STANDARD.encode(&digest),
                message_type: "DIGEST",
                signing_algorithm: Self::aws_algorithm(algorithm),
            })
            .map_err(|err| SignerError::BackendError(format!("serialize KMS request: {err}")))?;

            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| SignerError::BackendError("system clock before unix epoch".into()))?
                .as_secs();
            let (amz_date, date_stamp) = format_amz_timestamps(now_secs);
            let payload_hash = hex::encode(Sha256::digest(&req_body));
            let target = "TrentService.Sign";
            let content_type = "application/x-amz-json-1.1";

            let (canonical_headers, signed_headers) = if let Some(token) =
                &self.config.session_token
            {
                (
                    format!(
                        "content-type:{content_type}\nhost:{}\nx-amz-date:{amz_date}\nx-amz-security-token:{token}\nx-amz-target:{target}\n",
                        self.host
                    ),
                    "content-type;host;x-amz-date;x-amz-security-token;x-amz-target",
                )
            } else {
                (
                    format!(
                        "content-type:{content_type}\nhost:{}\nx-amz-date:{amz_date}\nx-amz-target:{target}\n",
                        self.host
                    ),
                    "content-type;host;x-amz-date;x-amz-target",
                )
            };

            let canonical_request = format!(
                "POST\n{}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
                self.path
            );
            let credential_scope = format!("{date_stamp}/{}/kms/aws4_request", self.config.region);
            let string_to_sign = format!(
                "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
                hex::encode(Sha256::digest(canonical_request.as_bytes()))
            );

            let signing_key = derive_sigv4_key(
                &self.config.secret_access_key,
                &date_stamp,
                &self.config.region,
                "kms",
            )?;
            let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
            let auth_header = format!(
                "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
                self.config.access_key_id
            );

            let mut req = self
                .agent
                .post(&self.config.endpoint_url)
                .header("Content-Type", content_type)
                .header("X-Amz-Date", &amz_date)
                .header("X-Amz-Target", target)
                .header("Authorization", &auth_header);
            if let Some(token) = &self.config.session_token {
                req = req.header("X-Amz-Security-Token", token);
            }

            let mut response = req.send(req_body.as_slice()).map_err(|err| {
                SignerError::BackendError(format!("KMS HTTP request failed: {err}"))
            })?;
            let status = response.status().as_u16();
            let body = response
                .body_mut()
                .read_to_vec()
                .map_err(|err| SignerError::BackendError(format!("KMS HTTP read failed: {err}")))?;

            if status != 200 {
                return Err(SignerError::BackendError(format!(
                    "KMS returned HTTP {status}: {}",
                    String::from_utf8_lossy(&body)
                )));
            }

            let parsed: AwsKmsSignResponse = serde_json::from_slice(&body).map_err(|err| {
                SignerError::BackendError(format!("invalid KMS Sign JSON response: {err}"))
            })?;
            let sig_bytes = STANDARD
                .decode(parsed.signature.as_bytes())
                .map_err(|err| {
                    SignerError::BackendError(format!("invalid base64 KMS signature: {err}"))
                })?;
            if sig_bytes.is_empty() {
                return Err(SignerError::BackendError(
                    "KMS returned empty signature".into(),
                ));
            }
            Ok(sig_bytes)
        }
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SignerError> {
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|err| SignerError::BackendError(format!("HMAC key error: {err}")))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn derive_sigv4_key(
        secret_key: &str,
        date_stamp: &str,
        region: &str,
        service: &str,
    ) -> Result<Vec<u8>, SignerError> {
        let k_secret = format!("AWS4{secret_key}");
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
        let k_region = hmac_sha256(&k_date, region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, service.as_bytes())?;
        hmac_sha256(&k_service, b"aws4_request")
    }

    /// Formats Unix seconds into `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` UTC strings.
    fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
        let days = (unix_secs / 86_400) as i64;
        let secs_of_day = unix_secs % 86_400;
        let hour = secs_of_day / 3_600;
        let minute = (secs_of_day % 3_600) / 60;
        let second = secs_of_day % 60;

        // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(m <= 2);

        let date_stamp = format!("{year:04}{m:02}{d:02}");
        let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
        (amz_date, date_stamp)
    }
}
