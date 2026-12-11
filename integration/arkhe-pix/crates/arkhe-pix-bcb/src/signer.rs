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
