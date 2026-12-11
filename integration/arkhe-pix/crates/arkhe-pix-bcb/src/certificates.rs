//! Certificate policy, trust-broker attestations, revocation traits, and ICP-Brasil registration gate.
//!
//! Enforces BCB Informe SPI 007/2026 purpose segregation (`CERTPIC` vs `CERTPIA`)
//! and Pix environment exclusivity. Registrations may be admitted either via
//! operator-signed [`TrustAttestation`] envelopes verified against pinned Ed25519
//! trust-broker keys, or via the native X.509 ICP-Brasil validator (`x509` feature)
//! which derives trust metadata strictly from parsed X.509 certificates, pinned
//! ICP-Brasil trust anchors, and verified CRL/OCSP responses.
//! Never accept attestations signed by an unpinned key or construct registrations
//! from an untrusted payment request's claimed purpose.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const ATTESTATION_DOMAIN: &[u8] = b"arkhe-pix-bcb:trust-attestation:v1\0";

mod hex_bytes32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom(
                "expected 64 lowercase hexadecimal characters",
            ));
        }
        let decoded = hex::decode(&encoded).map_err(serde::de::Error::custom)?;
        <[u8; 32]>::try_from(decoded)
            .map_err(|_| serde::de::Error::custom("expected exactly 32 bytes"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    CertpicChannel,
    CertpiaMessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    Pix,
    Spb,
    Mes,
}

/// Verified certificate registration metadata.
///
/// Must come from a pinned operator trust-broker attestation or the native X.509
/// validator (`x509` feature), never from an untrusted peer payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    #[serde(with = "hex_bytes32")]
    pub certificate_sha256: [u8; 32],
    #[serde(with = "hex_bytes32")]
    pub public_key_sha256: [u8; 32],
    pub purpose: Purpose,
    pub environment: Environment,
    pub valid_from: u64,
    pub valid_until: u64,
    pub chain_checked: bool,
    pub revocation_good_until: Option<u64>,
    pub revoked: bool,
}

/// Input passed to a [`RevocationChecker`] for a parsed certificate and its issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationCheckInput<'a> {
    pub certificate_sha256: [u8; 32],
    pub certificate_der: &'a [u8],
    pub issuer_der: &'a [u8],
    pub now: u64,
}

/// Result of a verified CRL or OCSP revocation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationDecision {
    pub revoked: bool,
    pub good_until: u64,
}

/// Abstraction for checking certificate revocation status via CRL or OCSP.
///
/// Implementations must fail closed on parse errors, signature mismatches,
/// expired `nextUpdate` windows, unknown OCSP status, or network timeouts.
pub trait RevocationChecker: Send + Sync {
    fn check_revocation(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, CertificateError>;
}

/// A pinned operator Ed25519 verifying key with a validity window to support key rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustBrokerKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl TrustBrokerKey {
    pub fn new(
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<Self, CertificateError> {
        let key_id = key_id.into();
        if key_id.is_empty()
            || key_id.len() > 128
            || key_id.bytes().any(|b| b.is_ascii_control())
            || valid_from >= valid_until
        {
            return Err(CertificateError::InvalidBrokerKeySet);
        }
        Ok(Self {
            key_id,
            verifying_key,
            valid_from,
            valid_until,
        })
    }

    pub fn is_active_at(&self, now: u64) -> bool {
        now >= self.valid_from && now < self.valid_until
    }
}

/// Pinned set of operator trust-broker keys supporting overlapping rotation windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustBrokerKeySet {
    keys: Vec<TrustBrokerKey>,
}

impl TrustBrokerKeySet {
    pub fn new(keys: Vec<TrustBrokerKey>) -> Result<Self, CertificateError> {
        if keys.is_empty() {
            return Err(CertificateError::InvalidBrokerKeySet);
        }
        for (index, key) in keys.iter().enumerate() {
            if key.key_id.is_empty()
                || key.key_id.len() > 128
                || key.key_id.bytes().any(|b| b.is_ascii_control())
                || key.valid_from >= key.valid_until
            {
                return Err(CertificateError::InvalidBrokerKeySet);
            }
            if keys[..index]
                .iter()
                .any(|previous| previous.key_id == key.key_id)
            {
                return Err(CertificateError::InvalidBrokerKeySet);
            }
        }
        Ok(Self { keys })
    }

    pub fn resolve(&self, key_id: &str, now: u64) -> Result<&VerifyingKey, CertificateError> {
        let key = self
            .keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or(CertificateError::UnknownBrokerKey)?;
        if !key.is_active_at(now) {
            return Err(CertificateError::BrokerKeyExpired);
        }
        Ok(&key.verifying_key)
    }
}

/// Canonical payload signed by the operator trust broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAttestationPayload {
    pub broker_key_id: String,
    pub attested_at: u64,
    pub attestation_expires_at: u64,
    pub registration: Registration,
}

impl TrustAttestationPayload {
    pub fn digest(&self) -> Result<[u8; 32], CertificateError> {
        let canonical = serde_jcs::to_vec(self).map_err(|_| CertificateError::Serialization)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(ATTESTATION_DOMAIN);
        hasher.update(&canonical);
        Ok(*hasher.finalize().as_bytes())
    }
}

/// Cryptographically signed envelope binding a `Registration` to a pinned trust-broker key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAttestation {
    pub payload: TrustAttestationPayload,
    pub signature: String,
}

impl TrustAttestation {
    pub fn sign(
        registration: Registration,
        broker_key_id: impl Into<String>,
        attested_at: u64,
        attestation_expires_at: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, CertificateError> {
        let broker_key_id = broker_key_id.into();
        if broker_key_id.is_empty() || attested_at >= attestation_expires_at {
            return Err(CertificateError::AttestationExpired);
        }
        let payload = TrustAttestationPayload {
            broker_key_id,
            attested_at,
            attestation_expires_at,
            registration,
        };
        let digest = payload.digest()?;
        let sig = signing_key.sign(&digest);
        Ok(Self {
            payload,
            signature: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        })
    }

    pub fn verify(
        &self,
        broker_keys: &TrustBrokerKeySet,
        now: u64,
    ) -> Result<(), CertificateError> {
        if self.payload.attested_at >= self.payload.attestation_expires_at
            || now < self.payload.attested_at
            || now >= self.payload.attestation_expires_at
        {
            return Err(CertificateError::AttestationExpired);
        }
        let verifying_key = broker_keys.resolve(&self.payload.broker_key_id, now)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(self.signature.as_bytes())
            .map_err(|_| CertificateError::InvalidAttestationSignature)?;
        if URL_SAFE_NO_PAD.encode(&sig_bytes) != self.signature {
            return Err(CertificateError::InvalidAttestationSignature);
        }
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|_| CertificateError::InvalidAttestationSignature)?;
        let digest = self.payload.digest()?;
        verifying_key
            .verify_strict(&digest, &sig)
            .map_err(|_| CertificateError::InvalidAttestationSignature)?;
        Ok(())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CertificateError {
    #[error("certificate registration is invalid or ambiguous")]
    InvalidRegistration,
    #[error("certificate or key reused across purposes")]
    ReusedCredential,
    #[error("certificate is not registered")]
    UnknownCertificate,
    #[error("certificate is restricted to the Pix environment")]
    WrongEnvironment,
    #[error("CERTPIC cannot sign messages; CERTPIA cannot authenticate a channel")]
    WrongPurpose,
    #[error("certificate chain or current revocation status is not validated")]
    TrustNotChecked,
    #[error("certificate is expired, not yet valid or revoked")]
    InactiveCertificate,
    #[error("malformed X.509 certificate or encoding: {0}")]
    ParseError(String),
    #[error("certificate chain failed ICP-Brasil trust anchor verification: {0}")]
    UntrustedChain(String),
    #[error("certificate key usage or extended key usage violates purpose: {0}")]
    InvalidKeyUsage(String),
    #[error("certificate policy does not satisfy ICP-Brasil Pix requirements: {0}")]
    InvalidPolicy(String),
    #[error("revocation verification failed closed: {0}")]
    RevocationCheckFailed(String),
    #[error("trust-broker key set is empty, malformed or contains duplicate key IDs")]
    InvalidBrokerKeySet,
    #[error("trust-broker key ID is not pinned")]
    UnknownBrokerKey,
    #[error("trust-broker key is expired or not yet valid")]
    BrokerKeyExpired,
    #[error("trust attestation signature is invalid")]
    InvalidAttestationSignature,
    #[error("trust attestation is expired or not yet valid")]
    AttestationExpired,
    #[error("trust attestation canonical serialization failed")]
    Serialization,
}

#[derive(Debug, Clone)]
struct VerifiedEntry {
    registration: Registration,
    attestation_window: Option<(u64, u64)>,
}

#[derive(Debug, Default, Clone)]
pub struct CertificateRegistry {
    entries: Vec<VerifiedEntry>,
}

fn validate_registration_structure(entry: &Registration) -> Result<(), CertificateError> {
    if entry.certificate_sha256 == [0; 32]
        || entry.public_key_sha256 == [0; 32]
        || entry.valid_from >= entry.valid_until
    {
        return Err(CertificateError::InvalidRegistration);
    }
    Ok(())
}

impl CertificateRegistry {
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Builds a registry from trust-broker-signed attestations, failing closed if any
    /// attestation is unsigned, tampered, signed by an unpinned/expired key, or expired.
    pub fn new(
        attestations: Vec<TrustAttestation>,
        broker_keys: &TrustBrokerKeySet,
        now: u64,
    ) -> Result<Self, CertificateError> {
        let mut registry = Self {
            entries: Vec::with_capacity(attestations.len()),
        };
        for attestation in attestations {
            registry.ingest(attestation, broker_keys, now)?;
        }
        Ok(registry)
    }

    /// Builds a registry directly from pre-verified registrations (for example from
    /// an operator enrollment service or native X.509 verification tests).
    pub fn from_registrations(entries: Vec<Registration>) -> Result<Self, CertificateError> {
        let mut registry = Self::empty();
        for entry in entries {
            registry.insert_checked(entry, None)?;
        }
        Ok(registry)
    }

    fn insert_checked(
        &mut self,
        entry: Registration,
        attestation_window: Option<(u64, u64)>,
    ) -> Result<(), CertificateError> {
        validate_registration_structure(&entry)?;
        for previous in &self.entries {
            if previous.registration.certificate_sha256 == entry.certificate_sha256 {
                return Err(CertificateError::ReusedCredential);
            }
            if previous.registration.public_key_sha256 == entry.public_key_sha256
                && previous.registration.purpose != entry.purpose
            {
                return Err(CertificateError::ReusedCredential);
            }
        }
        self.entries.push(VerifiedEntry {
            registration: entry,
            attestation_window,
        });
        Ok(())
    }

    /// Verifies and admits a single signed attestation without dropping existing active
    /// credentials (supporting seamless trust-broker key rotation across overlap windows).
    pub fn ingest(
        &mut self,
        attestation: TrustAttestation,
        broker_keys: &TrustBrokerKeySet,
        now: u64,
    ) -> Result<(), CertificateError> {
        attestation.verify(broker_keys, now)?;
        let window = (
            attestation.payload.attested_at,
            attestation.payload.attestation_expires_at,
        );
        self.insert_checked(attestation.payload.registration, Some(window))
    }

    /// Parses and cryptographically validates a DER or PEM X.509 certificate against
    /// pinned ICP-Brasil trust anchors, key usage extensions, and a revocation checker,
    /// then registers the resulting verified [`Registration`].
    ///
    /// Returns the computed SHA-256 fingerprint of the leaf certificate DER bytes.
    #[cfg(feature = "x509")]
    #[allow(clippy::too_many_arguments)]
    pub fn register_x509(
        &mut self,
        certificate_bytes: &[u8],
        intermediate_chain: &[&[u8]],
        purpose: Purpose,
        environment: Environment,
        anchors: &crate::x509::TrustAnchorStore,
        policy: &crate::x509::IcpBrasilPolicy,
        revocation: &dyn RevocationChecker,
        now: u64,
    ) -> Result<[u8; 32], CertificateError> {
        let verified = crate::x509::verify_certificate_for_registration(
            certificate_bytes,
            intermediate_chain,
            purpose,
            environment,
            anchors,
            policy,
            revocation,
            now,
        )?;
        let fingerprint = verified.certificate_sha256;
        self.insert_checked(verified, None)?;
        Ok(fingerprint)
    }

    /// Refreshes an already-registered certificate's attestation (for example after a
    /// trust-broker key rotation or revocation-window renewal) without changing its
    /// identity, public key, purpose, or environment.
    pub fn refresh(
        &mut self,
        attestation: TrustAttestation,
        broker_keys: &TrustBrokerKeySet,
        now: u64,
    ) -> Result<(), CertificateError> {
        attestation.verify(broker_keys, now)?;
        let updated = attestation.payload.registration;
        validate_registration_structure(&updated)?;
        let existing = self
            .entries
            .iter_mut()
            .find(|e| e.registration.certificate_sha256 == updated.certificate_sha256)
            .ok_or(CertificateError::UnknownCertificate)?;
        if existing.registration.public_key_sha256 != updated.public_key_sha256
            || existing.registration.purpose != updated.purpose
            || existing.registration.environment != updated.environment
        {
            return Err(CertificateError::ReusedCredential);
        }
        existing.registration = updated;
        existing.attestation_window = Some((
            attestation.payload.attested_at,
            attestation.payload.attestation_expires_at,
        ));
        Ok(())
    }

    pub fn get(&self, fingerprint: &[u8; 32]) -> Option<&Registration> {
        self.entries
            .iter()
            .find(|entry| &entry.registration.certificate_sha256 == fingerprint)
            .map(|entry| &entry.registration)
    }

    pub fn authorize(
        &self,
        fingerprint: &[u8; 32],
        requested: Purpose,
        environment: Environment,
        now: u64,
    ) -> Result<(), CertificateError> {
        let verified = self
            .entries
            .iter()
            .find(|entry| &entry.registration.certificate_sha256 == fingerprint)
            .ok_or(CertificateError::UnknownCertificate)?;
        let entry = &verified.registration;
        if environment != Environment::Pix || entry.environment != Environment::Pix {
            return Err(CertificateError::WrongEnvironment);
        }
        if entry.purpose != requested {
            return Err(CertificateError::WrongPurpose);
        }
        if let Some((attested_at, attestation_expires_at)) = verified.attestation_window {
            if now < attested_at || now >= attestation_expires_at {
                return Err(CertificateError::AttestationExpired);
            }
        }
        if entry.revoked || now < entry.valid_from || now >= entry.valid_until {
            return Err(CertificateError::InactiveCertificate);
        }
        if !entry.chain_checked || entry.revocation_good_until.is_none_or(|until| now >= until) {
            return Err(CertificateError::TrustNotChecked);
        }
        Ok(())
    }
}
