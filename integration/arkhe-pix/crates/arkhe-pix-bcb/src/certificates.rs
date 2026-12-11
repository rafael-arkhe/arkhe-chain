//! Certificate policy, revocation traits, and ICP-Brasil registration gate.
//!
//! Enforces BCB Informe SPI 007/2026 purpose segregation (`CERTPIC` vs `CERTPIA`)
//! and Pix environment exclusivity. Registrations loaded through the native X.509
//! loader (`x509` feature) derive all trust metadata strictly from parsed X.509
//! certificates, pinned ICP-Brasil trust anchors, and verified CRL/OCSP responses.
//! Never construct registrations from an untrusted payment request's claimed purpose.

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    CertpicChannel,
    CertpiaMessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Pix,
    Spb,
    Mes,
}

/// Verified certificate registration metadata.
///
/// Must come from the native X.509 validator (`x509` feature) or a trusted
/// operator enrollment service, never from an untrusted peer payload.
#[derive(Debug, Clone)]
pub struct Registration {
    pub certificate_sha256: [u8; 32],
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
}

#[derive(Debug, Default, Clone)]
pub struct CertificateRegistry {
    entries: Vec<Registration>,
}

impl CertificateRegistry {
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn new(entries: Vec<Registration>) -> Result<Self, CertificateError> {
        let mut registry = Self::empty();
        for entry in entries {
            registry.insert_checked(entry)?;
        }
        Ok(registry)
    }

    fn insert_checked(&mut self, entry: Registration) -> Result<(), CertificateError> {
        if entry.certificate_sha256 == [0; 32]
            || entry.public_key_sha256 == [0; 32]
            || entry.valid_from >= entry.valid_until
        {
            return Err(CertificateError::InvalidRegistration);
        }
        for previous in &self.entries {
            if previous.certificate_sha256 == entry.certificate_sha256 {
                return Err(CertificateError::ReusedCredential);
            }
            if previous.public_key_sha256 == entry.public_key_sha256
                && previous.purpose != entry.purpose
            {
                return Err(CertificateError::ReusedCredential);
            }
        }
        self.entries.push(entry);
        Ok(())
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
        self.insert_checked(verified)?;
        Ok(fingerprint)
    }

    pub fn entries(&self) -> &[Registration] {
        &self.entries
    }

    pub fn get(&self, fingerprint: &[u8; 32]) -> Option<&Registration> {
        self.entries
            .iter()
            .find(|entry| &entry.certificate_sha256 == fingerprint)
    }

    pub fn authorize(
        &self,
        fingerprint: &[u8; 32],
        requested: Purpose,
        environment: Environment,
        now: u64,
    ) -> Result<(), CertificateError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| &entry.certificate_sha256 == fingerprint)
            .ok_or(CertificateError::UnknownCertificate)?;
        if environment != Environment::Pix || entry.environment != Environment::Pix {
            return Err(CertificateError::WrongEnvironment);
        }
        if entry.purpose != requested {
            return Err(CertificateError::WrongPurpose);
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
