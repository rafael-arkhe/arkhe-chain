//! Native ICP-Brasil certificate policy, revocation traits, and registration gate.
//!
//! Enforces BCB Informe SPI 007/2026 purpose segregation (`CERTPIC` vs `CERTPIA`)
//! and Pix environment exclusivity. Verified X.509 certificates are mapped directly
//! into `arkhe_pix_bcb::certificates::Registration` structs so operator gateways and
//! trust brokers share the same canonical registration schema as key-free nodes.

pub use arkhe_pix_bcb::certificates::{Environment, Purpose, Registration};
use thiserror::Error;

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
    ) -> Result<RevocationDecision, NativeCertificateError>;
}

/// Errors produced by native ICP-Brasil X.509 parsing, chain validation,
/// CRL/OCSP revocation verification, and local certificate registry checks.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NativeCertificateError {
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

/// Operator-side registry holding verified [`Registration`] entries produced by
/// native ICP-Brasil X.509 validation or trusted operator enrollment.
#[derive(Debug, Default, Clone)]
pub struct NativeCertificateRegistry {
    entries: Vec<Registration>,
}

impl NativeCertificateRegistry {
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn new(entries: Vec<Registration>) -> Result<Self, NativeCertificateError> {
        let mut registry = Self::empty();
        for entry in entries {
            registry.insert_checked(entry)?;
        }
        Ok(registry)
    }

    fn insert_checked(&mut self, entry: Registration) -> Result<(), NativeCertificateError> {
        if entry.certificate_sha256 == [0; 32]
            || entry.public_key_sha256 == [0; 32]
            || entry.valid_from >= entry.valid_until
        {
            return Err(NativeCertificateError::InvalidRegistration);
        }
        for previous in &self.entries {
            if previous.certificate_sha256 == entry.certificate_sha256 {
                return Err(NativeCertificateError::ReusedCredential);
            }
            if previous.public_key_sha256 == entry.public_key_sha256
                && previous.purpose != entry.purpose
            {
                return Err(NativeCertificateError::ReusedCredential);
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
    ) -> Result<[u8; 32], NativeCertificateError> {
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
    ) -> Result<(), NativeCertificateError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| &entry.certificate_sha256 == fingerprint)
            .ok_or(NativeCertificateError::UnknownCertificate)?;
        if environment != Environment::Pix || entry.environment != Environment::Pix {
            return Err(NativeCertificateError::WrongEnvironment);
        }
        if entry.purpose != requested {
            return Err(NativeCertificateError::WrongPurpose);
        }
        if entry.revoked || now < entry.valid_from || now >= entry.valid_until {
            return Err(NativeCertificateError::InactiveCertificate);
        }
        if !entry.chain_checked || entry.revocation_good_until.is_none_or(|until| now >= until) {
            return Err(NativeCertificateError::TrustNotChecked);
        }
        Ok(())
    }
}
