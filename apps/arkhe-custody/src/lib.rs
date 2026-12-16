//! `arkhe-custody`: Dedicated multi-rail cryptographic custody service backed by PostgreSQL.
//!
//! Seals digest-only commitments from `arkhe-ask` (independent of `KAFKA_BROKERS`) across:
//! 1. Signed corpus snapshot checkpoint verification.
//! 2. Remote KMS/HSM Ed25519 checkpoint signing (zero raw private keys in env vars).
//! 3. RFC 3161 TSA timestamping with fresh CRL/OCSP revocation collateral embedded in CMS `SignedData.crls`.
//! 4. Live Sigstore Rekor `hashedrekord` inclusion proofs.
//! 5. Live Bitcoin `OP_RETURN` broadcast via PSBT/HSM signing with offline-verifiable SPV proofs.

pub mod bundle;
pub mod revocation;
pub mod service;
pub mod store;

use thiserror::Error;

/// Errors emitted by `arkhe-custody`.
#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("invalid commitment request: {0}")]
    InvalidRequest(String),
    #[error("snapshot checkpoint verification failed: {0}")]
    SnapshotCheckpoint(String),
    #[error("KMS signing failed: {0}")]
    Kms(String),
    #[error("RFC 3161 TSA failed: {0}")]
    Tsa(String),
    #[error("revocation collateral capture failed: {0}")]
    Revocation(String),
    #[error("Rekor submission/verification failed: {0}")]
    Rekor(String),
    #[error("Bitcoin broadcast/verification failed: {0}")]
    Bitcoin(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("offline verification failed: {0}")]
    Verification(String),
    #[error("not found: {0}")]
    NotFound(String),
}

impl CustodyError {
    /// Stable machine-readable error code (technical English).
    pub fn error_code(&self) -> &'static str {
        match self {
            CustodyError::InvalidRequest(_) => "CUSTODY_INVALID_REQUEST",
            CustodyError::SnapshotCheckpoint(_) => "CUSTODY_SNAPSHOT_CHECKPOINT",
            CustodyError::Kms(_) => "CUSTODY_KMS_FAILED",
            CustodyError::Tsa(_) => "CUSTODY_TSA_FAILED",
            CustodyError::Revocation(_) => "CUSTODY_REVOCATION_FAILED",
            CustodyError::Rekor(_) => "CUSTODY_REKOR_FAILED",
            CustodyError::Bitcoin(_) => "CUSTODY_BITCOIN_FAILED",
            CustodyError::Storage(_) => "CUSTODY_STORAGE_ERROR",
            CustodyError::Verification(_) => "CUSTODY_VERIFICATION_FAILED",
            CustodyError::NotFound(_) => "CUSTODY_NOT_FOUND",
        }
    }

    /// Key in `arkhe-l10n` catalogs for this error variant.
    pub fn l10n_key(&self) -> &'static str {
        match self {
            CustodyError::InvalidRequest(_) => "http.error.CUSTODY_INVALID_REQUEST",
            CustodyError::SnapshotCheckpoint(_) => "http.error.CUSTODY_SNAPSHOT_CHECKPOINT",
            CustodyError::Kms(_) => "http.error.CUSTODY_KMS_FAILED",
            CustodyError::Tsa(_) => "http.error.CUSTODY_TSA_FAILED",
            CustodyError::Revocation(_) => "http.error.CUSTODY_REVOCATION_FAILED",
            CustodyError::Rekor(_) => "http.error.CUSTODY_REKOR_FAILED",
            CustodyError::Bitcoin(_) => "http.error.CUSTODY_BITCOIN_FAILED",
            CustodyError::Storage(_) => "http.error.CUSTODY_STORAGE_ERROR",
            CustodyError::Verification(_) => "http.error.CUSTODY_VERIFICATION_FAILED",
            CustodyError::NotFound(_) => "http.error.CUSTODY_NOT_FOUND",
        }
    }

    /// Underlying detail string carried by this error variant.
    pub fn detail(&self) -> &str {
        match self {
            CustodyError::InvalidRequest(d)
            | CustodyError::SnapshotCheckpoint(d)
            | CustodyError::Kms(d)
            | CustodyError::Tsa(d)
            | CustodyError::Revocation(d)
            | CustodyError::Rekor(d)
            | CustodyError::Bitcoin(d)
            | CustodyError::Storage(d)
            | CustodyError::Verification(d)
            | CustodyError::NotFound(d) => d.as_str(),
        }
    }

    /// Formats the localized user-facing error message for the given `Locale`.
    pub fn localized_message(&self, locale: arkhe_l10n::Locale) -> String {
        arkhe_l10n::t_fmt_for(locale, self.l10n_key(), &[("detail", self.detail())])
    }
}
