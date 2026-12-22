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
pub mod worker;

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
    #[error("idempotency conflict: {0}")]
    IdempotencyConflict(String),
}
