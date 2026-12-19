#![no_std]
#![forbid(unsafe_code)]

//! Contratos criptográficos e ACJP (`ARC-04`, `HASH_PREIMAGES.md`, `ACJP_SPEC.md`).
//!
//! Vetores criptográficos: `POST_FREEZE_VECTOR_PENDING`.
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fases 2+).

extern crate alloc;

use m1a_types::{AcjpBytes, Digest32, M1aError};

/// Prefixo normativo de separação de domínio (`HASH_PREIMAGES.md`).
pub const DOMAIN_PREFIX: &str = "ARKHE-M1A-v2.4:";

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Estado honesto dos vetores criptográficos nas Fases 0–1.
pub const VECTOR_STATUS: &str = "POST_FREEZE_VECTOR_PENDING";

/// Domínios de separação SHA-256 definidos em `HASH_PREIMAGES.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashDomain {
    WalGenesis,
    LogGenesis,
    M0Policy,
    BeliefEntry,
    BeliefStateRoot,
    LogEntry,
    WalFrame,
    TxCommit,
    Anchor,
    Checkpoint,
}

/// Contrato de validação estrita do perfil ACJP (`ACJP_SPEC.md`).
pub trait AcjpValidator {
    fn validate_canonical(&self, raw: &[u8]) -> Result<AcjpBytes, M1aError>;
}

/// Contrato de computação de pré-imagens SHA-256 com separação de domínio (`HASH_PREIMAGES.md`).
pub trait DomainHasher {
    fn hash_fields(&self, domain: HashDomain, fields: &[&[u8]]) -> Result<Digest32, M1aError>;
}
