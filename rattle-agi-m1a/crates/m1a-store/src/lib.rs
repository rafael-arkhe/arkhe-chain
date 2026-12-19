#![forbid(unsafe_code)]

//! Interface de armazenamento físico seguro (`ARC-07`, `ARC-08`, `COMMIT_PROTOCOL.md`).
//!
//! Encapsula `exclusive_write_lock`, proteção anti-symlink/TOCTOU e substituição atômica
//! de âncora (`temp -> fsync -> rename -> dir fsync`).
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fase 3).

use m1a_crypto::HashDomain;
use m1a_types::{AnchorRecord, M1aError};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico associado ao resumo da âncora persistida.
pub const ANCHOR_HASH_DOMAIN: HashDomain = HashDomain::Anchor;

/// Guarda RAII representando posse exclusiva de `exclusive_write_lock` (`TX-I1`).
pub trait ExclusiveWriteLockGuard {}

/// Contrato de armazenamento físico seguro da subárvore M1-A.
pub trait AtomicStore {
    type LockGuard: ExclusiveWriteLockGuard;

    fn acquire_exclusive_write_lock(&self) -> Result<Self::LockGuard, M1aError>;

    fn write_anchor_atomic(
        &self,
        _guard: &Self::LockGuard,
        anchor: &AnchorRecord,
    ) -> Result<(), M1aError>;

    fn read_anchor(&self) -> Result<Option<AnchorRecord>, M1aError>;
}
