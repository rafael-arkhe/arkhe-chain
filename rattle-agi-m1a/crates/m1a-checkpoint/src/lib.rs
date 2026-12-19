#![forbid(unsafe_code)]

//! Interface de checkpoints determinísticos não-autoritativos (`ARC-09`, `M1A-I6`).
//!
//! Um checkpoint jamais substitui a verificação integral `1..=N` do log.
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fase 5).

use m1a_crypto::HashDomain;
use m1a_projection::STATE_ROOT_DOMAIN;
use m1a_store::ExclusiveWriteLockGuard;
use m1a_types::{AcjpBytes, BeliefState, Digest32, LogSeq, M1aError, TrustedAnchorCursor};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico de `checkpoint_digest`.
pub const CHECKPOINT_HASH_DOMAIN: HashDomain = HashDomain::Checkpoint;

/// Domínio criptográfico herdado da projeção pura.
pub const CHECKPOINT_STATE_DOMAIN: HashDomain = STATE_ROOT_DOMAIN;

/// Registro de checkpoint vinculado ao cursor confiável (`P1-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub schema_version: String,
    pub anchor_seq: LogSeq,
    pub log_head_digest: Digest32,
    pub state_root: Digest32,
    pub policy_root: Digest32,
    pub canonical_state_acjp: AcjpBytes,
    pub checkpoint_digest: Digest32,
}

/// Contrato de emissão e verificação de checkpoints.
pub trait CheckpointManager {
    fn write_checkpoint<G: ExclusiveWriteLockGuard>(
        &self,
        _guard: &G,
        cursor: &TrustedAnchorCursor,
        state: &BeliefState,
    ) -> Result<CheckpointRecord, M1aError>;

    fn verify_checkpoint(
        &self,
        cursor: &TrustedAnchorCursor,
        checkpoint: &CheckpointRecord,
    ) -> Result<(), M1aError>;
}
