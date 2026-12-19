#![forbid(unsafe_code)]

//! Interface de transações e Write-Ahead Log (`WAL_SPEC.md`, `WAL-I1..WAL-I8`, `TX-I1..TX-I6`).
//!
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fase 3).

use std::collections::BTreeSet;

use m1a_crypto::HashDomain;
use m1a_store::ExclusiveWriteLockGuard;
use m1a_types::{Digest32, M1aError, ReleaseId, TxId, WalSeq};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico de encadeamento de frames WAL (`WAL-I2`).
pub const WAL_FRAME_DOMAIN: HashDomain = HashDomain::WalFrame;

/// Tipos normativos de frame do WAL (`WAL_SPEC.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalFrameKind {
    Prepare,
    Commit,
    Abort,
    Release,
    CheckpointMarker,
}

/// Cabeçalho lógico de um frame WAL encadeado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalFrameHeader {
    pub schema_version: String,
    pub wal_seq: WalSeq,
    pub prev_frame_tag: Digest32,
    pub tx_id: TxId,
    pub kind: WalFrameKind,
    pub release_id: Option<ReleaseId>,
    pub payload_digest: Digest32,
    pub frame_tag: Digest32,
}

/// Contrato do gerenciador de WAL e ciclo de vida transacional.
pub trait WalTransactionManager {
    fn used_release_ids(&self) -> &BTreeSet<ReleaseId>;

    fn append_prepare<G: ExclusiveWriteLockGuard>(
        &mut self,
        _guard: &G,
        tx_id: TxId,
        entry_digest: Digest32,
    ) -> Result<WalSeq, M1aError>;

    fn append_commit<G: ExclusiveWriteLockGuard>(
        &mut self,
        _guard: &G,
        tx_id: TxId,
        anchor_digest: Digest32,
    ) -> Result<WalSeq, M1aError>;

    fn release_tx<G: ExclusiveWriteLockGuard>(
        &mut self,
        _guard: &G,
        tx_id: TxId,
        release_id: ReleaseId,
    ) -> Result<WalSeq, M1aError>;
}
