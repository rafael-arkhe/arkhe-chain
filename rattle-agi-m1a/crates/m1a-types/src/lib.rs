#![no_std]
#![forbid(unsafe_code)]

//! Contratos de tipos canônicos do núcleo `M1-A BeliefState` (`v2.4.0-draft`).
//!
//! Camada L0 (`ARC-06`): nenhuma dependência interna de outros crates do workspace.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Versão normativa do contrato M1-A.
pub const CONTRACT_VERSION: &str = "v2.4.0-draft";

/// Versão canônica de esquema exigida em registros persistidos (`P1-08`).
pub const SCHEMA_VERSION: &str = "m1a.v2.4";

/// Estado honesto da implementação de domínio nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Limite normativo máximo de bytes por frame WAL (`WAL-I6`).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Limite normativo máximo de bytes para `BeliefId` (`M1A-I7`).
pub const MAX_BELIEF_ID_BYTES: usize = 256;

/// Limite normativo máximo de bytes para `ReleaseId` (`WAL-I4`).
pub const MAX_RELEASE_ID_BYTES: usize = 128;

/// Resumo criptográfico SHA-256 de 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest32(pub [u8; 32]);

/// Sequência estritamente monotônica do log canônico (`1..=N`; `0` = vazio).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogSeq(pub u64);

/// Sequência estritamente monotônica dos frames WAL (`1..=M`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalSeq(pub u64);

/// Identificador monotônico de transação.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxId(pub u64);

/// Número de revisão monotônico por `BeliefId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BeliefRevision(pub u64);

/// Identificador canônico de crença (UTF-8 NFC, `1..=256` bytes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BeliefId(pub String);

/// Identificador anti-replay de liberação de transação (`1..=128` bytes ASCII).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseId(pub String);

/// Payload JSON já validado segundo o perfil ACJP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcjpBytes(pub Vec<u8>);

/// Operação canônica sobre `BeliefState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeliefOperation {
    Assert {
        id: BeliefId,
        payload_acjp: AcjpBytes,
    },
    Revise {
        id: BeliefId,
        expected_revision: BeliefRevision,
        payload_acjp: AcjpBytes,
    },
    Retract {
        id: BeliefId,
        expected_revision: BeliefRevision,
    },
}

/// Registro individual mantido em `BeliefState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeliefRecord {
    pub id: BeliefId,
    pub revision: BeliefRevision,
    pub payload_acjp: AcjpBytes,
    pub entry_digest: Digest32,
}

/// Estado canônico determinístico de crenças (`BTreeMap`, sem ordem dependente de hash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeliefState {
    pub last_log_seq: LogSeq,
    pub entries: BTreeMap<BeliefId, BeliefRecord>,
    pub state_root: Digest32,
}

/// Entrada encadeada do log canônico.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: LogSeq,
    pub prev_entry_digest: Digest32,
    pub policy_root: Digest32,
    pub operations: Vec<BeliefOperation>,
    pub entry_digest: Digest32,
}

/// Registro de âncora substituído atomicamente em disco (`COMMIT_PROTOCOL.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorRecord {
    pub schema_version: String,
    pub anchor_seq: LogSeq,
    pub wal_seq: WalSeq,
    pub log_head_digest: Digest32,
    pub state_root: Digest32,
    pub policy_root: Digest32,
    pub anchor_digest: Digest32,
}

/// Cursor de âncora confiável emitido apenas após verificação integral `1..=N` (`M1A-I6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedAnchorCursor {
    pub anchor_seq: LogSeq,
    pub wal_seq: WalSeq,
    pub log_head_digest: Digest32,
    pub state_root: Digest32,
    pub policy_root: Digest32,
}

/// Estados normativos da máquina de estados M1-A (`SPECIFICATION.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineState {
    Init,
    Recovering,
    Ready,
    TxOpen,
    TxPrepared,
    Committed,
    Aborted,
    HaltedFailClosed,
}

/// Taxonomia determinística de erros fail-closed (`M1A-I8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum M1aError {
    NotImplemented,
    HaltedFailClosed,
    InvalidSchemaVersion,
    AcjpViolation,
    PolicyViolation,
    ValidationFailed,
    RevisionConflict,
    RollbackDetected,
    LockContention,
    SymlinkRejected,
    PathTraversalRejected,
    StorageIntegrityError,
    WalCorruption,
    DuplicateReleaseId,
    CannotReleaseCommittedTx,
    CheckpointMismatch,
}
