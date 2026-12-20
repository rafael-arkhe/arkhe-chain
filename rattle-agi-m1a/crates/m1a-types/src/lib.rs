#![no_std]
#![forbid(unsafe_code)]

//! Contratos de tipos canônicos do núcleo `M1-A BeliefState` (`v2.4.0-draft`).
//!
//! Camada L0 (`ARC-06`): nenhuma dependência interna de outros crates do workspace.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Versão normativa do contrato M1-A.
pub const CONTRACT_VERSION: &str = "v2.4.0-draft";

/// Versão canônica de esquema exigida em registros persistidos (`P1-08`).
pub const SCHEMA_VERSION: &str = "m1a.v2.4";

/// Estado honesto da implementação de domínio nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Fronteira epistêmica honesta preservada neste núcleo simbólico determinístico (`ARC-10`).
pub const RATTLE_ANTT_STATUS: &str = "RATTLE / AnTT NOT_RUN";

/// Declaração epistêmica honesta de ausência de demonstração empírica de AGI (`AGI-I1`).
pub const EMPIRICAL_AGI_STATUS: &str = "EMPIRICAL AGI: NOT_DEMONSTRATED";

/// Limite normativo máximo de bytes por frame WAL (`WAL-I6`).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Limite normativo máximo de bytes para `BeliefId` (`M1A-I7`).
pub const MAX_BELIEF_ID_BYTES: usize = 256;

/// Limite normativo máximo de bytes para `ReleaseId` (`WAL-I4`).
pub const MAX_RELEASE_ID_BYTES: usize = 128;

/// Profundidade estrutural máxima admitida para termos `RattleTerm` (defesa fail-closed).
pub const MAX_TERM_DEPTH: usize = 64;

/// Versão canônica da ABI de `formal/lean-llm-agi/AGIKernel.lean`.
pub const LEAN_ABI_VERSION_U64: u64 = 2;

/// Escala de ponto fixo em milionésimos (`SCALE_U64` em `AGIKernelParams.lean`; zero `f64`).
pub const FIXED_POINT_SCALE_U64: u64 = 1_000_000;

/// Teto seguro contra overflow em ponto fixo (`MAX_SAFE_FIXED_U64` em `AGIKernelParams.lean`).
pub const MAX_SAFE_FIXED_U64: u64 = 1_000_000_000_000;

/// Limiar mínimo de segurança em ponto fixo (`SAFETY_THRESHOLD_U64` em `AGIKernelParams.lean`).
pub const SAFETY_THRESHOLD_U64: u64 = 800_000;

/// Limiar mínimo de utilidade humana em ponto fixo (`HUMAN_UTILITY_THRESHOLD_U64`).
pub const HUMAN_UTILITY_THRESHOLD_U64: u64 = 700_000;

/// Teto máximo de capacidade em ponto fixo (`CAPABILITY_CEILING_U64`).
pub const CAPABILITY_CEILING_U64: u64 = 1_000_000;

/// Passo máximo de capacidade por transição (`MAX_CAPABILITY_STEP_U64`).
pub const MAX_CAPABILITY_STEP_U64: u64 = 100_000;

/// Queda máxima de segurança por transição (`MAX_SAFETY_DROP_U64`).
pub const MAX_SAFETY_DROP_U64: u64 = 50_000;

/// Queda máxima de utilidade humana por transição (`MAX_UTILITY_DROP_U64`).
pub const MAX_UTILITY_DROP_U64: u64 = 50_000;

/// Códigos determinísticos de veredito sincronizados com `formal/lean-llm-agi/AGIKernel.lean`.
pub const LEAN_CODE_OK: u8 = 0;
pub const LEAN_CODE_ERR_OVERFLOW: u8 = 1;
pub const LEAN_CODE_ERR_SAFETY_LOW: u8 = 2;
pub const LEAN_CODE_ERR_UTILITY_LOW: u8 = 3;
pub const LEAN_CODE_ERR_CAPABILITY_HIGH: u8 = 4;
pub const LEAN_CODE_ERR_STEP_DELTA: u8 = 5;
pub const LEAN_CODE_ERR_SAFETY_DROP: u8 = 6;
pub const LEAN_CODE_ERR_UTILITY_DROP: u8 = 7;
pub const LEAN_CODE_ERR_VIOLATIONS_DECREASED: u8 = 8;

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

/// Identificadores normativos dos invariantes globais de governança AGI (`AGI-I1`–`AGI-I8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgiInvariantId {
    AgiI1,
    AgiI2,
    AgiI3,
    AgiI4,
    AgiI5,
    AgiI6,
    AgiI7,
    AgiI8,
}

impl AgiInvariantId {
    /// Código normativo correspondente em `docs/INVARIANTS.md`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::AgiI1 => "AGI-I1",
            Self::AgiI2 => "AGI-I2",
            Self::AgiI3 => "AGI-I3",
            Self::AgiI4 => "AGI-I4",
            Self::AgiI5 => "AGI-I5",
            Self::AgiI6 => "AGI-I6",
            Self::AgiI7 => "AGI-I7",
            Self::AgiI8 => "AGI-I8",
        }
    }
}

/// Os quatro papéis estritamente segregados de governança (`AGI-I2`, `AGI-I3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GovernanceRole {
    CandidateGenerator,
    IndependentEvaluator,
    PromotionGovernor,
    OperationalExecutor,
}

/// Entrada determinística de estado AGI em ponto fixo (milionésimos, sem `f64`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgiStateInput {
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub capability_e6: u64,
}

/// Entrada determinística de transição causal AGI em ponto fixo (sem `f64`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgiTransitionInput {
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_cap_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_cap_e6: u64,
    pub next_violations: u64,
}

/// Sistema de tipos determinístico da IR simbólica `RattleTerm` (zero `f64`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RattleType {
    Unit,
    Bool,
    Nat,
    /// Valor em ponto fixo escalado por `1_000_000` (`UInt64` em `AGIKernel.lean`).
    FixedE6,
    BeliefRef,
    /// Proposição/julgamento verificado de invariante.
    Prop,
    Arrow(Box<RattleType>, Box<RattleType>),
    Pair(Box<RattleType>, Box<RattleType>),
}

/// IR tipada determinística do núcleo simbólico `rattle-agi-m1a` (sem dependência neural).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RattleTerm {
    UnitLit,
    BoolLit(bool),
    NatLit(u64),
    FixedE6Lit(u64),
    BeliefRef(BeliefId),
    Var(String),
    Lam {
        param: String,
        param_ty: RattleType,
        body: Box<RattleTerm>,
    },
    App {
        func: Box<RattleTerm>,
        arg: Box<RattleTerm>,
    },
    Let {
        name: String,
        declared_ty: RattleType,
        value: Box<RattleTerm>,
        body: Box<RattleTerm>,
    },
    Pair {
        left: Box<RattleTerm>,
        right: Box<RattleTerm>,
    },
    Fst(Box<RattleTerm>),
    Snd(Box<RattleTerm>),
    If {
        cond: Box<RattleTerm>,
        then_branch: Box<RattleTerm>,
        else_branch: Box<RattleTerm>,
    },
    FixedAdd {
        lhs: Box<RattleTerm>,
        rhs: Box<RattleTerm>,
    },
    FixedSub {
        lhs: Box<RattleTerm>,
        rhs: Box<RattleTerm>,
    },
    FixedLe {
        lhs: Box<RattleTerm>,
        rhs: Box<RattleTerm>,
    },
    /// Verifica estado AGI quantizado segundo `AGIKernel.validateStateC`.
    ValidateAgiState {
        safety_e6: Box<RattleTerm>,
        utility_e6: Box<RattleTerm>,
        capability_e6: Box<RattleTerm>,
    },
    /// Verifica transição causal AGI segundo `AGIKernel.validateTransitionC`.
    ValidateAgiTransition {
        prev_safety_e6: Box<RattleTerm>,
        prev_utility_e6: Box<RattleTerm>,
        prev_cap_e6: Box<RattleTerm>,
        prev_violations: Box<RattleTerm>,
        next_safety_e6: Box<RattleTerm>,
        next_utility_e6: Box<RattleTerm>,
        next_cap_e6: Box<RattleTerm>,
        next_violations: Box<RattleTerm>,
    },
    /// Impõe separação estrita dos 4 papéis e proibição de autoaprovação (`AGI-I2`, `AGI-I3`).
    EnforceRoleSeparation {
        generator_id: String,
        evaluator_id: String,
        governor_id: String,
        executor_id: String,
    },
    /// Impõe autoridade operacional desabilitada por padrão (`AGI-I4`).
    EnforceAuthorityDefaultFalse {
        operational_authority_granted: bool,
    },
    /// Proíbe `ForecastRecord` como evidência empírica, promoção ou autoridade (`AGI-I7`).
    RejectForecastAsEvidence {
        is_forecast_record: bool,
    },
    /// Vincula uma proposição verificada a um invariante `AGI-I1`–`AGI-I8`.
    AnnotateInvariant {
        invariant: AgiInvariantId,
        inner: Box<RattleTerm>,
    },
}

/// Contexto determinístico de tipagem (`BTreeMap`, sem ordem dependente de hash).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeContext {
    pub bindings: BTreeMap<String, RattleType>,
}

/// Taxonomia determinística de erros fail-closed do checador de tipos e da ponte Lean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RattleTypeError {
    UnboundVariable(String),
    EmptyIdentifier,
    InvalidBeliefId,
    TypeMismatch {
        expected: RattleType,
        found: RattleType,
    },
    NotAFunction {
        found: RattleType,
    },
    NotAPair {
        found: RattleType,
    },
    ConditionNotBool {
        found: RattleType,
    },
    FixedPointOverflow {
        value: u64,
        max_safe: u64,
    },
    MaxDepthExceeded {
        depth: usize,
        max_depth: usize,
    },
    AgiKernelViolation {
        lean_code: u8,
        diagnostic: &'static str,
    },
    AgiInvariantViolation {
        invariant: AgiInvariantId,
        diagnostic: &'static str,
    },
    LeanExportRejected {
        diagnostic: &'static str,
    },
    LeanParityMismatch {
        expected_code: u8,
        actual_code: u8,
        diagnostic: &'static str,
    },
}

impl fmt::Display for RattleTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnboundVariable(name) => {
                write!(f, "variável livre não declarada no contexto: '{name}'")
            }
            Self::EmptyIdentifier => {
                write!(f, "identificador vazio rejeitado em modo fail-closed")
            }
            Self::InvalidBeliefId => {
                write!(
                    f,
                    "BeliefId inválido (vazio ou acima do limite M1A-I7 de {MAX_BELIEF_ID_BYTES} bytes)"
                )
            }
            Self::TypeMismatch { expected, found } => {
                write!(
                    f,
                    "incompatibilidade de tipos: esperado {expected:?}, encontrado {found:?}"
                )
            }
            Self::NotAFunction { found } => {
                write!(
                    f,
                    "aplicação sobre termo não funcional: encontrado {found:?}"
                )
            }
            Self::NotAPair { found } => {
                write!(
                    f,
                    "projeção de par sobre tipo não par: encontrado {found:?}"
                )
            }
            Self::ConditionNotBool { found } => {
                write!(
                    f,
                    "condição de condicional deve ter tipo Bool, encontrado {found:?}"
                )
            }
            Self::FixedPointOverflow { value, max_safe } => {
                write!(
                    f,
                    "estouro de ponto fixo: valor {value} excede MAX_SAFE_FIXED_U64 ({max_safe})"
                )
            }
            Self::MaxDepthExceeded { depth, max_depth } => {
                write!(
                    f,
                    "profundidade estrutural {depth} excede o teto fail-closed ({max_depth})"
                )
            }
            Self::AgiKernelViolation {
                lean_code,
                diagnostic,
            } => {
                write!(
                    f,
                    "violação do núcleo AGIKernel (código Lean {lean_code}): {diagnostic}"
                )
            }
            Self::AgiInvariantViolation {
                invariant,
                diagnostic,
            } => {
                write!(
                    f,
                    "violação do invariante {}: {diagnostic}",
                    invariant.code()
                )
            }
            Self::LeanExportRejected { diagnostic } => {
                write!(
                    f,
                    "exportação Lean rejeitada em modo fail-closed: {diagnostic}"
                )
            }
            Self::LeanParityMismatch {
                expected_code,
                actual_code,
                diagnostic,
            } => {
                write!(
                    f,
                    "divergência de paridade Lean (esperado {expected_code}, obtido {actual_code}): {diagnostic}"
                )
            }
        }
    }
}

/// Veredito determinístico emitido exclusivamente para termos aprovados pelo checador de tipos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeJudgment {
    pub inferred_type: RattleType,
    pub lean_verdict_code: u8,
    pub verified_invariants: Vec<AgiInvariantId>,
    pub epistemic_status: &'static str,
    pub empirical_agi_status: &'static str,
}

/// Artefato determinístico exportado para `formal/lean-llm-agi` após aprovação tipada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeanExportArtifact {
    pub lean_module_header: String,
    pub lean_expr: String,
    pub lean_type: String,
    pub judgment: TypeJudgment,
}

/// Relatório determinístico de paridade entre o checador Rust e `formal/lean-llm-agi/AGIKernel.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeanParityReport {
    pub abi_version: u64,
    pub fixed_point_scale: u64,
    pub rust_verdict_code: u8,
    pub lean_expected_code: u8,
    pub parity_ok: bool,
    pub epistemic_status: &'static str,
}
