#![no_std]
#![forbid(unsafe_code)]

//! Interface de projeção pura determinística (`ARC-03`, `M1A-I5`) e contrato
//! do checador de tipos puro simbólico `RattleTerm` (sem dependência neural e sem `f64`).
//!
//! Este crate é `#![no_std]` e possui **zero dependências de I/O**, relógio de parede
//! ou entropia, garantindo pureza mecânica de `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>`
//! e determinismo estrito da verificação simbólica `RattleTerm`.
//! Implementação de domínio de `BeliefState`: `NOT_IMPLEMENTED` (Fase 4).
//! Fronteira epistêmica: `RATTLE / AnTT NOT_RUN`.

extern crate alloc;

use m1a_crypto::HashDomain;
use m1a_types::{
    AgiStateInput, AgiTransitionInput, BeliefState, Digest32, LogEntry, M1aError, RattleTerm,
    RattleTypeError, TypeContext, TypeJudgment,
};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico usado na computação de `belief_state_root`.
pub const STATE_ROOT_DOMAIN: HashDomain = HashDomain::BeliefStateRoot;

/// Contrato puro de transição determinística de `BeliefState` (`ARC-03`).
pub trait PureBeliefProjector {
    fn project_entry(
        &self,
        current: &BeliefState,
        entry: &LogEntry,
    ) -> Result<BeliefState, M1aError>;

    fn compute_state_root(&self, state: &BeliefState) -> Result<Digest32, M1aError>;
}

/// Contrato puro e determinístico do checador de tipos simbólico `RattleTerm`.
///
/// Regras obrigatórias:
/// - Sem dependência neural, sem entropia, sem I/O e sem `f64`;
/// - Fail-closed em qualquer erro de tipo, overflow de ponto fixo ou violação de invariante;
/// - Vereditos preservam explicitamente `RATTLE / AnTT NOT_RUN`.
pub trait RattleTypeChecker {
    fn check_term(
        &self,
        ctx: &TypeContext,
        term: &RattleTerm,
    ) -> Result<TypeJudgment, RattleTypeError>;

    fn eval_agi_state_code(&self, input: AgiStateInput) -> u8;

    fn eval_agi_transition_code(&self, input: AgiTransitionInput) -> u8;
}
