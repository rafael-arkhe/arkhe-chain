#![no_std]
#![forbid(unsafe_code)]

//! Interface de validação pré-WAL (`ARC-05`, `M1A-I1..I8`, `M0-I1..I6`).
//!
//! Nunca acessa `m1a-store`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log`.
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fase 4).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use m0_root_policy::PolicyRoot;
use m1a_crypto::HashDomain;
use m1a_projection::{RattleTypeChecker, STATE_ROOT_DOMAIN};
use m1a_types::{
    AgiStateInput, AgiTransitionInput, BeliefOperation, BeliefState, LeanExportArtifact,
    LeanParityReport, M1aError, RattleTerm, RattleTypeError, TypeContext,
};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio de referência da projeção validada.
pub const VALIDATED_STATE_DOMAIN: HashDomain = STATE_ROOT_DOMAIN;

/// Proposta submetida para admissão no portão de validação.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionProposal {
    pub origin: String,
    pub operations: Vec<BeliefOperation>,
}

/// Contrato do portão de validação determinística pré-WAL.
pub trait TransitionValidator {
    fn validate_proposal(
        &self,
        policy: &PolicyRoot,
        current_state: &BeliefState,
        proposal: &TransitionProposal,
    ) -> Result<(), M1aError>;
}

/// Contrato da ponte determinística de exportação e paridade com `formal/lean-llm-agi`.
///
/// Regras obrigatórias (`AGI-I8`, `ARC-10`):
/// - Só exporta termos previamente aprovados por `RattleTypeChecker` (fail-closed);
/// - Verifica paridade determinística de códigos de veredito `AGIKernel.lean`;
/// - Preserva explicitamente a fronteira `RATTLE / AnTT NOT_RUN`.
pub trait LeanLlmAgiBridge {
    fn export_checked_term<C: RattleTypeChecker>(
        &self,
        checker: &C,
        ctx: &TypeContext,
        term: &RattleTerm,
    ) -> Result<LeanExportArtifact, RattleTypeError>;

    fn verify_state_parity<C: RattleTypeChecker>(
        &self,
        checker: &C,
        input: AgiStateInput,
        expected_lean_code: u8,
    ) -> Result<LeanParityReport, RattleTypeError>;

    fn verify_transition_parity<C: RattleTypeChecker>(
        &self,
        checker: &C,
        input: AgiTransitionInput,
        expected_lean_code: u8,
    ) -> Result<LeanParityReport, RattleTypeError>;
}
