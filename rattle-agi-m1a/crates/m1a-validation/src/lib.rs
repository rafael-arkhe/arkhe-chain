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
use m1a_projection::STATE_ROOT_DOMAIN;
use m1a_types::{BeliefOperation, BeliefState, M1aError};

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
