#![no_std]
#![forbid(unsafe_code)]

//! Interface de projeção pura determinística (`ARC-03`, `M1A-I5`).
//!
//! Este crate é `#![no_std]` e possui **zero dependências de I/O**, relógio de parede
//! ou entropia, garantindo pureza mecânica de `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>`.
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fase 4).

use m1a_crypto::HashDomain;
use m1a_types::{BeliefState, Digest32, LogEntry, M1aError};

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
