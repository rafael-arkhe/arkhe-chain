#![deny(unsafe_code)]
//! Camada cognitiva determinística de salvaguardas relacionais e epistêmicas (`arkhe-safety`).
//!
//! Opera estritamente sob `ADR-001` e `ADR-002`: não possui chaves criptográficas,
//! não escreve em `WormGraph` e nunca emite vereditos de autorização do kernel.

pub mod relational_boundary_guard;

pub use relational_boundary_guard::{
    BoundaryAction, BoundaryGuardConfig, BoundaryGuardError, RelationalBoundaryAssessment,
    RelationalBoundaryGuard,
};
