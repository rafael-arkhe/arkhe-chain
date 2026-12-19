#![no_std]
#![forbid(unsafe_code)]

//! Contratos da política raiz imutável `M0` (`M0-I1` a `M0-I6`).
//!
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fases 2+).

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use m1a_crypto::HashDomain;
use m1a_types::{Digest32, M1aError};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico associado ao hash da política raiz `M0`.
pub const POLICY_HASH_DOMAIN: HashDomain = HashDomain::M0Policy;

/// Política raiz imutável `M0` (`M0-I1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRoot {
    pub schema_version: String,
    pub allowed_origins: BTreeSet<String>,
    pub max_ops_per_tx: usize,
    pub max_payload_bytes: usize,
    pub policy_digest: Digest32,
}

/// Decisão binária fail-closed da política `M0` (`M0-I3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
}

/// Contrato de avaliação da política raiz `M0`.
pub trait RootPolicyEvaluator {
    fn evaluate_origin(
        &self,
        policy: &PolicyRoot,
        origin: &str,
        op_count: usize,
        payload_bytes: usize,
    ) -> Result<PolicyDecision, M1aError>;
}
