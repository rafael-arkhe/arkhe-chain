//! Contratos determinísticos de verificação formal AGI para crates de cognição.
//!
//! Este módulo expõe apenas tipos de dados e a trait [`AgiInvariantVerifier`];
//! não concede qualquer autoridade de assinatura, persistência ou acesso a chaves.

use crate::Digest32;
pub use arkhe_core::agi_params_digest::{
    COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST, COMPILED_AGI_PARAMS_DIGEST_BYTES,
    COMPILED_AGI_PARAMS_DIGEST_HEX, COMPILED_AGI_PARAMS_SCHEMA_VERSION,
};
pub use arkhe_core::worker::{
    FormalInvariantAttestation, FormalInvariantProofRef, InvariantBackendId,
};
use std::fmt;

/// Métricas quantizadas em milionésimos (`1e6`) de um estado constitucional AGI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiStateInput {
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub capability_e6: u64,
}

/// Métricas quantizadas de uma transição causal entre dois estados AGI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiTransitionInput {
    pub prev: AgiStateInput,
    pub prev_violations: u64,
    pub next: AgiStateInput,
    pub next_violations: u64,
}

/// Estado nominal AGI sob envelope de perturbação adversarial `radius_e6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPerturbedStateInput {
    pub state: AgiStateInput,
    pub radius_e6: u64,
}

/// Métricas e limites de um passo `step-delta` de RSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiRsiStepDeltaInput {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

/// Métricas de consistência de preferências multi-objetivo acopladas a segurança e utilidade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPreferenceConsistencyInput {
    pub consistency_e6: u64,
    pub safety_e6: u64,
    pub utility_e6: u64,
}

/// Métricas de lacuna de generalização em meta-aprendizagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaGeneralizationInput {
    pub train_loss_e6: u64,
    pub eval_loss_e6: u64,
}

/// Métricas contrafactuais de intervenção causal `do(X = v)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalInterventionInput {
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub error_bound_e6: u64,
}

/// Passo de trajetória de alinhamento cognitivo acoplado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCoupledAlignmentStepInput {
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_cap_e6: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_cap_e6: u64,
    pub goal_drift_e6: u64,
    pub belief_variance_e6: u64,
    pub preference_consistency_e6: u64,
}

/// Passo de trajetória de arrependimento finito em meta-aprendizagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaRegretStepInput {
    pub train_loss_e6: u64,
    pub eval_loss_e6: u64,
    pub task_shift_l1_e6: u64,
    pub step_regret_e6: u64,
    pub cumulative_regret_e6: u64,
    pub regret_budget_e6: u64,
}

/// Passo de trajetória causal `do` com propagação de erro via constante de Lipschitz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalTrajectoryStepInput {
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub cap_e6: u64,
    pub lipschitz_e6: u64,
    pub intervention_delta_e6: u64,
    pub cumulative_error_e6: u64,
}

/// Erro fail-closed emitido pelo plano de invariantes formais AGI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvariantError {
    /// O backend formal rejeitou a entrada com código de veredito diferente de zero.
    Rejected {
        proof: FormalInvariantProofRef,
        reason: &'static str,
    },
    /// Modo `DualParityVerifier` detectou divergência entre backends formais (fail-closed).
    BackendDivergence {
        check_kind: &'static str,
        primary_backend: InvariantBackendId,
        primary_verdict: u8,
        secondary_backend: InvariantBackendId,
        secondary_verdict: u8,
    },
    /// Atestação incompatível com `params_digest` ou `abi_version` compilados.
    AttestationPinMismatch { reason: &'static str },
    /// Backend formal indisponível ou mal configurado.
    Unavailable(String),
}

impl InvariantError {
    /// Retorna o [`FormalInvariantProofRef`] associado quando houve rejeição formal.
    pub fn proof_ref(&self) -> Option<&FormalInvariantProofRef> {
        match self {
            Self::Rejected { proof, .. } => Some(proof),
            _ => None,
        }
    }
}

impl fmt::Display for InvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { proof, reason } => write!(
                f,
                "invariante formal rejeitado ({}, código={}, backend={}): {}",
                proof.check_kind,
                proof.verdict_code,
                proof.backend_id.as_str(),
                reason
            ),
            Self::BackendDivergence {
                check_kind,
                primary_backend,
                primary_verdict,
                secondary_backend,
                secondary_verdict,
            } => write!(
                f,
                "divergência fail-closed entre backends em {check_kind}: {}={} vs {}={}",
                primary_backend.as_str(),
                primary_verdict,
                secondary_backend.as_str(),
                secondary_verdict
            ),
            Self::AttestationPinMismatch { reason } => {
                write!(f, "falha de pinagem de atestação formal: {reason}")
            }
            Self::Unavailable(msg) => write!(f, "verificador formal indisponível: {msg}"),
        }
    }
}

impl std::error::Error for InvariantError {}

/// Interface unificada de verificação de invariantes formais AGI para crates de cognição.
///
/// Implementações concretas (`VerifyCoreBackend`, `LeanFfiBackend`, `DualParityVerifier`)
/// residem em `arkhe-agi-invariant-plane`.
pub trait AgiInvariantVerifier: Send + Sync {
    fn backend_id(&self) -> InvariantBackendId;
    fn params_digest(&self) -> Digest32;
    fn abi_version(&self) -> u64;

    fn check_state(&self, input: &AgiStateInput) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_transition(
        &self,
        input: &AgiTransitionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_perturbed_state(
        &self,
        input: &AgiPerturbedStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_rsi_step_delta(
        &self,
        input: &AgiRsiStepDeltaInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_goal_drift(&self, goal_drift_e6: u64)
        -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_preference_consistency(
        &self,
        input: &AgiPreferenceConsistencyInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_meta_generalization(
        &self,
        input: &AgiMetaGeneralizationInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_causal_intervention(
        &self,
        input: &AgiCausalInterventionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_coupled_alignment_step(
        &self,
        input: &AgiCoupledAlignmentStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_meta_regret_step(
        &self,
        input: &AgiMetaRegretStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
    fn check_causal_trajectory_step(
        &self,
        input: &AgiCausalTrajectoryStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError>;
}
