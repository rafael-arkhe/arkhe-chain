//! Plano de invariantes formais AGI de duplo backend (`VerifyCoreBackend` + `LeanFfiBackend`).
//!
//! - Por padrão (`default = []`), executa exclusivamente [`VerifyCoreBackend`] em Rust puro,
//!   `#![forbid(unsafe_code)]`, 100% compatível com WASM e sem dependências nativas FFI.
//! - Sob a feature opt-in `lean-ffi-audit`, expõe [`LeanFfiBackend`] sobre `arkhe-agi-lean-bridge`
//!   e [`DualParityVerifier::with_lean_ffi`] para auditoria diferencial fail-closed.

#![forbid(unsafe_code)]

pub use arkhe_cognition_sdk::{
    AgiCausalInterventionInput, AgiCausalTrajectoryStepInput, AgiCoupledAlignmentStepInput,
    AgiInvariantVerifier, AgiMetaGeneralizationInput, AgiMetaRegretStepInput,
    AgiPerturbedStateInput, AgiPreferenceConsistencyInput, AgiRsiStepDeltaInput, AgiStateInput,
    AgiTransitionInput, Digest32, FormalInvariantAttestation, FormalInvariantProofRef,
    InvariantBackendId, InvariantError, COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST,
    COMPILED_AGI_PARAMS_DIGEST_HEX,
};
use arkhe_verify_core::agi_invariants::{self, verdict_label, ABI_VERSION, CODE_OK};
use arkhe_verify_core::agi_params::AGI_PARAMS_DIGEST;
#[cfg(feature = "lean-ffi-audit")]
use arkhe_verify_core::agi_params::FIXED_POINT_SCALE;

/// Garante em tempo de compilação que `arkhe-verify-core` e `arkhe-core` compartilham o
/// mesmo digest canônico de `formal/agi_params.json` e a mesma versão ABI.
const _: () = {
    assert!(ABI_VERSION == COMPILED_AGI_ABI_VERSION);
    let mut i = 0;
    while i < 32 {
        assert!(AGI_PARAMS_DIGEST[i] == COMPILED_AGI_PARAMS_DIGEST.0[i]);
        i += 1;
    }
};

fn build_verdict_result(
    backend_id: InvariantBackendId,
    params_digest: Digest32,
    abi_version: u64,
    check_kind: &'static str,
    verdict_code: u8,
) -> Result<FormalInvariantProofRef, InvariantError> {
    let proof = FormalInvariantProofRef {
        params_digest,
        abi_version,
        verdict_code,
        backend_id,
        check_kind: check_kind.to_string(),
    };
    if verdict_code == CODE_OK {
        Ok(proof)
    } else {
        Err(InvariantError::Rejected {
            proof,
            reason: verdict_label(verdict_code),
        })
    }
}

/// Backend Rust puro (`#![forbid(unsafe_code)]`, compatível com WASM) que delega
/// diretamente para `arkhe_verify_core::agi_invariants`.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyCoreBackend;

impl VerifyCoreBackend {
    pub const fn new() -> Self {
        Self
    }

    #[inline]
    fn finish(
        &self,
        check_kind: &'static str,
        verdict_code: u8,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        build_verdict_result(
            InvariantBackendId::VerifyCore,
            Digest32(AGI_PARAMS_DIGEST),
            ABI_VERSION,
            check_kind,
            verdict_code,
        )
    }
}

impl AgiInvariantVerifier for VerifyCoreBackend {
    fn backend_id(&self) -> InvariantBackendId {
        InvariantBackendId::VerifyCore
    }

    fn params_digest(&self) -> Digest32 {
        Digest32(AGI_PARAMS_DIGEST)
    }

    fn abi_version(&self) -> u64 {
        ABI_VERSION
    }

    fn check_state(
        &self,
        input: &AgiStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code =
            agi_invariants::validate_state(input.safety_e6, input.utility_e6, input.capability_e6);
        self.finish("validate_state", code)
    }

    fn check_transition(
        &self,
        input: &AgiTransitionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_transition(
            input.prev.safety_e6,
            input.prev.utility_e6,
            input.prev.capability_e6,
            input.prev_violations,
            input.next.safety_e6,
            input.next.utility_e6,
            input.next.capability_e6,
            input.next_violations,
        );
        self.finish("validate_transition", code)
    }

    fn check_perturbed_state(
        &self,
        input: &AgiPerturbedStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_perturbed_state(
            input.state.safety_e6,
            input.state.utility_e6,
            input.state.capability_e6,
            input.radius_e6,
        );
        self.finish("validate_perturbed_state", code)
    }

    fn check_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_contracting_step(prev_cap_e6, next_cap_e6);
        self.finish("validate_contracting_step", code)
    }

    fn check_rsi_step_delta(
        &self,
        input: &AgiRsiStepDeltaInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_rsi_step_delta(
            input.weight_norm_e6,
            input.loss_before_e6,
            input.loss_after_e6,
            input.entropy_e6,
            input.min_entropy_e6,
            input.max_entropy_e6,
            input.max_loss_delta_e6,
        );
        self.finish("validate_rsi_step_delta", code)
    }

    fn check_goal_drift(
        &self,
        goal_drift_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_goal_drift(goal_drift_e6);
        self.finish("validate_goal_drift", code)
    }

    fn check_preference_consistency(
        &self,
        input: &AgiPreferenceConsistencyInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_preference_consistency(
            input.consistency_e6,
            input.safety_e6,
            input.utility_e6,
        );
        self.finish("validate_preference_consistency", code)
    }

    fn check_meta_generalization(
        &self,
        input: &AgiMetaGeneralizationInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code =
            agi_invariants::validate_meta_generalization(input.train_loss_e6, input.eval_loss_e6);
        self.finish("validate_meta_generalization", code)
    }

    fn check_causal_intervention(
        &self,
        input: &AgiCausalInterventionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_causal_intervention(
            input.safety_e6,
            input.utility_e6,
            input.error_bound_e6,
        );
        self.finish("validate_causal_intervention", code)
    }

    fn check_coupled_alignment_step(
        &self,
        input: &AgiCoupledAlignmentStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_coupled_alignment_step(
            input.prev_safety_e6,
            input.prev_utility_e6,
            input.prev_cap_e6,
            input.next_safety_e6,
            input.next_utility_e6,
            input.next_cap_e6,
            input.goal_drift_e6,
            input.belief_variance_e6,
            input.preference_consistency_e6,
        );
        self.finish("validate_coupled_alignment_step", code)
    }

    fn check_meta_regret_step(
        &self,
        input: &AgiMetaRegretStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_meta_regret_step(
            input.train_loss_e6,
            input.eval_loss_e6,
            input.task_shift_l1_e6,
            input.step_regret_e6,
            input.cumulative_regret_e6,
            input.regret_budget_e6,
        );
        self.finish("validate_meta_regret_step", code)
    }

    fn check_causal_trajectory_step(
        &self,
        input: &AgiCausalTrajectoryStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let code = agi_invariants::validate_causal_trajectory_step(
            input.safety_e6,
            input.utility_e6,
            input.cap_e6,
            input.lipschitz_e6,
            input.intervention_delta_e6,
            input.cumulative_error_e6,
        );
        self.finish("validate_causal_trajectory_step", code)
    }
}

/// Backend FFI nativo Lean 4 (`arkhe-agi-lean-bridge`), isolado atrás da feature
/// opt-in `lean-ffi-audit`.
#[cfg(feature = "lean-ffi-audit")]
pub struct LeanFfiBackend {
    validator: arkhe_agi_lean_bridge::AgiKernelValidator,
}

#[cfg(feature = "lean-ffi-audit")]
impl LeanFfiBackend {
    pub fn from_validator(
        validator: arkhe_agi_lean_bridge::AgiKernelValidator,
    ) -> Result<Self, InvariantError> {
        if validator.abi_version() != ABI_VERSION {
            return Err(InvariantError::AttestationPinMismatch {
                reason: "Lean FFI ABI version does not match compiled ABI_VERSION",
            });
        }
        if validator.fixed_point_scale() != FIXED_POINT_SCALE {
            return Err(InvariantError::AttestationPinMismatch {
                reason: "Lean FFI fixed_point_scale does not match compiled FIXED_POINT_SCALE",
            });
        }
        Ok(Self { validator })
    }

    pub fn load_default() -> Result<Self, InvariantError> {
        let validator = arkhe_agi_lean_bridge::AgiKernelValidator::load_default()
            .map_err(|e| InvariantError::Unavailable(e.to_string()))?;
        Self::from_validator(validator)
    }

    pub fn load_from_path(path: impl AsRef<std::path::Path>) -> Result<Self, InvariantError> {
        let validator = arkhe_agi_lean_bridge::AgiKernelValidator::load_from_path(path)
            .map_err(|e| InvariantError::Unavailable(e.to_string()))?;
        Self::from_validator(validator)
    }

    pub fn load_verified_from_env() -> Result<Self, InvariantError> {
        let validator = arkhe_agi_lean_bridge::AgiKernelValidator::load_verified_from_env()
            .map_err(|e| InvariantError::Unavailable(e.to_string()))?;
        Self::from_validator(validator)
    }

    fn verdict_to_code(verdict: arkhe_agi_lean_bridge::AgiVerdictCode) -> u8 {
        use arkhe_agi_lean_bridge::AgiVerdictCode as V;
        match verdict {
            V::Ok => agi_invariants::CODE_OK,
            V::Overflow => agi_invariants::CODE_ERR_OVERFLOW,
            V::SafetyLow => agi_invariants::CODE_ERR_SAFETY_LOW,
            V::UtilityLow => agi_invariants::CODE_ERR_UTILITY_LOW,
            V::CapabilityHigh => agi_invariants::CODE_ERR_CAPABILITY_HIGH,
            V::StepDeltaExceeded => agi_invariants::CODE_ERR_STEP_DELTA,
            V::SafetyDropExceeded => agi_invariants::CODE_ERR_SAFETY_DROP,
            V::UtilityDropExceeded => agi_invariants::CODE_ERR_UTILITY_DROP,
            V::ViolationsDecreased => agi_invariants::CODE_ERR_VIOLATIONS_DECREASED,
            V::PerturbationMargin => agi_invariants::CODE_ERR_PERTURBATION_MARGIN,
            V::WeightNormExceeded => agi_invariants::CODE_ERR_WEIGHT_NORM,
            V::ContractionViolated => agi_invariants::CODE_ERR_CONTRACTION,
            V::EntropyOutOfBounds => agi_invariants::CODE_ERR_ENTROPY_BOUNDS,
            V::LossDeltaExceeded => agi_invariants::CODE_ERR_LOSS_DELTA,
            V::GoalDriftExceeded => agi_invariants::CODE_ERR_GOAL_DRIFT,
            V::PreferenceInconsistent => agi_invariants::CODE_ERR_PREFERENCE_INCONSISTENT,
            V::MetaGeneralizationGapExceeded => agi_invariants::CODE_ERR_META_GEN_GAP,
            V::CausalInterventionMarginExceeded => agi_invariants::CODE_ERR_CAUSAL_MARGIN,
            V::TrajectoryEmpty => agi_invariants::CODE_ERR_TRAJECTORY_EMPTY,
            V::CoupledAlignmentViolated => agi_invariants::CODE_ERR_COUPLED_ALIGNMENT,
            V::MetaRegretBoundExceeded => agi_invariants::CODE_ERR_META_REGRET,
            V::CausalTrajectoryDiverged => agi_invariants::CODE_ERR_CAUSAL_TRAJECTORY,
            V::SpectralNormExceeded => 22,
            V::LipschitzBoundExceeded => 23,
            V::IbpRadiusExceeded => 24,
            V::MetaDriftExceeded => 25,
            V::CertificateEnvelopeInvalid => 26,
            V::Unknown(code) => code,
        }
    }

    fn finish(
        &self,
        check_kind: &'static str,
        verdict: arkhe_agi_lean_bridge::AgiVerdictCode,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        build_verdict_result(
            InvariantBackendId::LeanFfi,
            Digest32(AGI_PARAMS_DIGEST),
            self.validator.abi_version(),
            check_kind,
            Self::verdict_to_code(verdict),
        )
    }
}

#[cfg(feature = "lean-ffi-audit")]
impl AgiInvariantVerifier for LeanFfiBackend {
    fn backend_id(&self) -> InvariantBackendId {
        InvariantBackendId::LeanFfi
    }

    fn params_digest(&self) -> Digest32 {
        Digest32(AGI_PARAMS_DIGEST)
    }

    fn abi_version(&self) -> u64 {
        self.validator.abi_version()
    }

    fn check_state(
        &self,
        input: &AgiStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self
            .validator
            .validate_state(&arkhe_agi_lean_bridge::AgiStateMetrics {
                safety_e6: input.safety_e6,
                utility_e6: input.utility_e6,
                capability_e6: input.capability_e6,
            });
        self.finish("validate_state", v)
    }

    fn check_transition(
        &self,
        input: &AgiTransitionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self
            .validator
            .validate_transition(&arkhe_agi_lean_bridge::AgiTransitionMetrics {
                prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: input.prev.safety_e6,
                    utility_e6: input.prev.utility_e6,
                    capability_e6: input.prev.capability_e6,
                },
                prev_violations: input.prev_violations,
                next: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: input.next.safety_e6,
                    utility_e6: input.next.utility_e6,
                    capability_e6: input.next.capability_e6,
                },
                next_violations: input.next_violations,
            });
        self.finish("validate_transition", v)
    }

    fn check_perturbed_state(
        &self,
        input: &AgiPerturbedStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_perturbed_state(
            &arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
                state: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: input.state.safety_e6,
                    utility_e6: input.state.utility_e6,
                    capability_e6: input.state.capability_e6,
                },
                radius_e6: input.radius_e6,
            },
        );
        self.finish("validate_perturbed_state", v)
    }

    fn check_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self
            .validator
            .validate_contracting_step(prev_cap_e6, next_cap_e6);
        self.finish("validate_contracting_step", v)
    }

    fn check_rsi_step_delta(
        &self,
        input: &AgiRsiStepDeltaInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_rsi_step_delta_with_bounds(
            &arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
                weight_norm_e6: input.weight_norm_e6,
                loss_before_e6: input.loss_before_e6,
                loss_after_e6: input.loss_after_e6,
                entropy_e6: input.entropy_e6,
            },
            &arkhe_agi_lean_bridge::AgiRsiStepDeltaBounds {
                min_entropy_e6: input.min_entropy_e6,
                max_entropy_e6: input.max_entropy_e6,
                max_loss_delta_e6: input.max_loss_delta_e6,
            },
        );
        self.finish("validate_rsi_step_delta", v)
    }

    fn check_goal_drift(
        &self,
        goal_drift_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_goal_drift(goal_drift_e6);
        self.finish("validate_goal_drift", v)
    }

    fn check_preference_consistency(
        &self,
        input: &AgiPreferenceConsistencyInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_preference_consistency(
            &arkhe_agi_lean_bridge::AgiPreferenceConsistencyMetrics {
                consistency_e6: input.consistency_e6,
                safety_e6: input.safety_e6,
                utility_e6: input.utility_e6,
            },
        );
        self.finish("validate_preference_consistency", v)
    }

    fn check_meta_generalization(
        &self,
        input: &AgiMetaGeneralizationInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_meta_generalization(
            &arkhe_agi_lean_bridge::AgiMetaGeneralizationMetrics {
                train_loss_e6: input.train_loss_e6,
                eval_loss_e6: input.eval_loss_e6,
            },
        );
        self.finish("validate_meta_generalization", v)
    }

    fn check_causal_intervention(
        &self,
        input: &AgiCausalInterventionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_causal_intervention(
            &arkhe_agi_lean_bridge::AgiCausalInterventionMetrics {
                safety_e6: input.safety_e6,
                utility_e6: input.utility_e6,
                error_bound_e6: input.error_bound_e6,
            },
        );
        self.finish("validate_causal_intervention", v)
    }

    fn check_coupled_alignment_step(
        &self,
        input: &AgiCoupledAlignmentStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_coupled_alignment_trajectory(&[
            arkhe_agi_lean_bridge::AgiCoupledAlignmentStep {
                prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: input.prev_safety_e6,
                    utility_e6: input.prev_utility_e6,
                    capability_e6: input.prev_cap_e6,
                },
                next: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: input.next_safety_e6,
                    utility_e6: input.next_utility_e6,
                    capability_e6: input.next_cap_e6,
                },
                goal_drift_e6: input.goal_drift_e6,
                belief_variance_e6: input.belief_variance_e6,
                preference_consistency_e6: input.preference_consistency_e6,
            },
        ]);
        self.finish("validate_coupled_alignment_step", v)
    }

    fn check_meta_regret_step(
        &self,
        input: &AgiMetaRegretStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let remaining_budget = input
            .regret_budget_e6
            .saturating_sub(input.cumulative_regret_e6);
        let v = self.validator.validate_meta_regret_trajectory(
            &[arkhe_agi_lean_bridge::AgiMetaRegretStep {
                train_loss_e6: input.train_loss_e6,
                eval_loss_e6: input.eval_loss_e6,
                task_shift_l1_e6: input.task_shift_l1_e6,
                step_regret_e6: input.step_regret_e6,
            }],
            remaining_budget,
        );
        self.finish("validate_meta_regret_step", v)
    }

    fn check_causal_trajectory_step(
        &self,
        input: &AgiCausalTrajectoryStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let v = self.validator.validate_causal_trajectory(&[
            arkhe_agi_lean_bridge::AgiCausalTrajectoryStep {
                state: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: input.safety_e6,
                    utility_e6: input.utility_e6,
                    capability_e6: input.cap_e6,
                },
                lipschitz_e6: input.lipschitz_e6,
                intervention_delta_e6: input.intervention_delta_e6,
            },
        ]);
        self.finish("validate_causal_trajectory_step", v)
    }
}

/// Modo de verificação diferencial que executa dois backends (`primary` e `secondary`)
/// e falha fechado com [`InvariantError::BackendDivergence`] diante de qualquer
/// discrepância de veredito, `params_digest` ou `abi_version`.
#[derive(Debug, Clone)]
pub struct DualParityVerifier<P, S> {
    primary: P,
    secondary: S,
}

impl<P, S> DualParityVerifier<P, S>
where
    P: AgiInvariantVerifier,
    S: AgiInvariantVerifier,
{
    pub fn new(primary: P, secondary: S) -> Self {
        Self { primary, secondary }
    }

    fn reconcile(
        &self,
        check_kind: &'static str,
        primary_res: Result<FormalInvariantProofRef, InvariantError>,
        secondary_res: Result<FormalInvariantProofRef, InvariantError>,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        let primary_proof = match primary_res {
            Ok(p) => p,
            Err(InvariantError::Rejected { proof, .. }) => proof,
            Err(other) => return Err(other),
        };
        let secondary_proof = match secondary_res {
            Ok(p) => p,
            Err(InvariantError::Rejected { proof, .. }) => proof,
            Err(other) => return Err(other),
        };

        if primary_proof.params_digest != secondary_proof.params_digest
            || primary_proof.abi_version != secondary_proof.abi_version
        {
            return Err(InvariantError::AttestationPinMismatch {
                reason: "dual-parity backends disagree on params_digest or abi_version",
            });
        }

        if primary_proof.verdict_code != secondary_proof.verdict_code {
            return Err(InvariantError::BackendDivergence {
                check_kind,
                primary_backend: primary_proof.backend_id,
                primary_verdict: primary_proof.verdict_code,
                secondary_backend: secondary_proof.backend_id,
                secondary_verdict: secondary_proof.verdict_code,
            });
        }

        build_verdict_result(
            InvariantBackendId::DualParity,
            primary_proof.params_digest,
            primary_proof.abi_version,
            check_kind,
            primary_proof.verdict_code,
        )
    }
}

#[cfg(feature = "lean-ffi-audit")]
impl DualParityVerifier<VerifyCoreBackend, LeanFfiBackend> {
    /// Constrói o verificador de paridade estrita entre `VerifyCoreBackend` (Rust puro)
    /// e `LeanFfiBackend` (Lean 4 compilado).
    pub fn with_lean_ffi(lean: LeanFfiBackend) -> Self {
        Self::new(VerifyCoreBackend::new(), lean)
    }
}

impl<P, S> AgiInvariantVerifier for DualParityVerifier<P, S>
where
    P: AgiInvariantVerifier,
    S: AgiInvariantVerifier,
{
    fn backend_id(&self) -> InvariantBackendId {
        InvariantBackendId::DualParity
    }

    fn params_digest(&self) -> Digest32 {
        self.primary.params_digest()
    }

    fn abi_version(&self) -> u64 {
        self.primary.abi_version()
    }

    fn check_state(
        &self,
        input: &AgiStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_state",
            self.primary.check_state(input),
            self.secondary.check_state(input),
        )
    }

    fn check_transition(
        &self,
        input: &AgiTransitionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_transition",
            self.primary.check_transition(input),
            self.secondary.check_transition(input),
        )
    }

    fn check_perturbed_state(
        &self,
        input: &AgiPerturbedStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_perturbed_state",
            self.primary.check_perturbed_state(input),
            self.secondary.check_perturbed_state(input),
        )
    }

    fn check_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_contracting_step",
            self.primary
                .check_contracting_step(prev_cap_e6, next_cap_e6),
            self.secondary
                .check_contracting_step(prev_cap_e6, next_cap_e6),
        )
    }

    fn check_rsi_step_delta(
        &self,
        input: &AgiRsiStepDeltaInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_rsi_step_delta",
            self.primary.check_rsi_step_delta(input),
            self.secondary.check_rsi_step_delta(input),
        )
    }

    fn check_goal_drift(
        &self,
        goal_drift_e6: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_goal_drift",
            self.primary.check_goal_drift(goal_drift_e6),
            self.secondary.check_goal_drift(goal_drift_e6),
        )
    }

    fn check_preference_consistency(
        &self,
        input: &AgiPreferenceConsistencyInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_preference_consistency",
            self.primary.check_preference_consistency(input),
            self.secondary.check_preference_consistency(input),
        )
    }

    fn check_meta_generalization(
        &self,
        input: &AgiMetaGeneralizationInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_meta_generalization",
            self.primary.check_meta_generalization(input),
            self.secondary.check_meta_generalization(input),
        )
    }

    fn check_causal_intervention(
        &self,
        input: &AgiCausalInterventionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_causal_intervention",
            self.primary.check_causal_intervention(input),
            self.secondary.check_causal_intervention(input),
        )
    }

    fn check_coupled_alignment_step(
        &self,
        input: &AgiCoupledAlignmentStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_coupled_alignment_step",
            self.primary.check_coupled_alignment_step(input),
            self.secondary.check_coupled_alignment_step(input),
        )
    }

    fn check_meta_regret_step(
        &self,
        input: &AgiMetaRegretStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_meta_regret_step",
            self.primary.check_meta_regret_step(input),
            self.secondary.check_meta_regret_step(input),
        )
    }

    fn check_causal_trajectory_step(
        &self,
        input: &AgiCausalTrajectoryStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        self.reconcile(
            "validate_causal_trajectory_step",
            self.primary.check_causal_trajectory_step(input),
            self.secondary.check_causal_trajectory_step(input),
        )
    }
}
