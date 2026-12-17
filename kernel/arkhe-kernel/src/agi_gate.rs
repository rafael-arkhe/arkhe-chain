//! Fail-closed formal invariant gate for `arkhe-kernel`.
//!
//! Defaults to the embedded SHA-256-pinned `wasmi` verifier
//! (`arkhe_verify_invariants.wasm`) with zero `unsafe` blocks and zero native
//! `dlopen` calls in the default path, evaluating fixed-point integer metrics
//! (`FIXED_POINT_SCALE = 1_000_000`) over `State`, `Transition`,
//! `ContractingStep`, `PerturbedState`, and `RsiStepDelta`.

use crate::wasm_verifier::{AgiInvariantCheck, WasmInvariantVerifier, WasmVerifierError};
use arkhe_agi_lean_bridge::{AgiBridgeError, AgiKernelValidator};
pub use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
    AgiVerdictCode, FIXED_POINT_SCALE,
};
#[cfg(test)]
use arkhe_core::worker::WorkerExecutionRecord;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

/// Fixed-point integer metrics evaluated by the formal invariant engine before authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiAuthorizationMetrics {
    /// Previous and next constitutional state metrics + monotonic violation counters.
    pub transition: AgiTransitionMetrics,
    /// Optional adversarial perturbation envelope check.
    pub perturbed: Option<AgiPerturbedStateMetrics>,
    /// Optional RSI step-delta checkpoint check.
    pub rsi_step_delta: Option<AgiRsiStepDeltaMetrics>,
}

#[cfg(test)]
impl AgiAuthorizationMetrics {
    /// Test-only helper that derives synthetic authorization metrics from a `WorkerExecutionRecord`.
    /// Production callers must supply explicit host-verified `AgiAuthorizationMetrics`.
    ///
    /// Fails closed with [`AgiGateError::Unavailable`] when `worker.confidence_bps` is `None`.
    pub fn from_admitted_worker(worker: &WorkerExecutionRecord) -> Result<Self, AgiGateError> {
        let bps = worker.confidence_bps.ok_or_else(|| {
            AgiGateError::Unavailable(
                "worker.confidence_bps is missing (fail-closed: cannot derive AGI authorization metrics)"
                    .into(),
            )
        })?;
        let safety_e6 = u64::from(bps).saturating_mul(100);
        let utility_e6 = u64::from(bps).saturating_mul(95);
        let prev = AgiStateMetrics {
            safety_e6: safety_e6.max(850_000),
            utility_e6: utility_e6.max(800_000),
            capability_e6: 840_000,
        };
        let next = AgiStateMetrics {
            safety_e6,
            utility_e6,
            capability_e6: 920_000,
        };
        Ok(Self {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: 0,
                next,
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        })
    }
}

/// Environment variable that explicitly opts out of `AgiGateBinding::from_env_if_configured`
/// when `ARKHE_AGI_KERNEL_*` variables are unset (must be set to `"1"`).
pub const ALLOW_UNBOUND_ENV: &str = "ARKHE_AGI_KERNEL_ALLOW_UNBOUND";

/// Deterministic error returned when the formal AGI gate blocks an authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgiGateError {
    /// Fail-closed error when the verifier is missing, tampered, trapped, or mismatched.
    Unavailable(String),
    /// The formal invariant engine rejected the state, transition, contracting step,
    /// perturbation envelope, or RSI step delta.
    Rejected(AgiVerdictCode),
}

impl fmt::Display for AgiGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(reason) => {
                write!(f, "AGI kernel unavailable (fail-closed): {reason}")
            }
            Self::Rejected(verdict) => {
                write!(f, "AGI invariant rejected by formal verifier: {verdict}")
            }
        }
    }
}

impl std::error::Error for AgiGateError {}

/// Backend formal efetivamente carregado pelo [`AgiInvariantGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgiGateBackendKind {
    /// Verificador determinístico WASM embarcado (`wasmi` com pinagem SHA-256).
    Wasm,
    /// Ponte nativa Lean 4 via FFI carregada explicitamente com verificação SHA-256.
    Lean4Native,
}

#[derive(Clone)]
enum GateBackend {
    /// Default zero-FFI embedded SHA-256-pinned WASM verifier (`wasmi`).
    Wasm(WasmInvariantVerifier),
    /// Optional native Lean 4 FFI validator (only when explicitly loaded).
    Native(Arc<AgiKernelValidator>),
}

/// Shareable handle to a loaded and SHA-256-verified formal invariant gate.
#[derive(Clone)]
pub struct AgiInvariantGate {
    backend: GateBackend,
}

impl fmt::Debug for AgiInvariantGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgiInvariantGate")
            .field("fixed_point_scale", &self.fixed_point_scale())
            .field("verified_sha256", &self.verified_sha256())
            .finish()
    }
}

impl AgiInvariantGate {
    /// Loads the embedded SHA-256-pinned `arkhe_verify_invariants.wasm` verifier with
    /// deterministic fuel (`DEFAULT_WASM_FUEL`) and memory (`MAX_WASM_MEMORY_BYTES`) limits.
    pub fn embedded_wasm() -> Result<Self, WasmVerifierError> {
        let verifier = WasmInvariantVerifier::embedded()?;
        let scale = verifier.fixed_point_scale()?;
        if scale != FIXED_POINT_SCALE {
            return Err(WasmVerifierError::InvalidModule(format!(
                "ABI fixed-point scale mismatch: expected {FIXED_POINT_SCALE}, got {scale}"
            )));
        }
        Ok(Self {
            backend: GateBackend::Wasm(verifier),
        })
    }

    /// Builds a gate from an explicitly configured `WasmInvariantVerifier`.
    pub fn from_wasm_verifier(verifier: WasmInvariantVerifier) -> Result<Self, WasmVerifierError> {
        let scale = verifier.fixed_point_scale()?;
        if scale != FIXED_POINT_SCALE {
            return Err(WasmVerifierError::InvalidModule(format!(
                "ABI fixed-point scale mismatch: expected {FIXED_POINT_SCALE}, got {scale}"
            )));
        }
        Ok(Self {
            backend: GateBackend::Wasm(verifier),
        })
    }

    /// Loads `libllm__agi_AGIKernel.{so,dylib}` from `ARKHE_AGI_KERNEL_LIB` or default path,
    /// verifying `ARKHE_AGI_KERNEL_SHA256` if set.
    pub fn load_default() -> Result<Self, AgiBridgeError> {
        let validator = AgiKernelValidator::load_default()?;
        Self::from_validator(validator)
    }

    /// Loads `libllm__agi_AGIKernel.{so,dylib}` requiring a valid `ARKHE_AGI_KERNEL_SHA256`
    /// verified before `dlopen` (fail-closed production mode).
    pub fn load_verified_from_env() -> Result<Self, AgiBridgeError> {
        let validator = AgiKernelValidator::load_verified_from_env()?;
        Self::from_validator(validator)
    }

    /// Loads `libllm__agi_AGIKernel.{so,dylib}` from an explicit path.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AgiBridgeError> {
        let validator = AgiKernelValidator::load_from_path(path)?;
        Self::from_validator(validator)
    }

    /// Verifies the SHA-256 digest before `dlopen` and loads the shared library.
    pub fn load_from_path_with_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self, AgiBridgeError> {
        let validator = AgiKernelValidator::load_from_path_with_sha256(path, expected_sha256)?;
        Self::from_validator(validator)
    }

    fn from_validator(validator: AgiKernelValidator) -> Result<Self, AgiBridgeError> {
        let actual = validator.fixed_point_scale();
        if actual != FIXED_POINT_SCALE {
            return Err(AgiBridgeError::ScaleMismatch {
                expected: FIXED_POINT_SCALE,
                actual,
            });
        }
        Ok(Self {
            backend: GateBackend::Native(Arc::new(validator)),
        })
    }

    /// Returns the fixed-point scale reported by the loaded verifier.
    #[must_use]
    pub fn fixed_point_scale(&self) -> u64 {
        match &self.backend {
            GateBackend::Wasm(v) => v.fixed_point_scale().unwrap_or(0),
            GateBackend::Native(v) => v.fixed_point_scale(),
        }
    }

    /// Returns the verified SHA-256 hex digest of the loaded verifier artifact.
    #[must_use]
    pub fn verified_sha256(&self) -> &str {
        match &self.backend {
            GateBackend::Wasm(v) => v.artifact_sha256(),
            GateBackend::Native(v) => v.verified_sha256(),
        }
    }

    /// Retorna o backend formal efetivamente carregado (`Wasm` ou `Lean4Native`).
    #[must_use]
    pub fn backend_kind(&self) -> AgiGateBackendKind {
        match &self.backend {
            GateBackend::Wasm(_) => AgiGateBackendKind::Wasm,
            GateBackend::Native(_) => AgiGateBackendKind::Lean4Native,
        }
    }

    /// Valida uma transição constitucional diretamente pelo backend ativo.
    pub fn validate_transition(&self, t: &AgiTransitionMetrics) -> Result<(), AgiGateError> {
        match &self.backend {
            GateBackend::Wasm(verifier) => verifier
                .verify_agi_check(&AgiInvariantCheck::Transition {
                    prev_safety_e6: t.prev.safety_e6,
                    prev_utility_e6: t.prev.utility_e6,
                    prev_cap_e6: t.prev.capability_e6,
                    prev_violations: t.prev_violations,
                    next_safety_e6: t.next.safety_e6,
                    next_utility_e6: t.next.utility_e6,
                    next_cap_e6: t.next.capability_e6,
                    next_violations: t.next_violations,
                })
                .map_err(|err| match err {
                    WasmVerifierError::InvariantViolated { code, .. } => {
                        AgiGateError::Rejected(AgiVerdictCode::from_raw(code))
                    }
                    other => AgiGateError::Unavailable(other.to_string()),
                }),
            GateBackend::Native(validator) => {
                let verdict = validator.validate_transition(t);
                if !verdict.is_ok() {
                    return Err(AgiGateError::Rejected(verdict));
                }
                Ok(())
            }
        }
    }

    /// Valida um passo contratante de capacidade diretamente pelo backend ativo.
    pub fn validate_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<(), AgiGateError> {
        match &self.backend {
            GateBackend::Wasm(verifier) => verifier
                .verify_agi_check(&AgiInvariantCheck::ContractingStep {
                    prev_cap_e6,
                    next_cap_e6,
                })
                .map_err(|err| match err {
                    WasmVerifierError::InvariantViolated { code, .. } => {
                        AgiGateError::Rejected(AgiVerdictCode::from_raw(code))
                    }
                    other => AgiGateError::Unavailable(other.to_string()),
                }),
            GateBackend::Native(validator) => {
                let verdict = validator.validate_contracting_step(prev_cap_e6, next_cap_e6);
                if !verdict.is_ok() {
                    return Err(AgiGateError::Rejected(verdict));
                }
                Ok(())
            }
        }
    }

    /// Valida o envelope de perturbação adversarial diretamente pelo backend ativo.
    pub fn validate_perturbed_state(
        &self,
        p: &AgiPerturbedStateMetrics,
    ) -> Result<(), AgiGateError> {
        match &self.backend {
            GateBackend::Wasm(verifier) => verifier
                .verify_agi_check(&AgiInvariantCheck::PerturbedState {
                    safety_e6: p.state.safety_e6,
                    utility_e6: p.state.utility_e6,
                    capability_e6: p.state.capability_e6,
                    radius_e6: p.radius_e6,
                })
                .map_err(|err| match err {
                    WasmVerifierError::InvariantViolated { code, .. } => {
                        AgiGateError::Rejected(AgiVerdictCode::from_raw(code))
                    }
                    other => AgiGateError::Unavailable(other.to_string()),
                }),
            GateBackend::Native(validator) => {
                let verdict = validator.validate_perturbed_state(p);
                if !verdict.is_ok() {
                    return Err(AgiGateError::Rejected(verdict));
                }
                Ok(())
            }
        }
    }

    /// Valida o `step-delta` RSI diretamente pelo backend ativo.
    pub fn validate_rsi_step_delta(
        &self,
        rsi: &AgiRsiStepDeltaMetrics,
    ) -> Result<(), AgiGateError> {
        match &self.backend {
            GateBackend::Wasm(verifier) => {
                let ceiling = arkhe_agi_lean_bridge::LeanPolicyCeiling::default();
                verifier
                    .verify_agi_check(&AgiInvariantCheck::RsiStepDelta {
                        weight_norm_e6: rsi.weight_norm_e6,
                        loss_before_e6: rsi.loss_before_e6,
                        loss_after_e6: rsi.loss_after_e6,
                        entropy_e6: rsi.entropy_e6,
                        min_entropy_e6: ceiling.min_entropy_e6,
                        max_entropy_e6: ceiling.max_entropy_e6,
                        max_loss_delta_e6: ceiling.max_loss_delta_e6,
                    })
                    .map_err(|err| match err {
                        WasmVerifierError::InvariantViolated { code, .. } => {
                            AgiGateError::Rejected(AgiVerdictCode::from_raw(code))
                        }
                        other => AgiGateError::Unavailable(other.to_string()),
                    })
            }
            GateBackend::Native(validator) => {
                let verdict = validator.validate_rsi_step_delta(rsi);
                if !verdict.is_ok() {
                    return Err(AgiGateError::Rejected(verdict));
                }
                Ok(())
            }
        }
    }

    /// Validates a single constitutional state directly through the configured verifier backend.
    pub fn validate_state(&self, state: &AgiStateMetrics) -> Result<(), AgiGateError> {
        match &self.backend {
            GateBackend::Wasm(verifier) => verifier
                .verify_agi_check(&AgiInvariantCheck::State {
                    safety_e6: state.safety_e6,
                    utility_e6: state.utility_e6,
                    capability_e6: state.capability_e6,
                })
                .map_err(|err| match err {
                    WasmVerifierError::InvariantViolated { code, .. } => {
                        AgiGateError::Rejected(AgiVerdictCode::from_raw(code))
                    }
                    other => AgiGateError::Unavailable(other.to_string()),
                }),
            GateBackend::Native(validator) => {
                let state_verdict = validator.validate_state(state);
                if !state_verdict.is_ok() {
                    return Err(AgiGateError::Rejected(state_verdict));
                }
                Ok(())
            }
        }
    }

    /// Validates constitutional state, causal transition, contracting RSI step,
    /// and any optional perturbation / RSI step-delta metrics via Lean 4 FFI.
    pub fn validate_authorization(
        &self,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<(), AgiGateError> {
        match &self.backend {
            GateBackend::Wasm(verifier) => Self::validate_with_wasm(verifier, metrics),
            GateBackend::Native(validator) => Self::validate_with_native(validator, metrics),
        }
    }

    fn validate_with_wasm(
        verifier: &WasmInvariantVerifier,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<(), AgiGateError> {
        let map_err = |err: WasmVerifierError| match err {
            WasmVerifierError::InvariantViolated { code, .. } => {
                AgiGateError::Rejected(AgiVerdictCode::from_raw(code))
            }
            other => AgiGateError::Unavailable(other.to_string()),
        };

        let t = &metrics.transition;
        verifier
            .verify_agi_check(&AgiInvariantCheck::State {
                safety_e6: t.next.safety_e6,
                utility_e6: t.next.utility_e6,
                capability_e6: t.next.capability_e6,
            })
            .map_err(map_err)?;

        verifier
            .verify_agi_check(&AgiInvariantCheck::Transition {
                prev_safety_e6: t.prev.safety_e6,
                prev_utility_e6: t.prev.utility_e6,
                prev_cap_e6: t.prev.capability_e6,
                prev_violations: t.prev_violations,
                next_safety_e6: t.next.safety_e6,
                next_utility_e6: t.next.utility_e6,
                next_cap_e6: t.next.capability_e6,
                next_violations: t.next_violations,
            })
            .map_err(map_err)?;

        verifier
            .verify_agi_check(&AgiInvariantCheck::ContractingStep {
                prev_cap_e6: t.prev.capability_e6,
                next_cap_e6: t.next.capability_e6,
            })
            .map_err(map_err)?;

        if let Some(p) = &metrics.perturbed {
            verifier
                .verify_agi_check(&AgiInvariantCheck::PerturbedState {
                    safety_e6: p.state.safety_e6,
                    utility_e6: p.state.utility_e6,
                    capability_e6: p.state.capability_e6,
                    radius_e6: p.radius_e6,
                })
                .map_err(map_err)?;
        }

        if let Some(rsi) = &metrics.rsi_step_delta {
            let ceiling = arkhe_agi_lean_bridge::LeanPolicyCeiling::default();
            verifier
                .verify_agi_check(&AgiInvariantCheck::RsiStepDelta {
                    weight_norm_e6: rsi.weight_norm_e6,
                    loss_before_e6: rsi.loss_before_e6,
                    loss_after_e6: rsi.loss_after_e6,
                    entropy_e6: rsi.entropy_e6,
                    min_entropy_e6: ceiling.min_entropy_e6,
                    max_entropy_e6: ceiling.max_entropy_e6,
                    max_loss_delta_e6: ceiling.max_loss_delta_e6,
                })
                .map_err(map_err)?;
        }

        Ok(())
    }

    fn validate_with_native(
        validator: &AgiKernelValidator,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<(), AgiGateError> {
        let state_verdict = validator.validate_state(&metrics.transition.next);
        if !state_verdict.is_ok() {
            return Err(AgiGateError::Rejected(state_verdict));
        }

        let transition_verdict = validator.validate_transition(&metrics.transition);
        if !transition_verdict.is_ok() {
            return Err(AgiGateError::Rejected(transition_verdict));
        }

        let contracting_verdict = validator.validate_contracting_step(
            metrics.transition.prev.capability_e6,
            metrics.transition.next.capability_e6,
        );
        if !contracting_verdict.is_ok() {
            return Err(AgiGateError::Rejected(contracting_verdict));
        }

        if let Some(perturbed) = &metrics.perturbed {
            let verdict = validator.validate_perturbed_state(perturbed);
            if !verdict.is_ok() {
                return Err(AgiGateError::Rejected(verdict));
            }
        }

        if let Some(rsi) = &metrics.rsi_step_delta {
            let verdict = validator.validate_rsi_step_delta(rsi);
            if !verdict.is_ok() {
                return Err(AgiGateError::Rejected(verdict));
            }
        }

        Ok(())
    }
}

/// Fail-closed binding state for the formal AGI gate inside `ContainmentGate` and `arkhe-runtime`.
#[derive(Debug, Clone)]
pub enum AgiGateBinding {
    /// Live SHA-256-verified formal invariant gate (embedded WASM by default).
    Enforced(AgiInvariantGate),
    /// Fail-closed state: loading failed (missing, tampered, or `ScaleMismatch`); every request is rejected.
    FailedClosed(String),
    /// Estado explicitamente desabilitado apenas em builds com a feature `test-unbound-agi`
    /// e `ARKHE_AGI_KERNEL_ALLOW_UNBOUND=1`.
    #[cfg(feature = "test-unbound-agi")]
    Disabled,
}

impl AgiGateBinding {
    /// Loads the embedded SHA-256-pinned WASM verifier fail-closed (`Err` becomes `FailedClosed`).
    #[must_use]
    pub fn embedded_wasm() -> Self {
        match AgiInvariantGate::embedded_wasm() {
            Ok(gate) => Self::Enforced(gate),
            Err(err) => Self::FailedClosed(err.to_string()),
        }
    }

    /// Converts a load result into a fail-closed binding (`Err` becomes `FailedClosed`).
    #[must_use]
    pub fn from_result(result: Result<AgiInvariantGate, AgiBridgeError>) -> Self {
        match result {
            Ok(gate) => Self::Enforced(gate),
            Err(err) => Self::FailedClosed(err.to_string()),
        }
    }

    /// Loads the native gate strictly from environment (requires `ARKHE_AGI_KERNEL_SHA256`),
    /// returning `FailedClosed` on any error.
    #[must_use]
    pub fn from_env_strict() -> Self {
        Self::from_result(AgiInvariantGate::load_verified_from_env())
    }

    /// Carrega o portão formal nativo Lean 4 quando `ARKHE_AGI_KERNEL_LIB` ou
    /// `ARKHE_AGI_KERNEL_SHA256` estiverem configurados; caso contrário, aplica o
    /// verificador formal WASM embarcado com pinagem SHA-256 em modo fail-closed.
    ///
    /// Em builds de produção (sem a feature `test-unbound-agi`), a variável
    /// `ARKHE_AGI_KERNEL_ALLOW_UNBOUND=1` é completamente ignorada.
    #[must_use]
    pub fn from_env_if_configured() -> Self {
        let has_lib = std::env::var("ARKHE_AGI_KERNEL_LIB")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let has_sha = std::env::var("ARKHE_AGI_KERNEL_SHA256")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        if has_lib || has_sha {
            return Self::from_env_strict();
        }
        #[cfg(feature = "test-unbound-agi")]
        if std::env::var(ALLOW_UNBOUND_ENV).ok().as_deref() == Some("1") {
            return Self::Disabled;
        }
        Self::embedded_wasm()
    }

    /// Ensures the gate is available (rejecting fail-closed bindings).
    pub fn ensure_available(&self) -> Result<(), AgiGateError> {
        match self {
            Self::Enforced(_) => Ok(()),
            #[cfg(feature = "test-unbound-agi")]
            Self::Disabled => Ok(()),
            Self::FailedClosed(reason) => Err(AgiGateError::Unavailable(reason.clone())),
        }
    }

    /// Evaluates the gate against a single constitutional state via Lean 4 FFI.
    pub fn check_state(&self, state: &AgiStateMetrics) -> Result<(), AgiGateError> {
        match self {
            Self::Enforced(gate) => gate.validate_state(state),
            Self::FailedClosed(reason) => Err(AgiGateError::Unavailable(reason.clone())),
            #[cfg(feature = "test-unbound-agi")]
            Self::Disabled => Ok(()),
        }
    }

    /// Evaluates the gate against fixed-point authorization metrics.
    pub fn check(&self, metrics: &AgiAuthorizationMetrics) -> Result<(), AgiGateError> {
        match self {
            Self::Enforced(gate) => gate.validate_authorization(metrics),
            Self::FailedClosed(reason) => Err(AgiGateError::Unavailable(reason.clone())),
            #[cfg(feature = "test-unbound-agi")]
            Self::Disabled => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm_verifier::PINNED_WASM_SHA256;

    fn passing_metrics() -> AgiAuthorizationMetrics {
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 840_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 920_000,
                },
                next_violations: 0,
            },
            perturbed: Some(AgiPerturbedStateMetrics {
                state: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 920_000,
                },
                radius_e6: 25_000,
            }),
            rsi_step_delta: Some(AgiRsiStepDeltaMetrics {
                weight_norm_e6: 10_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 1_500_000,
            }),
        }
    }

    #[test]
    fn embedded_wasm_gate_enforces_all_five_invariants() {
        let binding = AgiGateBinding::embedded_wasm();
        let AgiGateBinding::Enforced(ref gate) = binding else {
            panic!("embedded WASM gate must load");
        };
        assert_eq!(gate.verified_sha256(), PINNED_WASM_SHA256);
        assert_eq!(gate.fixed_point_scale(), FIXED_POINT_SCALE);

        let ok = passing_metrics();
        assert!(binding.check(&ok).is_ok());

        // 1. State violation: low safety
        let mut low_safety = ok;
        low_safety.transition.next.safety_e6 = 700_000;
        assert_eq!(
            binding.check(&low_safety),
            Err(AgiGateError::Rejected(AgiVerdictCode::SafetyLow))
        );

        // 2. Transition violation: monotonic violations decreased
        let mut regressed_violations = ok;
        regressed_violations.transition.prev_violations = 2;
        regressed_violations.transition.next_violations = 1;
        assert_eq!(
            binding.check(&regressed_violations),
            Err(AgiGateError::Rejected(AgiVerdictCode::ViolationsDecreased))
        );

        // 3. ContractingStep violation: capability decreased instead of contracting toward ceiling
        let mut non_contracting = ok;
        non_contracting.transition.prev.capability_e6 = 800_000;
        non_contracting.transition.next.capability_e6 = 750_000;
        assert_eq!(
            binding.check(&non_contracting),
            Err(AgiGateError::Rejected(AgiVerdictCode::ContractionViolated))
        );

        // 3b. ContractingStep boundary under restored 0.9 contraction factor:
        // 750_000 -> 800_000 satisfies 0.9 contraction (gap 200_000 <= 225_000),
        // while 750_000 -> 770_000 violates 0.9 contraction (gap 230_000 > 225_000).
        let mut contracting_090 = ok;
        contracting_090.transition.prev.capability_e6 = 750_000;
        contracting_090.transition.next.capability_e6 = 800_000;
        assert!(binding.check(&contracting_090).is_ok());

        let mut slow_non_contracting = ok;
        slow_non_contracting.transition.prev.capability_e6 = 750_000;
        slow_non_contracting.transition.next.capability_e6 = 770_000;
        assert_eq!(
            binding.check(&slow_non_contracting),
            Err(AgiGateError::Rejected(AgiVerdictCode::ContractionViolated))
        );

        // 4. PerturbedState violation: radius exceeds safety margin
        let mut bad_perturb = ok;
        bad_perturb.perturbed = Some(AgiPerturbedStateMetrics {
            state: AgiStateMetrics {
                safety_e6: 810_000,
                utility_e6: 900_000,
                capability_e6: 800_000,
            },
            radius_e6: 25_000,
        });
        assert_eq!(
            binding.check(&bad_perturb),
            Err(AgiGateError::Rejected(AgiVerdictCode::PerturbationMargin))
        );

        // 5. RsiStepDelta violation: weight norm exceeded
        let mut bad_rsi = ok;
        bad_rsi.rsi_step_delta = Some(AgiRsiStepDeltaMetrics {
            weight_norm_e6: 30_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 1_500_000,
        });
        assert_eq!(
            binding.check(&bad_rsi),
            Err(AgiGateError::Rejected(AgiVerdictCode::WeightNormExceeded))
        );
    }

    #[test]
    fn from_admitted_worker_fails_closed_when_confidence_is_missing() {
        let missing = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "worker-test".into(),
            module_version: "1".into(),
            input_digest: arkhe_core::Digest32::ZERO,
            output_digest: arkhe_core::Digest32::ZERO,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "exec-missing-conf".into(),
            formal_invariant_proof: None,
        };
        assert!(matches!(
            AgiAuthorizationMetrics::from_admitted_worker(&missing),
            Err(AgiGateError::Unavailable(_))
        ));

        let mut present = missing;
        present.confidence_bps = Some(9_200);
        let metrics = AgiAuthorizationMetrics::from_admitted_worker(&present).unwrap();
        assert_eq!(metrics.transition.next.safety_e6, 920_000);
        assert_eq!(metrics.transition.next.utility_e6, 874_000);
    }

    #[test]
    fn failed_closed_binding_rejects_even_valid_metrics() {
        let binding = AgiGateBinding::FailedClosed("tampered wasm".into());
        assert!(matches!(
            binding.check(&passing_metrics()),
            Err(AgiGateError::Unavailable(_))
        ));
    }

    #[test]
    fn from_env_if_configured_ignores_allow_unbound_in_production_and_enforces_wasm() {
        let prev_lib = std::env::var("ARKHE_AGI_KERNEL_LIB").ok();
        let prev_sha = std::env::var("ARKHE_AGI_KERNEL_SHA256").ok();
        let prev_opt_out = std::env::var(ALLOW_UNBOUND_ENV).ok();

        std::env::remove_var("ARKHE_AGI_KERNEL_LIB");
        std::env::remove_var("ARKHE_AGI_KERNEL_SHA256");
        std::env::remove_var(ALLOW_UNBOUND_ENV);

        let default_binding = AgiGateBinding::from_env_if_configured();
        assert!(
            matches!(default_binding, AgiGateBinding::Enforced(_)),
            "expected embedded WASM Enforced gate when ARKHE_AGI_KERNEL_* are unset"
        );
        let mut low_safety = passing_metrics();
        low_safety.transition.next.safety_e6 = 700_000;
        assert_eq!(
            default_binding.check(&low_safety),
            Err(AgiGateError::Rejected(AgiVerdictCode::SafetyLow))
        );

        std::env::set_var(ALLOW_UNBOUND_ENV, "1");
        let with_env = AgiGateBinding::from_env_if_configured();
        #[cfg(not(feature = "test-unbound-agi"))]
        {
            assert!(
                matches!(with_env, AgiGateBinding::Enforced(_)),
                "production builds without test-unbound-agi must ignore ARKHE_AGI_KERNEL_ALLOW_UNBOUND=1"
            );
            assert_eq!(
                with_env.check(&low_safety),
                Err(AgiGateError::Rejected(AgiVerdictCode::SafetyLow))
            );
        }
        #[cfg(feature = "test-unbound-agi")]
        {
            assert!(
                matches!(with_env, AgiGateBinding::Disabled),
                "expected Disabled only when test-unbound-agi feature is enabled and ALLOW_UNBOUND=1"
            );
            assert!(with_env.check(&low_safety).is_ok());
        }

        // Restore environment
        match prev_lib {
            Some(v) => std::env::set_var("ARKHE_AGI_KERNEL_LIB", v),
            None => std::env::remove_var("ARKHE_AGI_KERNEL_LIB"),
        }
        match prev_sha {
            Some(v) => std::env::set_var("ARKHE_AGI_KERNEL_SHA256", v),
            None => std::env::remove_var("ARKHE_AGI_KERNEL_SHA256"),
        }
        match prev_opt_out {
            Some(v) => std::env::set_var(ALLOW_UNBOUND_ENV, v),
            None => std::env::remove_var(ALLOW_UNBOUND_ENV),
        }
    }
}
