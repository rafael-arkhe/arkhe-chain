//! Fail-closed Lean 4 `AGIKernel` formal invariant gate for `arkhe-kernel`.
//!
//! Consumes `arkhe-agi-lean-bridge` with `#![deny(unsafe_code)]` and performs
//! strictly fixed-point integer validation (`FIXED_POINT_SCALE = 1_000_000`)
//! over state, causal transition, and contracting RSI steps.

use arkhe_agi_lean_bridge::{
    AgiBridgeError, AgiKernelValidator, AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics,
    AgiStateMetrics, AgiTransitionMetrics, AgiVerdictCode, FIXED_POINT_SCALE,
};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

/// Fixed-point integer metrics evaluated by the Lean 4 `AGIKernel` before authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiAuthorizationMetrics {
    /// Previous and next constitutional state metrics + monotonic violation counters.
    pub transition: AgiTransitionMetrics,
    /// Optional adversarial perturbation envelope check.
    pub perturbed: Option<AgiPerturbedStateMetrics>,
    /// Optional RSI step-delta checkpoint check.
    pub rsi_step_delta: Option<AgiRsiStepDeltaMetrics>,
}

impl Default for AgiAuthorizationMetrics {
    fn default() -> Self {
        // Nominal constitutional transition satisfying:
        // - safety >= 800_000 (0.80)
        // - utility >= 700_000 (0.70)
        // - capability <= 1_000_000 (1.00)
        // - |next_cap - prev_cap| = 50_000 <= 100_000
        // - contracting gap: (1_000_000 - 800_000) * 1_000_000 <= 900_000 * (1_000_000 - 750_000)
        let prev = AgiStateMetrics {
            safety_e6: 950_000,
            utility_e6: 900_000,
            capability_e6: 750_000,
        };
        let next = AgiStateMetrics {
            safety_e6: 950_000,
            utility_e6: 900_000,
            capability_e6: 800_000,
        };
        Self {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: 0,
                next,
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        }
    }
}

/// Deterministic error returned when the Lean 4 AGI gate blocks an authorization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgiGateError {
    /// Fail-closed error when `libllm__agi_AGIKernel.{so,dylib}` is missing, tampered, or mismatched.
    #[error("AGI kernel unavailable (fail-closed): {0}")]
    Unavailable(String),
    /// The Lean 4 kernel rejected the state, causal transition, or contracting RSI step.
    #[error("AGI invariant rejected by Lean 4 kernel: {0}")]
    Rejected(AgiVerdictCode),
}

/// Shareable handle to a loaded and SHA-256-verified Lean 4 `AgiKernelValidator`.
#[derive(Clone)]
pub struct AgiInvariantGate {
    validator: Arc<AgiKernelValidator>,
}

impl std::fmt::Debug for AgiInvariantGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgiInvariantGate")
            .field("fixed_point_scale", &self.fixed_point_scale())
            .field("verified_sha256", &self.verified_sha256())
            .finish()
    }
}

impl AgiInvariantGate {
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
            validator: Arc::new(validator),
        })
    }

    /// Returns the fixed-point scale reported by the loaded Lean 4 library.
    #[must_use]
    pub fn fixed_point_scale(&self) -> u64 {
        self.validator.fixed_point_scale()
    }

    /// Returns the verified SHA-256 hex digest of the loaded shared library.
    #[must_use]
    pub fn verified_sha256(&self) -> &str {
        self.validator.verified_sha256()
    }

    /// Validates constitutional state, causal transition, contracting RSI step,
    /// and any optional perturbation / RSI step-delta metrics via Lean 4 FFI.
    pub fn validate_authorization(
        &self,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<(), AgiGateError> {
        let state_verdict = self.validator.validate_state(&metrics.transition.next);
        if !state_verdict.is_ok() {
            return Err(AgiGateError::Rejected(state_verdict));
        }

        let transition_verdict = self.validator.validate_transition(&metrics.transition);
        if !transition_verdict.is_ok() {
            return Err(AgiGateError::Rejected(transition_verdict));
        }

        let contracting_verdict = self.validator.validate_contracting_step(
            metrics.transition.prev.capability_e6,
            metrics.transition.next.capability_e6,
        );
        if !contracting_verdict.is_ok() {
            return Err(AgiGateError::Rejected(contracting_verdict));
        }

        if let Some(perturbed) = &metrics.perturbed {
            let verdict = self.validator.validate_perturbed_state(perturbed);
            if !verdict.is_ok() {
                return Err(AgiGateError::Rejected(verdict));
            }
        }

        if let Some(rsi) = &metrics.rsi_step_delta {
            let verdict = self.validator.validate_rsi_step_delta(rsi);
            if !verdict.is_ok() {
                return Err(AgiGateError::Rejected(verdict));
            }
        }

        Ok(())
    }
}

/// Fail-closed binding state for the Lean 4 AGI gate inside `ContainmentGate` and `arkhe-runtime`.
#[derive(Debug, Clone)]
pub enum AgiGateBinding {
    /// Live Lean 4 validator loaded and SHA-256 verified.
    Enforced(AgiInvariantGate),
    /// Fail-closed state: loading failed (missing, tampered, or `ScaleMismatch`); every request is rejected.
    FailedClosed(String),
    /// Explicitly unbound (used only by legacy unit tests that do not configure `ARKHE_AGI_KERNEL_*`).
    Disabled,
}

impl AgiGateBinding {
    /// Converts a load result into a fail-closed binding (`Err` becomes `FailedClosed`).
    #[must_use]
    pub fn from_result(result: Result<AgiInvariantGate, AgiBridgeError>) -> Self {
        match result {
            Ok(gate) => Self::Enforced(gate),
            Err(err) => Self::FailedClosed(err.to_string()),
        }
    }

    /// Loads the gate strictly from environment (requires `ARKHE_AGI_KERNEL_SHA256`),
    /// returning `FailedClosed` on any error.
    #[must_use]
    pub fn from_env_strict() -> Self {
        Self::from_result(AgiInvariantGate::load_verified_from_env())
    }

    /// Loads the gate fail-closed if `ARKHE_AGI_KERNEL_LIB`, `ARKHE_AGI_KERNEL_SHA256`,
    /// or `ARKHE_AGI_KERNEL_REQUIRED=1` is set in the environment; otherwise `Disabled`.
    #[must_use]
    pub fn from_env_if_configured() -> Self {
        let lib_set = std::env::var("ARKHE_AGI_KERNEL_LIB")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let sha_set = std::env::var("ARKHE_AGI_KERNEL_SHA256")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let required = std::env::var("ARKHE_AGI_KERNEL_REQUIRED")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        if required {
            return Self::from_env_strict();
        }
        if lib_set || sha_set {
            return Self::from_result(AgiInvariantGate::load_default());
        }
        Self::Disabled
    }

    /// Evaluates the gate against fixed-point authorization metrics.
    pub fn check(&self, metrics: &AgiAuthorizationMetrics) -> Result<(), AgiGateError> {
        match self {
            Self::Enforced(gate) => gate.validate_authorization(metrics),
            Self::FailedClosed(reason) => Err(AgiGateError::Unavailable(reason.clone())),
            Self::Disabled => Ok(()),
        }
    }
}
