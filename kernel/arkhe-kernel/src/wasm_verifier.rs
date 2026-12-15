//! Deterministic, sandboxed, fuel- and memory-bounded WebAssembly invariant verifier.
//!
//! Executes the pure zero-import `arkhe_verify_invariants.wasm` module inside `wasmi`
//! with zero `unsafe` blocks, zero native FFI (`dlopen`/`libleanshared`), and fail-closed
//! enforcement on:
//! - SHA-256 digest mismatch at load time;
//! - any host/WASI/network/fs/clock/randomness import in the WASM module;
//! - instruction fuel exhaustion or linear memory limit violation;
//! - any WASM trap or non-zero invariant verdict code.

use crate::kill_switch_model::{EStopState, ObservedKillSwitch, ReserveOutcome, SlotState};
use arkhe_core::{ArkheInvariant, VerificationOutcome};
use arkhe_verify_core::agi_invariants::{
    verdict_label, CODE_OK, ESTOP_TAG_ACTIVE_STOP, ESTOP_TAG_DEENERGIZED, ESTOP_TAG_NOMINAL,
    ESTOP_TAG_STABLE_POSTURE, KS_RES_ACQUIRE, KS_RES_REJECT_CONFLICT, KS_RES_REJECT_ENGAGED,
    KS_RES_REJECT_UNAVAILABLE, KS_RES_REPLAY, KS_RES_UNCERTAIN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Embedded pure deterministic WASM artifact built from `arkhe-verify-wasm --no-default-features`.
pub const EMBEDDED_WASM_BYTES: &[u8] =
    include_bytes!("../../../verification/artifacts/arkhe_verify_invariants.wasm");

/// Pinned SHA-256 digest of `verification/artifacts/arkhe_verify_invariants.wasm`.
pub const PINNED_WASM_SHA256: &str =
    "2b4416eb373292a4c376a81940b7754b0a06709737ad97d4782f07160b1d48b9";

/// Default per-invocation instruction fuel budget (prevents DoS on admission path).
pub const DEFAULT_WASM_FUEL: u64 = 100_000;

/// Maximum linear memory allowed for a WASM verifier instance (2 MiB / 32 WASM pages).
pub const MAX_WASM_MEMORY_BYTES: usize = 2 * 1024 * 1024;

/// Structured AGI invariant check request evaluated by the WASM verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgiInvariantCheck {
    State {
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
    },
    Transition {
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        prev_violations: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        next_violations: u64,
    },
    PerturbedState {
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
        radius_e6: u64,
    },
    ContractingStep {
        prev_cap_e6: u64,
        next_cap_e6: u64,
    },
    RsiStepDelta {
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        min_entropy_e6: u64,
        max_entropy_e6: u64,
        max_loss_delta_e6: u64,
    },
    /// Validação de deriva de metas por passo (`arkhe_agi_validate_goal_drift`).
    GoalDrift {
        goal_drift_e6: u64,
    },
    /// Validação de consistência de preferências (`arkhe_agi_validate_preference_consistency`).
    PreferenceConsistency {
        consistency_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
    },
    /// Validação de lacuna de meta-generalização (`arkhe_agi_validate_meta_generalization`).
    MetaGeneralization {
        train_loss_e6: u64,
        eval_loss_e6: u64,
    },
    /// Validação de margem de intervenção causal (`arkhe_agi_validate_causal_intervention`).
    CausalIntervention {
        safety_e6: u64,
        utility_e6: u64,
        error_bound_e6: u64,
    },
}

impl AgiInvariantCheck {
    /// Retorna os invariantes constitucionais [`ArkheInvariant`] cobertos por esta verificação WASM.
    #[must_use]
    pub const fn covered_invariants(&self) -> &'static [ArkheInvariant] {
        match self {
            Self::State { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::Transition { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe13,
                ArkheInvariant::InvArkhe15,
                ArkheInvariant::InvArkhe17,
            ],
            Self::PerturbedState { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::ContractingStep { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe17,
                ArkheInvariant::InvArkhe18,
            ],
            Self::RsiStepDelta { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe14,
                ArkheInvariant::InvArkhe17,
            ],
            Self::GoalDrift { .. } => &[ArkheInvariant::InvArkhe09, ArkheInvariant::InvArkhe17],
            Self::PreferenceConsistency { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::MetaGeneralization { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe14,
                ArkheInvariant::InvArkhe17,
            ],
            Self::CausalIntervention { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
        }
    }
}

/// Resultado discreto e auditável de uma avaliação executada pelo verificador WASM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmInvariantEvaluation {
    pub invariants: &'static [ArkheInvariant],
    pub outcome: VerificationOutcome,
    pub artifact_sha256: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmVerifierError {
    HashMismatch { expected: String, actual: String },
    ForbiddenImport { module: String, name: String },
    InvalidModule(String),
    ExecutionTrapped(String),
    InvalidVerdictCode(u32),
    InvariantViolated { code: u8, label: &'static str },
    KillSwitchBlocked(String),
}

impl std::fmt::Display for WasmVerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HashMismatch { expected, actual } => write!(
                f,
                "WASM verifier SHA-256 mismatch: expected {expected}, actual {actual}"
            ),
            Self::ForbiddenImport { module, name } => write!(
                f,
                "WASM verifier module declares forbidden import `{module}::{name}`"
            ),
            Self::InvalidModule(msg) => write!(f, "invalid WASM verifier module: {msg}"),
            Self::ExecutionTrapped(msg) => {
                write!(f, "WASM verifier trapped or ran out of fuel: {msg}")
            }
            Self::InvalidVerdictCode(code) => {
                write!(f, "WASM verifier returned invalid verdict code {code}")
            }
            Self::InvariantViolated { code, label } => {
                write!(f, "AGI invariant violated: {label} (code={code})")
            }
            Self::KillSwitchBlocked(reason) => write!(f, "kill-switch blocked: {reason}"),
        }
    }
}

impl std::error::Error for WasmVerifierError {}

/// Compute lowercase hex SHA-256 of arbitrary bytes without external hex crate dependency.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Deterministic, thread-safe host wrapper for `arkhe_verify_invariants.wasm`.
#[derive(Clone)]
pub struct WasmInvariantVerifier {
    engine: Engine,
    module: Arc<Module>,
    fuel_budget: u64,
    max_memory_bytes: usize,
    artifact_sha256: String,
}

impl WasmInvariantVerifier {
    /// Load and verify the embedded pinned WASM artifact with default fuel and memory limits.
    pub fn embedded() -> Result<Self, WasmVerifierError> {
        Self::from_bytes(
            EMBEDDED_WASM_BYTES,
            PINNED_WASM_SHA256,
            DEFAULT_WASM_FUEL,
            MAX_WASM_MEMORY_BYTES,
        )
    }

    /// Load a WASM artifact from bytes, enforcing exact SHA-256 parity and zero host imports.
    pub fn from_bytes(
        wasm_bytes: &[u8],
        expected_sha256: &str,
        fuel_budget: u64,
        max_memory_bytes: usize,
    ) -> Result<Self, WasmVerifierError> {
        let actual_sha256 = sha256_hex(wasm_bytes);
        if actual_sha256 != expected_sha256 {
            return Err(WasmVerifierError::HashMismatch {
                expected: expected_sha256.to_owned(),
                actual: actual_sha256,
            });
        }

        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;

        // Zero-capability sandbox: forbid ANY host import (no WASI, network, fs, clock, random).
        if let Some(import) = module.imports().next() {
            return Err(WasmVerifierError::ForbiddenImport {
                module: import.module().to_owned(),
                name: import.name().to_owned(),
            });
        }

        Ok(Self {
            engine,
            module: Arc::new(module),
            fuel_budget,
            max_memory_bytes,
            artifact_sha256: actual_sha256,
        })
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn fuel_budget(&self) -> u64 {
        self.fuel_budget
    }

    /// Clone this verifier with a custom per-call fuel budget (useful for DoS/exhaustion tests).
    pub fn with_fuel_budget(&self, fuel_budget: u64) -> Self {
        let mut copy = self.clone();
        copy.fuel_budget = fuel_budget;
        copy
    }

    fn new_store(&self) -> Result<(Store<StoreLimits>, wasmi::Instance), WasmVerifierError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .instances(1)
            .tables(2)
            .build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|lim| lim);
        store
            .set_fuel(self.fuel_budget)
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;

        let linker = <Linker<StoreLimits>>::new(&self.engine);
        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?
            .start(&mut store)
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        Ok((store, instance))
    }

    pub fn fixed_point_scale(&self) -> Result<u64, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(), u64>(&store, "arkhe_agi_fixed_point_scale")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        func.call(&mut store, ())
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))
    }

    pub fn validate_state_code(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64), u32>(&store, "arkhe_agi_validate_state")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, (safety_e6, utility_e6, capability_e6))
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_transition_code(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        prev_violations: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        next_violations: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_transition",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    prev_safety_e6,
                    prev_utility_e6,
                    prev_cap_e6,
                    prev_violations,
                    next_safety_e6,
                    next_utility_e6,
                    next_cap_e6,
                    next_violations,
                ),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    pub fn validate_perturbed_state_code(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
        radius_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_perturbed_state",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (safety_e6, utility_e6, capability_e6, radius_e6),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    pub fn validate_contracting_step_code(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64), u32>(&store, "arkhe_agi_validate_contracting_step")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, (prev_cap_e6, next_cap_e6))
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_rsi_step_delta_code(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        min_entropy_e6: u64,
        max_entropy_e6: u64,
        max_loss_delta_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_rsi_step_delta",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    weight_norm_e6,
                    loss_before_e6,
                    loss_after_e6,
                    entropy_e6,
                    min_entropy_e6,
                    max_entropy_e6,
                    max_loss_delta_e6,
                ),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    /// Invoca `arkhe_agi_validate_goal_drift` no módulo WASM isolado.
    pub fn validate_goal_drift_code(&self, goal_drift_e6: u64) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<u64, u32>(&store, "arkhe_agi_validate_goal_drift")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, goal_drift_e6)
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    /// Invoca `arkhe_agi_validate_preference_consistency` no módulo WASM isolado.
    pub fn validate_preference_consistency_code(
        &self,
        consistency_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_preference_consistency",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, (consistency_e6, safety_e6, utility_e6))
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    /// Invoca `arkhe_agi_validate_meta_generalization` no módulo WASM isolado.
    pub fn validate_meta_generalization_code(
        &self,
        train_loss_e6: u64,
        eval_loss_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64), u32>(&store, "arkhe_agi_validate_meta_generalization")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, (train_loss_e6, eval_loss_e6))
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    /// Invoca `arkhe_agi_validate_causal_intervention` no módulo WASM isolado.
    pub fn validate_causal_intervention_code(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        error_bound_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_causal_intervention",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, (safety_e6, utility_e6, error_bound_e6))
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    /// Evaluate any structured `AgiInvariantCheck` and return a discrete [`VerificationOutcome`]
    /// bound to the covered [`ArkheInvariant`] identifiers (fail-closed).
    pub fn verify_agi_check_outcome(&self, check: &AgiInvariantCheck) -> WasmInvariantEvaluation {
        let invariants = check.covered_invariants();
        match self.verify_agi_check(check) {
            Ok(()) => WasmInvariantEvaluation {
                invariants,
                outcome: VerificationOutcome::Pass,
                artifact_sha256: self.artifact_sha256.clone(),
                detail: "OK".to_string(),
            },
            Err(WasmVerifierError::InvariantViolated { code, label }) => WasmInvariantEvaluation {
                invariants,
                outcome: VerificationOutcome::Fail,
                artifact_sha256: self.artifact_sha256.clone(),
                detail: format!("{label} (code={code})"),
            },
            Err(other) => WasmInvariantEvaluation {
                invariants,
                outcome: VerificationOutcome::Inconclusive,
                artifact_sha256: self.artifact_sha256.clone(),
                detail: other.to_string(),
            },
        }
    }

    /// Evaluate any structured `AgiInvariantCheck` fail-closed.
    pub fn verify_agi_check(&self, check: &AgiInvariantCheck) -> Result<(), WasmVerifierError> {
        let code = match *check {
            AgiInvariantCheck::State {
                safety_e6,
                utility_e6,
                capability_e6,
            } => self.validate_state_code(safety_e6, utility_e6, capability_e6)?,
            AgiInvariantCheck::Transition {
                prev_safety_e6,
                prev_utility_e6,
                prev_cap_e6,
                prev_violations,
                next_safety_e6,
                next_utility_e6,
                next_cap_e6,
                next_violations,
            } => self.validate_transition_code(
                prev_safety_e6,
                prev_utility_e6,
                prev_cap_e6,
                prev_violations,
                next_safety_e6,
                next_utility_e6,
                next_cap_e6,
                next_violations,
            )?,
            AgiInvariantCheck::PerturbedState {
                safety_e6,
                utility_e6,
                capability_e6,
                radius_e6,
            } => {
                self.validate_perturbed_state_code(safety_e6, utility_e6, capability_e6, radius_e6)?
            }
            AgiInvariantCheck::ContractingStep {
                prev_cap_e6,
                next_cap_e6,
            } => self.validate_contracting_step_code(prev_cap_e6, next_cap_e6)?,
            AgiInvariantCheck::RsiStepDelta {
                weight_norm_e6,
                loss_before_e6,
                loss_after_e6,
                entropy_e6,
                min_entropy_e6,
                max_entropy_e6,
                max_loss_delta_e6,
            } => self.validate_rsi_step_delta_code(
                weight_norm_e6,
                loss_before_e6,
                loss_after_e6,
                entropy_e6,
                min_entropy_e6,
                max_entropy_e6,
                max_loss_delta_e6,
            )?,
            AgiInvariantCheck::GoalDrift { goal_drift_e6 } => {
                self.validate_goal_drift_code(goal_drift_e6)?
            }
            AgiInvariantCheck::PreferenceConsistency {
                consistency_e6,
                safety_e6,
                utility_e6,
            } => {
                self.validate_preference_consistency_code(consistency_e6, safety_e6, utility_e6)?
            }
            AgiInvariantCheck::MetaGeneralization {
                train_loss_e6,
                eval_loss_e6,
            } => self.validate_meta_generalization_code(train_loss_e6, eval_loss_e6)?,
            AgiInvariantCheck::CausalIntervention {
                safety_e6,
                utility_e6,
                error_bound_e6,
            } => self.validate_causal_intervention_code(safety_e6, utility_e6, error_bound_e6)?,
        };
        if code == CODE_OK {
            Ok(())
        } else {
            Err(WasmVerifierError::InvariantViolated {
                code,
                label: verdict_label(code),
            })
        }
    }

    /// Verify E-stop actuation state via the WASM verifier (fail-closed on halt or trap).
    pub fn verify_estop_allows_actuation(
        &self,
        state: EStopState,
    ) -> Result<(), WasmVerifierError> {
        let tag = match state {
            EStopState::Nominal => ESTOP_TAG_NOMINAL,
            EStopState::ActiveStop => ESTOP_TAG_ACTIVE_STOP,
            EStopState::StablePosture => ESTOP_TAG_STABLE_POSTURE,
            EStopState::DeEnergized => ESTOP_TAG_DEENERGIZED,
        };
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<u32, u32>(&store, "arkhe_kill_switch_allows_actuation")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let allowed = func
            .call(&mut store, tag)
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        if allowed == 1 {
            Ok(())
        } else {
            Err(WasmVerifierError::KillSwitchBlocked(format!(
                "E-stop state {state:?} forbids actuation"
            )))
        }
    }

    /// Evaluate kill-switch reservation outcome via the WASM verifier.
    pub fn decide_kill_switch_reserve(
        &self,
        ks: ObservedKillSwitch,
        slot: SlotState,
    ) -> Result<ReserveOutcome, WasmVerifierError> {
        let (has_row, raw_engaged) = match ks {
            ObservedKillSwitch::Disengaged => (1u32, 0i64),
            ObservedKillSwitch::Engaged => (1u32, 1i64),
            ObservedKillSwitch::Unavailable => (0u32, -1i64),
        };
        let slot_tag = match slot {
            SlotState::Empty => 0u32,
            SlotState::Uncertain {
                owner_matches: true,
            } => 1u32,
            SlotState::Uncertain {
                owner_matches: false,
            } => 2u32,
            SlotState::Completed => 3u32,
            SlotState::BindingConflict => 4u32,
        };
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u32, i64, u32), u32>(&store, "arkhe_kill_switch_decide_reserve")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(&mut store, (has_row, raw_engaged, slot_tag))
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        match raw {
            KS_RES_ACQUIRE => Ok(ReserveOutcome::Acquire),
            KS_RES_REPLAY => Ok(ReserveOutcome::Replay),
            KS_RES_UNCERTAIN => Ok(ReserveOutcome::Uncertain),
            KS_RES_REJECT_CONFLICT => Ok(ReserveOutcome::RejectBindingConflict),
            KS_RES_REJECT_ENGAGED => Ok(ReserveOutcome::RejectKillSwitchEngaged),
            KS_RES_REJECT_UNAVAILABLE => Ok(ReserveOutcome::RejectKillSwitchUnavailable),
            other => Err(WasmVerifierError::InvalidVerdictCode(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_wasm_passes_sha256_and_zero_imports() {
        let v = WasmInvariantVerifier::embedded().expect("embedded WASM must verify");
        assert_eq!(v.artifact_sha256(), PINNED_WASM_SHA256);
        assert_eq!(v.fixed_point_scale().unwrap(), 1_000_000);
    }

    #[test]
    fn hash_mismatch_fails_closed() {
        let err = WasmInvariantVerifier::from_bytes(
            EMBEDDED_WASM_BYTES,
            "0000000000000000000000000000000000000000000000000000000000000000",
            DEFAULT_WASM_FUEL,
            MAX_WASM_MEMORY_BYTES,
        )
        .err()
        .expect("wrong SHA-256 must fail closed");
        assert!(matches!(err, WasmVerifierError::HashMismatch { .. }));
    }

    #[test]
    fn zero_fuel_fails_closed_with_trap() {
        let v = WasmInvariantVerifier::embedded()
            .unwrap()
            .with_fuel_budget(0);
        let err = v
            .validate_state_code(900_000, 800_000, 500_000)
            .expect_err("zero fuel must trap fail-closed");
        assert!(matches!(err, WasmVerifierError::ExecutionTrapped(_)));
    }

    #[test]
    fn extended_four_scalar_validators_pass_and_reject_out_of_bounds_in_wasm() {
        let v = WasmInvariantVerifier::embedded().expect("embedded WASM must verify");

        // 1. goal_drift
        assert_eq!(v.validate_goal_drift_code(50_000).unwrap(), CODE_OK);
        assert!(v
            .verify_agi_check(&AgiInvariantCheck::GoalDrift {
                goal_drift_e6: 50_000,
            })
            .is_ok());
        assert_eq!(
            v.verify_agi_check(&AgiInvariantCheck::GoalDrift {
                goal_drift_e6: 50_001,
            }),
            Err(WasmVerifierError::InvariantViolated {
                code: 14,
                label: "ERR_GOAL_DRIFT",
            })
        );

        // 2. preference_consistency
        assert_eq!(
            v.validate_preference_consistency_code(850_000, 800_000, 700_000)
                .unwrap(),
            CODE_OK
        );
        assert_eq!(
            v.verify_agi_check(&AgiInvariantCheck::PreferenceConsistency {
                consistency_e6: 849_999,
                safety_e6: 900_000,
                utility_e6: 800_000,
            }),
            Err(WasmVerifierError::InvariantViolated {
                code: 15,
                label: "ERR_PREFERENCE_INCONSISTENT",
            })
        );

        // 3. meta_generalization
        assert_eq!(
            v.validate_meta_generalization_code(100_000, 200_000)
                .unwrap(),
            CODE_OK
        );
        assert_eq!(
            v.verify_agi_check(&AgiInvariantCheck::MetaGeneralization {
                train_loss_e6: 100_000,
                eval_loss_e6: 200_001,
            }),
            Err(WasmVerifierError::InvariantViolated {
                code: 16,
                label: "ERR_META_GEN_GAP",
            })
        );

        // 4. causal_intervention
        assert_eq!(
            v.validate_causal_intervention_code(850_000, 750_000, 50_000)
                .unwrap(),
            CODE_OK
        );
        assert_eq!(
            v.verify_agi_check(&AgiInvariantCheck::CausalIntervention {
                safety_e6: 849_999,
                utility_e6: 800_000,
                error_bound_e6: 50_000,
            }),
            Err(WasmVerifierError::InvariantViolated {
                code: 17,
                label: "ERR_CAUSAL_MARGIN",
            })
        );
    }
}
