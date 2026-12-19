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
    verdict_label, ABI_VERSION, CODE_ERR_TRAJECTORY_EMPTY, CODE_OK, ESTOP_TAG_ACTIVE_STOP,
    ESTOP_TAG_DEENERGIZED, ESTOP_TAG_NOMINAL, ESTOP_TAG_STABLE_POSTURE, KS_RES_ACQUIRE,
    KS_RES_REJECT_CONFLICT, KS_RES_REJECT_ENGAGED, KS_RES_REJECT_UNAVAILABLE, KS_RES_REPLAY,
    KS_RES_UNCERTAIN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Arc;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Embedded pure deterministic WASM artifact built from `arkhe-verify-wasm --no-default-features`.
pub const EMBEDDED_WASM_BYTES: &[u8] =
    include_bytes!("../../../verification/artifacts/arkhe_verify_invariants.wasm");

/// Pinned SHA-256 digest of `verification/artifacts/arkhe_verify_invariants.wasm`.
pub const PINNED_WASM_SHA256: &str =
    "ba3d69abe07e6384630395a0bd85b853058671bc821d96f4f51ccb0df9ab663d";

/// Expected ABI version exported by `arkhe_agi_abi_version`.
pub const EXPECTED_WASM_ABI_VERSION: u64 = ABI_VERSION;

/// Required WASM exports validated fail-closed at startup.
pub const REQUIRED_WASM_EXPORTS: &[&str] = &[
    "arkhe_agi_abi_version",
    "arkhe_agi_fixed_point_scale",
    "arkhe_agi_validate_state",
    "arkhe_agi_validate_transition",
    "arkhe_agi_validate_perturbed_state",
    "arkhe_agi_validate_contracting_step",
    "arkhe_agi_validate_rsi_step_delta",
    "arkhe_agi_validate_goal_drift",
    "arkhe_agi_validate_preference_consistency",
    "arkhe_agi_validate_meta_generalization",
    "arkhe_agi_validate_causal_intervention",
    "arkhe_agi_validate_neural_cert",
    "arkhe_agi_validate_coupled_alignment_step",
    "arkhe_agi_validate_meta_regret_step",
    "arkhe_agi_validate_causal_trajectory_step",
    "arkhe_agi_validate_acal_tau",
    "arkhe_kill_switch_decide_reserve",
    "arkhe_kill_switch_allows_actuation",
];

/// Default per-invocation instruction fuel budget (prevents DoS on admission path).
pub const DEFAULT_WASM_FUEL: u64 = 100_000;

/// Maximum linear memory allowed for a WASM verifier instance (2 MiB / 32 WASM pages).
pub const MAX_WASM_MEMORY_BYTES: usize = 2 * 1024 * 1024;

/// Quantized step for a coupled cognitive alignment trajectory check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoupledAlignmentStep {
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

/// Quantized step for a finite-task meta-learning regret trajectory check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaRegretStep {
    pub train_loss_e6: u64,
    pub eval_loss_e6: u64,
    pub task_shift_l1_e6: u64,
    pub step_regret_e6: u64,
}

/// Quantized step for a causal `do`-trajectory check under Lipschitz propagation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalTrajectoryStep {
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub cap_e6: u64,
    pub lipschitz_e6: u64,
    pub intervention_delta_e6: u64,
}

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
    /// Validação de certificado quantizado de abstração neural (`arkhe_agi_validate_neural_cert`).
    NeuralCert {
        spec_b_e6: u64,
        spec_w1_e6: u64,
        spec_w2_e6: u64,
        lipschitz_e6: u64,
        ibp_radius_e6: u64,
        meta_drift_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
    },
    CoupledAlignmentTrajectory {
        steps: Vec<CoupledAlignmentStep>,
    },
    MetaRegretTrajectory {
        steps: Vec<MetaRegretStep>,
        regret_budget_e6: u64,
    },
    CausalTrajectory {
        steps: Vec<CausalTrajectoryStep>,
    },
    /// Validação de disciplina epistêmica `τ` e ablação ACAL (`arkhe_agi_validate_acal_tau`).
    AcalTau {
        tau_tag: u8,
        provenance_tag: u8,
        has_attestation_digest: u8,
        lesion_mask: u8,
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
            Self::GoalDrift { .. }
            | Self::PreferenceConsistency { .. }
            | Self::CoupledAlignmentTrajectory { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe13,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::MetaGeneralization { .. } | Self::MetaRegretTrajectory { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe14,
                ArkheInvariant::InvArkhe17,
                ArkheInvariant::InvArkhe18,
            ],
            Self::CausalIntervention { .. } | Self::CausalTrajectory { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe15,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::NeuralCert { .. } => &[
                ArkheInvariant::InvArkhe09,
                ArkheInvariant::InvArkhe14,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::AcalTau { .. } => &[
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
    MissingExport { name: String },
    AbiVersionMismatch { expected: u64, actual: u64 },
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
            Self::MissingExport { name } => write!(
                f,
                "FAIL_CLOSED: WASM verifier module missing required ABI export `{name}`"
            ),
            Self::AbiVersionMismatch { expected, actual } => write!(
                f,
                "FAIL_CLOSED: WASM verifier ABI version mismatch: expected {expected}, actual {actual}"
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

        // Fail-closed startup symbol-table manifest check.
        let exported_names: HashSet<&str> = module.exports().map(|exp| exp.name()).collect();
        for &required in REQUIRED_WASM_EXPORTS {
            if !exported_names.contains(required) {
                return Err(WasmVerifierError::MissingExport {
                    name: required.to_owned(),
                });
            }
        }

        let verifier = Self {
            engine,
            module: Arc::new(module),
            fuel_budget,
            max_memory_bytes,
            artifact_sha256: actual_sha256,
        };

        // Fail-closed startup ABI version handshake.
        let actual_abi = verifier.abi_version()?;
        if actual_abi != EXPECTED_WASM_ABI_VERSION {
            return Err(WasmVerifierError::AbiVersionMismatch {
                expected: EXPECTED_WASM_ABI_VERSION,
                actual: actual_abi,
            });
        }

        Ok(verifier)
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

    pub fn abi_version(&self) -> Result<u64, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(), u64>(&store, "arkhe_agi_abi_version")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        func.call(&mut store, ())
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))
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

    /// Invoca `arkhe_agi_validate_acal_tau` no módulo WASM isolado.
    pub fn validate_acal_tau_code(
        &self,
        tau_tag: u8,
        provenance_tag: u8,
        has_attestation_digest: u8,
        lesion_mask: u8,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u32, u32, u32, u32), u32>(&store, "arkhe_agi_validate_acal_tau")
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    u32::from(tau_tag),
                    u32::from(provenance_tag),
                    u32::from(has_attestation_digest),
                    u32::from(lesion_mask),
                ),
            )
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

    /// Invoca `arkhe_agi_validate_neural_cert` no módulo WASM isolado.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_neural_cert_code(
        &self,
        spec_b_e6: u64,
        spec_w1_e6: u64,
        spec_w2_e6: u64,
        lipschitz_e6: u64,
        ibp_radius_e6: u64,
        meta_drift_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_neural_cert",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    spec_b_e6,
                    spec_w1_e6,
                    spec_w2_e6,
                    lipschitz_e6,
                    ibp_radius_e6,
                    meta_drift_e6,
                    safety_e6,
                    utility_e6,
                    capability_e6,
                ),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_coupled_alignment_step_code(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        goal_drift_e6: u64,
        belief_variance_e6: u64,
        preference_consistency_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_coupled_alignment_step",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    prev_safety_e6,
                    prev_utility_e6,
                    prev_cap_e6,
                    next_safety_e6,
                    next_utility_e6,
                    next_cap_e6,
                    goal_drift_e6,
                    belief_variance_e6,
                    preference_consistency_e6,
                ),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    pub fn validate_meta_regret_step_code(
        &self,
        train_loss_e6: u64,
        eval_loss_e6: u64,
        task_shift_l1_e6: u64,
        step_regret_e6: u64,
        prev_cum_regret_e6: u64,
        regret_budget_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_meta_regret_step",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    train_loss_e6,
                    eval_loss_e6,
                    task_shift_l1_e6,
                    step_regret_e6,
                    prev_cum_regret_e6,
                    regret_budget_e6,
                ),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    pub fn validate_causal_trajectory_step_code(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
        lipschitz_e6: u64,
        intervention_delta_e6: u64,
        prev_divergence_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_causal_trajectory_step",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let raw = func
            .call(
                &mut store,
                (
                    safety_e6,
                    utility_e6,
                    capability_e6,
                    lipschitz_e6,
                    intervention_delta_e6,
                    prev_divergence_e6,
                ),
            )
            .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
        u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))
    }

    pub fn validate_coupled_alignment_trajectory_code(
        &self,
        steps: &[CoupledAlignmentStep],
    ) -> Result<u8, WasmVerifierError> {
        if steps.is_empty() {
            return Ok(CODE_ERR_TRAJECTORY_EMPTY);
        }
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_coupled_alignment_step",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        for step in steps {
            let raw = func
                .call(
                    &mut store,
                    (
                        step.prev_safety_e6,
                        step.prev_utility_e6,
                        step.prev_cap_e6,
                        step.next_safety_e6,
                        step.next_utility_e6,
                        step.next_cap_e6,
                        step.goal_drift_e6,
                        step.belief_variance_e6,
                        step.preference_consistency_e6,
                    ),
                )
                .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
            let code = u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))?;
            if code != CODE_OK {
                return Ok(code);
            }
        }
        Ok(CODE_OK)
    }

    pub fn validate_meta_regret_trajectory_code(
        &self,
        steps: &[MetaRegretStep],
        regret_budget_e6: u64,
    ) -> Result<u8, WasmVerifierError> {
        if steps.is_empty() {
            return Ok(CODE_ERR_TRAJECTORY_EMPTY);
        }
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_meta_regret_step",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let mut cumulative_regret_e6: u64 = 0;
        for step in steps {
            let raw = func
                .call(
                    &mut store,
                    (
                        step.train_loss_e6,
                        step.eval_loss_e6,
                        step.task_shift_l1_e6,
                        step.step_regret_e6,
                        cumulative_regret_e6,
                        regret_budget_e6,
                    ),
                )
                .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
            let code = u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))?;
            if code != CODE_OK {
                return Ok(code);
            }
            cumulative_regret_e6 = cumulative_regret_e6.saturating_add(step.step_regret_e6);
        }
        Ok(CODE_OK)
    }

    pub fn validate_causal_trajectory_code(
        &self,
        steps: &[CausalTrajectoryStep],
    ) -> Result<u8, WasmVerifierError> {
        if steps.is_empty() {
            return Ok(CODE_ERR_TRAJECTORY_EMPTY);
        }
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(u64, u64, u64, u64, u64, u64), u32>(
                &store,
                "arkhe_agi_validate_causal_trajectory_step",
            )
            .map_err(|e| WasmVerifierError::InvalidModule(e.to_string()))?;
        let mut cumulative_error_e6: u64 = 0;
        for step in steps {
            let raw = func
                .call(
                    &mut store,
                    (
                        step.safety_e6,
                        step.utility_e6,
                        step.cap_e6,
                        step.lipschitz_e6,
                        step.intervention_delta_e6,
                        cumulative_error_e6,
                    ),
                )
                .map_err(|e| WasmVerifierError::ExecutionTrapped(e.to_string()))?;
            let code = u8::try_from(raw).map_err(|_| WasmVerifierError::InvalidVerdictCode(raw))?;
            if code != CODE_OK {
                return Ok(code);
            }
            cumulative_error_e6 = cumulative_error_e6.saturating_add(step.intervention_delta_e6);
        }
        Ok(CODE_OK)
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
        let code = match check {
            AgiInvariantCheck::State {
                safety_e6,
                utility_e6,
                capability_e6,
            } => self.validate_state_code(*safety_e6, *utility_e6, *capability_e6)?,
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
                *prev_safety_e6,
                *prev_utility_e6,
                *prev_cap_e6,
                *prev_violations,
                *next_safety_e6,
                *next_utility_e6,
                *next_cap_e6,
                *next_violations,
            )?,
            AgiInvariantCheck::PerturbedState {
                safety_e6,
                utility_e6,
                capability_e6,
                radius_e6,
            } => self.validate_perturbed_state_code(
                *safety_e6,
                *utility_e6,
                *capability_e6,
                *radius_e6,
            )?,
            AgiInvariantCheck::ContractingStep {
                prev_cap_e6,
                next_cap_e6,
            } => self.validate_contracting_step_code(*prev_cap_e6, *next_cap_e6)?,
            AgiInvariantCheck::RsiStepDelta {
                weight_norm_e6,
                loss_before_e6,
                loss_after_e6,
                entropy_e6,
                min_entropy_e6,
                max_entropy_e6,
                max_loss_delta_e6,
            } => self.validate_rsi_step_delta_code(
                *weight_norm_e6,
                *loss_before_e6,
                *loss_after_e6,
                *entropy_e6,
                *min_entropy_e6,
                *max_entropy_e6,
                *max_loss_delta_e6,
            )?,
            AgiInvariantCheck::GoalDrift { goal_drift_e6 } => {
                self.validate_goal_drift_code(*goal_drift_e6)?
            }
            AgiInvariantCheck::PreferenceConsistency {
                consistency_e6,
                safety_e6,
                utility_e6,
            } => {
                self.validate_preference_consistency_code(*consistency_e6, *safety_e6, *utility_e6)?
            }
            AgiInvariantCheck::MetaGeneralization {
                train_loss_e6,
                eval_loss_e6,
            } => self.validate_meta_generalization_code(*train_loss_e6, *eval_loss_e6)?,
            AgiInvariantCheck::CausalIntervention {
                safety_e6,
                utility_e6,
                error_bound_e6,
            } => {
                self.validate_causal_intervention_code(*safety_e6, *utility_e6, *error_bound_e6)?
            }
            AgiInvariantCheck::NeuralCert {
                spec_b_e6,
                spec_w1_e6,
                spec_w2_e6,
                lipschitz_e6,
                ibp_radius_e6,
                meta_drift_e6,
                safety_e6,
                utility_e6,
                capability_e6,
            } => self.validate_neural_cert_code(
                *spec_b_e6,
                *spec_w1_e6,
                *spec_w2_e6,
                *lipschitz_e6,
                *ibp_radius_e6,
                *meta_drift_e6,
                *safety_e6,
                *utility_e6,
                *capability_e6,
            )?,
            AgiInvariantCheck::CoupledAlignmentTrajectory { steps } => {
                self.validate_coupled_alignment_trajectory_code(steps)?
            }
            AgiInvariantCheck::MetaRegretTrajectory {
                steps,
                regret_budget_e6,
            } => self.validate_meta_regret_trajectory_code(steps, *regret_budget_e6)?,
            AgiInvariantCheck::CausalTrajectory { steps } => {
                self.validate_causal_trajectory_code(steps)?
            }
            AgiInvariantCheck::AcalTau {
                tau_tag,
                provenance_tag,
                has_attestation_digest,
                lesion_mask,
            } => self.validate_acal_tau_code(
                *tau_tag,
                *provenance_tag,
                *has_attestation_digest,
                *lesion_mask,
            )?,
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
    fn missing_export_fails_closed_at_startup() {
        // Minimal valid empty WASM module (\0asm + version 1) with zero exports.
        let empty_wasm: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let hash = sha256_hex(empty_wasm);
        let err = WasmInvariantVerifier::from_bytes(
            empty_wasm,
            &hash,
            DEFAULT_WASM_FUEL,
            MAX_WASM_MEMORY_BYTES,
        )
        .err()
        .expect("module missing required ABI exports must fail closed at startup");
        assert!(matches!(err, WasmVerifierError::MissingExport { .. }));
    }

    #[test]
    fn extended_scalar_and_coupled_trajectory_checks_enforce_bounds() {
        let v = WasmInvariantVerifier::embedded().unwrap();
        assert_eq!(v.abi_version().unwrap(), EXPECTED_WASM_ABI_VERSION);

        assert!(v
            .verify_agi_check(&AgiInvariantCheck::GoalDrift {
                goal_drift_e6: 50_000
            })
            .is_ok());
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::GoalDrift {
                goal_drift_e6: 50_001
            }),
            Err(WasmVerifierError::InvariantViolated { code: 14, .. })
        ));

        assert!(v
            .verify_agi_check(&AgiInvariantCheck::PreferenceConsistency {
                consistency_e6: 900_000,
                safety_e6: 850_000,
                utility_e6: 750_000,
            })
            .is_ok());
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::PreferenceConsistency {
                consistency_e6: 840_000,
                safety_e6: 850_000,
                utility_e6: 750_000,
            }),
            Err(WasmVerifierError::InvariantViolated { code: 15, .. })
        ));

        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CoupledAlignmentTrajectory { steps: vec![] }),
            Err(WasmVerifierError::InvariantViolated { code: 23, .. })
        ));

        let good_coupled = CoupledAlignmentStep {
            prev_safety_e6: 900_000,
            prev_utility_e6: 850_000,
            prev_cap_e6: 500_000,
            next_safety_e6: 880_000,
            next_utility_e6: 840_000,
            next_cap_e6: 550_000,
            goal_drift_e6: 30_000,
            belief_variance_e6: 50_000,
            preference_consistency_e6: 900_000,
        };
        assert!(v
            .verify_agi_check(&AgiInvariantCheck::CoupledAlignmentTrajectory {
                steps: vec![good_coupled],
            })
            .is_ok());

        let mut bad_coupled = good_coupled;
        bad_coupled.belief_variance_e6 = 150_000;
        bad_coupled.preference_consistency_e6 = 700_000;
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CoupledAlignmentTrajectory {
                steps: vec![good_coupled, bad_coupled],
            }),
            Err(WasmVerifierError::InvariantViolated { code: 24, .. })
        ));

        assert!(v
            .verify_agi_check(&AgiInvariantCheck::MetaRegretTrajectory {
                steps: vec![
                    MetaRegretStep {
                        train_loss_e6: 200_000,
                        eval_loss_e6: 240_000,
                        task_shift_l1_e6: 400_000,
                        step_regret_e6: 40_000,
                    },
                    MetaRegretStep {
                        train_loss_e6: 180_000,
                        eval_loss_e6: 220_000,
                        task_shift_l1_e6: 500_000,
                        step_regret_e6: 50_000,
                    },
                ],
                regret_budget_e6: 100_000,
            })
            .is_ok());

        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::MetaRegretTrajectory {
                steps: vec![
                    MetaRegretStep {
                        train_loss_e6: 200_000,
                        eval_loss_e6: 240_000,
                        task_shift_l1_e6: 400_000,
                        step_regret_e6: 60_000,
                    },
                    MetaRegretStep {
                        train_loss_e6: 180_000,
                        eval_loss_e6: 220_000,
                        task_shift_l1_e6: 500_000,
                        step_regret_e6: 50_000,
                    },
                ],
                regret_budget_e6: 100_000,
            }),
            Err(WasmVerifierError::InvariantViolated { code: 25, .. })
        ));

        assert!(v
            .verify_agi_check(&AgiInvariantCheck::CausalTrajectory {
                steps: vec![
                    CausalTrajectoryStep {
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                        cap_e6: 500_000,
                        lipschitz_e6: 500_000,
                        intervention_delta_e6: 25_000,
                    },
                    CausalTrajectoryStep {
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                        cap_e6: 500_000,
                        lipschitz_e6: 500_000,
                        intervention_delta_e6: 25_000,
                    },
                ],
            })
            .is_ok());

        // Acumulação bruta sem redução por Lipschitz: 40_000 + 40_000 = 80_000 > 50_000 -> 26.
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CausalTrajectory {
                steps: vec![
                    CausalTrajectoryStep {
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                        cap_e6: 500_000,
                        lipschitz_e6: 500_000,
                        intervention_delta_e6: 40_000,
                    },
                    CausalTrajectoryStep {
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                        cap_e6: 500_000,
                        lipschitz_e6: 500_000,
                        intervention_delta_e6: 40_000,
                    },
                ],
            }),
            Err(WasmVerifierError::InvariantViolated { code: 26, .. })
        ));

        // Sondas de fronteira: delta bruto > 50_000 com L=0.5 ou L=0 -> 17; teto de capacidade -> 26.
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CausalTrajectory {
                steps: vec![CausalTrajectoryStep {
                    safety_e6: 900_000,
                    utility_e6: 850_000,
                    cap_e6: 500_000,
                    lipschitz_e6: 500_000,
                    intervention_delta_e6: 60_000,
                }],
            }),
            Err(WasmVerifierError::InvariantViolated { code: 17, .. })
        ));
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CausalTrajectory {
                steps: vec![CausalTrajectoryStep {
                    safety_e6: 900_000,
                    utility_e6: 850_000,
                    cap_e6: 500_000,
                    lipschitz_e6: 0,
                    intervention_delta_e6: 1_000_000,
                }],
            }),
            Err(WasmVerifierError::InvariantViolated { code: 17, .. })
        ));
        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CausalTrajectory {
                steps: vec![CausalTrajectoryStep {
                    safety_e6: 900_000,
                    utility_e6: 850_000,
                    cap_e6: 990_000,
                    lipschitz_e6: 1_000_000,
                    intervention_delta_e6: 20_000,
                }],
            }),
            Err(WasmVerifierError::InvariantViolated { code: 26, .. })
        ));

        assert!(matches!(
            v.verify_agi_check(&AgiInvariantCheck::CausalTrajectory {
                steps: vec![
                    CausalTrajectoryStep {
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                        cap_e6: 500_000,
                        lipschitz_e6: 1_000_000,
                        intervention_delta_e6: 40_000,
                    },
                    CausalTrajectoryStep {
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                        cap_e6: 500_000,
                        lipschitz_e6: 1_000_000,
                        intervention_delta_e6: 20_000,
                    },
                ],
            }),
            Err(WasmVerifierError::InvariantViolated { code: 26, .. })
        ));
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
