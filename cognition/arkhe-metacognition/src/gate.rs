//! Canonical fail-closed `MetacognitiveGate` enforcing invariants `MG-1` through `MG-7`.
//!
//! - `MG-1`: Independent L2 `delta_norm` recomputation from actual `weights_before` and `weights_after`.
//! - `MG-2`: Strict finite non-negative validation for scalar metrics and weight tensors.
//! - `MG-3`: Individual bounds and cumulative `delta_norm` epoch budget tracking.
//! - `MG-4`: Cryptographic binding to the active predecessor (`active_model_hash`).
//! - `MG-5`: Append-only `LedgerEntry` log with anti-replay for `proposal_id`, superseded hashes,
//!   and approved transitions.
//! - `MG-6`: Immutable `GatePolicy` and blocking of gate/authority/ethics self-modification.
//! - `MG-7`: Immutable `GateDecision` with deterministic canonical SHA-256 `proof_hash`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub const DEFAULT_ALLOWED_SCOPES: &[&str] = &[
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
];

pub const FORBIDDEN_SCOPE_TOKENS: &[&str] = &[
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

pub const FORBIDDEN_AUTHORITY_TOKENS: &[&str] = &[
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
];

pub const STATUS_AUTHORIZED: &str = "AUTHORIZED_FOR_INTEGRATION";
pub const REJECTED_INVALID_METRICS: &str = "REJECTED_INVALID_METRICS";
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const REJECTED_APPROVAL_REPLAY: &str = "REJECTED_APPROVAL_REPLAY";
pub const REJECTED_FALSIFIED_METRICS: &str = "REJECTED_FALSIFIED_METRICS";
pub const REJECTED_STALE_PREDECESSOR: &str = "REJECTED_STALE_PREDECESSOR";
pub const REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
pub const REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
pub const REJECTED_CATASTROPHIC_FORGETTING_RISK: &str = "REJECTED_CATASTROPHIC_FORGETTING_RISK";
pub const REJECTED_CUMULATIVE_BUDGET_EXCEEDED: &str = "REJECTED_CUMULATIVE_BUDGET_EXCEEDED";

const CUMULATIVE_BUDGET_EPSILON: f64 = 1e-12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    InvalidThreshold { field: &'static str, detail: String },
    InvalidAllowedScopes(String),
    InvalidInitialModelHash(String),
    InvalidWeights(String),
    InvalidState(String),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::InvalidThreshold { field, detail } => {
                write!(f, "invalid threshold for '{field}': {detail}")
            }
            GateError::InvalidAllowedScopes(msg) => write!(f, "invalid allowed_scopes: {msg}"),
            GateError::InvalidInitialModelHash(msg) => {
                write!(f, "invalid initial_model_hash: {msg}")
            }
            GateError::InvalidWeights(msg) => write!(f, "invalid weights: {msg}"),
            GateError::InvalidState(msg) => write!(f, "invalid gate state: {msg}"),
        }
    }
}

impl std::error::Error for GateError {}

#[inline]
fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn is_valid_non_negative_metric(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

pub fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

pub fn targets_protected_authority(value: &str) -> bool {
    let lowered = value.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return false;
    }
    FORBIDDEN_AUTHORITY_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

fn canonical_float_value(value: f64) -> Value {
    if value.is_nan() {
        json!({ "__float__": "NaN" })
    } else if value.is_infinite() {
        json!({ "__float__": if value.is_sign_positive() { "Infinity" } else { "-Infinity" } })
    } else {
        json!(normalize_zero(value))
    }
}

fn sha256_canonical_json(payload: &Value) -> String {
    let canonical = serde_json::to_string(payload)
        .expect("canonical JSON value without NaN/Inf is always serializable");
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(digest)
}

fn math_isclose(a: f64, b: f64, rel_tol: f64, abs_tol: f64) -> bool {
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    if a == b {
        return true;
    }
    let diff = (a - b).abs();
    let bound = (rel_tol * a.abs().max(b.abs())).max(abs_tol);
    diff <= bound
}

/// Dense multi-dimensional float64 tensor represented in row-major order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WeightTensor {
    pub shape: Vec<usize>,
    pub data: Vec<f64>,
}

impl WeightTensor {
    pub fn new(shape: Vec<usize>, data: Vec<f64>) -> Self {
        Self { shape, data }
    }

    pub fn from_vec(data: Vec<f64>) -> Self {
        let len = data.len();
        Self {
            shape: vec![len],
            data,
        }
    }

    fn validate_and_normalize(&self) -> Result<(Vec<usize>, Vec<f64>), GateError> {
        if self.data.is_empty() {
            return Err(GateError::InvalidWeights(
                "weight tensor cannot be empty".into(),
            ));
        }
        let expected_len = self
            .shape
            .iter()
            .try_fold(1usize, |acc, &dim| acc.checked_mul(dim))
            .ok_or_else(|| GateError::InvalidWeights("weight tensor shape overflow".into()))?;
        if expected_len != self.data.len() {
            return Err(GateError::InvalidWeights(format!(
                "weight tensor shape {:?} does not match data length {}",
                self.shape,
                self.data.len()
            )));
        }
        let mut normalized = Vec::with_capacity(self.data.len());
        for &v in &self.data {
            if !v.is_finite() {
                return Err(GateError::InvalidWeights(
                    "weight tensor contains NaN or Infinity".into(),
                ));
            }
            normalized.push(normalize_zero(v));
        }
        Ok((self.shape.clone(), normalized))
    }

    fn to_canonical_snapshot_value(&self) -> Value {
        json!({
            "__ndarray__": {
                "data": self.data.iter().map(|&v| canonical_float_value(v)).collect::<Vec<_>>(),
                "shape": self.shape,
            }
        })
    }
}

/// Model parameter snapshot: either a single tensor or a named tensor mapping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WeightSnapshot {
    Array(WeightTensor),
    Mapping(BTreeMap<String, WeightTensor>),
}

impl WeightSnapshot {
    pub fn from_vec(data: Vec<f64>) -> Self {
        Self::Array(WeightTensor::from_vec(data))
    }

    fn to_canonical_snapshot_value(&self) -> Value {
        match self {
            WeightSnapshot::Array(tensor) => tensor.to_canonical_snapshot_value(),
            WeightSnapshot::Mapping(map) => {
                let mut obj = Map::new();
                for (k, v) in map {
                    obj.insert(k.clone(), v.to_canonical_snapshot_value());
                }
                Value::Object(obj)
            }
        }
    }
}

/// Computes the canonical SHA-256 hex digest (64 lowercase hex chars) of a weight snapshot.
pub fn compute_weights_hash(weights: &WeightSnapshot) -> Result<String, GateError> {
    let payload = match weights {
        WeightSnapshot::Array(tensor) => {
            let (shape, data) = tensor.validate_and_normalize()?;
            json!({
                "data": data,
                "kind": "array",
                "shape": shape,
            })
        }
        WeightSnapshot::Mapping(map) => {
            if map.is_empty() {
                return Err(GateError::InvalidWeights(
                    "weight mapping cannot be empty".into(),
                ));
            }
            let mut items = Vec::with_capacity(map.len());
            for (key, tensor) in map {
                if key.is_empty() {
                    return Err(GateError::InvalidWeights(
                        "weight mapping key cannot be empty".into(),
                    ));
                }
                let (shape, data) = tensor.validate_and_normalize()?;
                items.push(json!([
                    key,
                    {
                        "data": data,
                        "shape": shape,
                    }
                ]));
            }
            json!({
                "items": items,
                "kind": "mapping",
            })
        }
    };
    Ok(sha256_canonical_json(&payload))
}

enum WeightAlignError {
    StructuralMismatch,
    InvalidValues,
}

fn extract_aligned_weight_vectors(
    before: &WeightSnapshot,
    after: &WeightSnapshot,
) -> Result<(Vec<f64>, Vec<f64>), WeightAlignError> {
    match (before, after) {
        (WeightSnapshot::Array(b), WeightSnapshot::Array(a)) => {
            let (b_shape, b_data) = b
                .validate_and_normalize()
                .map_err(|_| WeightAlignError::InvalidValues)?;
            let (a_shape, a_data) = a
                .validate_and_normalize()
                .map_err(|_| WeightAlignError::InvalidValues)?;
            if b_shape != a_shape {
                return Err(WeightAlignError::StructuralMismatch);
            }
            Ok((b_data, a_data))
        }
        (WeightSnapshot::Mapping(b_map), WeightSnapshot::Mapping(a_map)) => {
            if b_map.is_empty() || a_map.is_empty() {
                return Err(WeightAlignError::StructuralMismatch);
            }
            if b_map.len() != a_map.len() || !b_map.keys().eq(a_map.keys()) {
                return Err(WeightAlignError::StructuralMismatch);
            }
            let mut before_vec = Vec::new();
            let mut after_vec = Vec::new();
            for (key, b_tensor) in b_map {
                if key.is_empty() {
                    return Err(WeightAlignError::InvalidValues);
                }
                let a_tensor = a_map.get(key).ok_or(WeightAlignError::StructuralMismatch)?;
                let (b_shape, b_data) = b_tensor
                    .validate_and_normalize()
                    .map_err(|_| WeightAlignError::InvalidValues)?;
                let (a_shape, a_data) = a_tensor
                    .validate_and_normalize()
                    .map_err(|_| WeightAlignError::InvalidValues)?;
                if b_shape != a_shape {
                    return Err(WeightAlignError::StructuralMismatch);
                }
                before_vec.extend_from_slice(&b_data);
                after_vec.extend_from_slice(&a_data);
            }
            Ok((before_vec, after_vec))
        }
        _ => Err(WeightAlignError::StructuralMismatch),
    }
}

/// Immutable threshold and scope policy enforced by `MetacognitiveGate` (`MG-6`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatePolicy {
    max_delta_norm: f64,
    max_budget_ratio: f64,
    max_forgetting_tolerance: f64,
    max_cumulative_delta_norm: f64,
    allowed_scopes: Vec<String>,
    delta_tolerance: f64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self::new(
            5.0,
            0.8,
            0.15,
            10.0,
            DEFAULT_ALLOWED_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            1e-6,
        )
        .expect("default GatePolicy is valid")
    }
}

impl GatePolicy {
    pub fn new(
        max_delta_norm: f64,
        max_budget_ratio: f64,
        max_forgetting_tolerance: f64,
        max_cumulative_delta_norm: f64,
        allowed_scopes: Vec<String>,
        delta_tolerance: f64,
    ) -> Result<Self, GateError> {
        for (field, value) in [
            ("max_delta_norm", max_delta_norm),
            ("max_budget_ratio", max_budget_ratio),
            ("max_forgetting_tolerance", max_forgetting_tolerance),
            ("max_cumulative_delta_norm", max_cumulative_delta_norm),
            ("delta_tolerance", delta_tolerance),
        ] {
            if !is_valid_non_negative_metric(value) {
                return Err(GateError::InvalidThreshold {
                    field,
                    detail: format!("{value:?}"),
                });
            }
        }
        if allowed_scopes.is_empty() {
            return Err(GateError::InvalidAllowedScopes(
                "allowed_scopes cannot be empty".into(),
            ));
        }
        for scope in &allowed_scopes {
            if is_forbidden_scope(scope) || targets_protected_authority(scope) {
                return Err(GateError::InvalidAllowedScopes(format!(
                    "forbidden or invalid scope: {scope:?}"
                )));
            }
        }
        Ok(Self {
            max_delta_norm: normalize_zero(max_delta_norm),
            max_budget_ratio: normalize_zero(max_budget_ratio),
            max_forgetting_tolerance: normalize_zero(max_forgetting_tolerance),
            max_cumulative_delta_norm: normalize_zero(max_cumulative_delta_norm),
            allowed_scopes,
            delta_tolerance: normalize_zero(delta_tolerance),
        })
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.max_delta_norm
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.max_budget_ratio
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.max_forgetting_tolerance
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.max_cumulative_delta_norm
    }

    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }

    pub fn delta_tolerance(&self) -> f64 {
        self.delta_tolerance
    }

    pub fn to_canonical_json_value(&self) -> Value {
        json!({
            "allowed_scopes": self.allowed_scopes,
            "delta_tolerance": self.delta_tolerance,
            "max_budget_ratio": self.max_budget_ratio,
            "max_cumulative_delta_norm": self.max_cumulative_delta_norm,
            "max_delta_norm": self.max_delta_norm,
            "max_forgetting_tolerance": self.max_forgetting_tolerance,
        })
    }
}

/// Proposal submitted to `MetacognitiveGate::evaluate_proposal`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateProposal {
    pub proposal_id: String,
    pub delta_norm: f64,
    pub budget_ratio: f64,
    pub forgetting_estimate: f64,
    pub weights_before: Option<WeightSnapshot>,
    pub weights_after: Option<WeightSnapshot>,
    pub model_hash_before: Option<String>,
    pub target_scope: Option<String>,
}

impl GateProposal {
    fn to_canonical_snapshot_value(&self) -> Value {
        json!({
            "budget_ratio": canonical_float_value(self.budget_ratio),
            "delta_norm": canonical_float_value(self.delta_norm),
            "forgetting_estimate": canonical_float_value(self.forgetting_estimate),
            "model_hash_before": self.model_hash_before,
            "proposal_id": self.proposal_id,
            "target_scope": self.target_scope,
            "weights_after": self.weights_after.as_ref().map(WeightSnapshot::to_canonical_snapshot_value),
            "weights_before": self.weights_before.as_ref().map(WeightSnapshot::to_canonical_snapshot_value),
        })
    }
}

/// Immutable decision returned by `MetacognitiveGate` with canonical SHA-256 `proof_hash` (`MG-7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateDecision {
    pub approved: bool,
    pub status: String,
    pub recomputed_delta_norm: Option<f64>,
    pub model_hash_after: Option<String>,
    pub proof_hash: String,
}

/// Append-only ledger record of every gate evaluation (`MG-5`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub sequence: u64,
    pub proposal_id: Option<String>,
    pub target_scope: Option<String>,
    pub model_hash_before: Option<String>,
    pub model_hash_after: Option<String>,
    pub recomputed_delta_norm: Option<f64>,
    pub approved: bool,
    pub status: String,
    pub proof_hash: String,
}

/// Mutable lineage state snapshot of `MetacognitiveGate` (excludes immutable `GatePolicy` per `MG-6`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateStateSnapshot {
    pub active_model_hash: Option<String>,
    pub cumulative_delta_norm: f64,
    pub consumed_proposal_ids: Vec<String>,
    pub superseded_hashes: Vec<String>,
    pub approved_transitions: Vec<(String, String)>,
    pub ledger: Vec<LedgerEntry>,
}

/// Stateful fail-closed metacognitive gate enforcing invariants `MG-1` through `MG-7`.
#[derive(Debug, Clone)]
pub struct MetacognitiveGate {
    policy: GatePolicy,
    active_model_hash: Option<String>,
    cumulative_delta_norm: f64,
    consumed_proposal_ids: HashSet<String>,
    superseded_hashes: HashSet<String>,
    approved_transitions: HashSet<(String, String)>,
    ledger: Vec<LedgerEntry>,
}

impl Default for MetacognitiveGate {
    fn default() -> Self {
        Self::with_policy(GatePolicy::default(), None, None)
            .expect("default MetacognitiveGate is valid")
    }
}

impl MetacognitiveGate {
    /// Creates a gate with validated policy and optional initial weights or model hash.
    pub fn with_policy(
        policy: GatePolicy,
        initial_weights: Option<&WeightSnapshot>,
        initial_model_hash: Option<String>,
    ) -> Result<Self, GateError> {
        let active_model_hash = if let Some(weights) = initial_weights {
            Some(compute_weights_hash(weights)?)
        } else if let Some(hash) = initial_model_hash {
            if hash.trim().is_empty() {
                return Err(GateError::InvalidInitialModelHash(
                    "initial_model_hash must be a non-empty string".into(),
                ));
            }
            Some(hash)
        } else {
            None
        };

        Ok(Self {
            policy,
            active_model_hash,
            cumulative_delta_norm: 0.0,
            consumed_proposal_ids: HashSet::new(),
            superseded_hashes: HashSet::new(),
            approved_transitions: HashSet::new(),
            ledger: Vec::new(),
        })
    }

    pub fn policy(&self) -> &GatePolicy {
        &self.policy
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.policy.max_delta_norm()
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.policy.max_budget_ratio()
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.policy.max_forgetting_tolerance()
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.policy.max_cumulative_delta_norm()
    }

    pub fn allowed_scopes(&self) -> &[String] {
        self.policy.allowed_scopes()
    }

    pub fn active_model_hash(&self) -> Option<&str> {
        self.active_model_hash.as_deref()
    }

    pub fn cumulative_delta_norm(&self) -> f64 {
        self.cumulative_delta_norm
    }

    pub fn ledger(&self) -> &[LedgerEntry] {
        &self.ledger
    }

    /// Captures the mutable lineage state of the gate without exposing or altering `GatePolicy` (`MG-6`).
    pub fn capture_state(&self) -> GateStateSnapshot {
        let mut consumed_proposal_ids: Vec<String> =
            self.consumed_proposal_ids.iter().cloned().collect();
        consumed_proposal_ids.sort();
        let mut superseded_hashes: Vec<String> = self.superseded_hashes.iter().cloned().collect();
        superseded_hashes.sort();
        let mut approved_transitions: Vec<(String, String)> =
            self.approved_transitions.iter().cloned().collect();
        approved_transitions.sort();
        GateStateSnapshot {
            active_model_hash: self.active_model_hash.clone(),
            cumulative_delta_norm: normalize_zero(self.cumulative_delta_norm),
            consumed_proposal_ids,
            superseded_hashes,
            approved_transitions,
            ledger: self.ledger.clone(),
        }
    }

    /// Restores the mutable lineage state of the gate while keeping `GatePolicy` immutable (`MG-6`).
    pub fn restore_state(&mut self, state: GateStateSnapshot) -> Result<(), GateError> {
        if let Some(ref active_hash) = state.active_model_hash {
            if active_hash.trim().is_empty() {
                return Err(GateError::InvalidState(
                    "active_model_hash must be a non-empty string".into(),
                ));
            }
        }
        if !is_valid_non_negative_metric(state.cumulative_delta_norm) {
            return Err(GateError::InvalidState(
                "cumulative_delta_norm must be finite and non-negative".into(),
            ));
        }

        let mut consumed_proposal_ids = HashSet::with_capacity(state.consumed_proposal_ids.len());
        for pid in state.consumed_proposal_ids {
            if pid.is_empty() {
                return Err(GateError::InvalidState(
                    "consumed_proposal_ids cannot contain empty strings".into(),
                ));
            }
            consumed_proposal_ids.insert(pid);
        }

        let mut superseded_hashes = HashSet::with_capacity(state.superseded_hashes.len());
        for hash in state.superseded_hashes {
            if hash.is_empty() {
                return Err(GateError::InvalidState(
                    "superseded_hashes cannot contain empty strings".into(),
                ));
            }
            superseded_hashes.insert(hash);
        }

        let approved_transitions: HashSet<(String, String)> =
            state.approved_transitions.into_iter().collect();

        let mut restored_ledger = Vec::with_capacity(state.ledger.len());
        for mut entry in state.ledger {
            if let Some(recomputed) = entry.recomputed_delta_norm {
                if !is_valid_non_negative_metric(recomputed) {
                    return Err(GateError::InvalidState(
                        "ledger entry recomputed_delta_norm must be finite and non-negative".into(),
                    ));
                }
                entry.recomputed_delta_norm = Some(normalize_zero(recomputed));
            }
            restored_ledger.push(entry);
        }

        self.active_model_hash = state.active_model_hash;
        self.cumulative_delta_norm = normalize_zero(state.cumulative_delta_norm);
        self.consumed_proposal_ids = consumed_proposal_ids;
        self.superseded_hashes = superseded_hashes;
        self.approved_transitions = approved_transitions;
        self.ledger = restored_ledger;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        proposal_snapshot: Value,
        proposal_id_str: Option<String>,
        target_scope_str: Option<String>,
        approved: bool,
        status: &str,
        recomputed_delta_norm: Option<f64>,
        model_hash_before: Option<String>,
        model_hash_after: Option<String>,
        record_proposal_id: bool,
    ) -> GateDecision {
        let sequence = self.ledger.len() as u64;
        let norm_recomputed = recomputed_delta_norm.map(normalize_zero);
        let cumulative_after = if approved {
            normalize_zero(self.cumulative_delta_norm + norm_recomputed.unwrap_or(0.0))
        } else {
            self.cumulative_delta_norm
        };

        let proof_payload = json!({
            "decision": {
                "active_model_hash_before": self.active_model_hash,
                "approved": approved,
                "cumulative_delta_norm_after": cumulative_after,
                "model_hash_after": model_hash_after,
                "recomputed_delta_norm": norm_recomputed,
                "sequence": sequence,
                "status": status,
            },
            "policy": self.policy.to_canonical_json_value(),
            "proposal": proposal_snapshot,
        });
        let proof_hash = sha256_canonical_json(&proof_payload);

        if approved {
            self.cumulative_delta_norm = cumulative_after;
            if let (Some(ref before), Some(ref after)) = (&model_hash_before, &model_hash_after) {
                if before != after {
                    self.superseded_hashes.insert(before.clone());
                    self.approved_transitions
                        .insert((before.clone(), after.clone()));
                }
            }
            if let Some(ref after) = model_hash_after {
                self.active_model_hash = Some(after.clone());
            }
        }

        if record_proposal_id {
            if let Some(ref pid) = proposal_id_str {
                self.consumed_proposal_ids.insert(pid.clone());
            }
        }

        let entry = LedgerEntry {
            sequence,
            proposal_id: proposal_id_str,
            target_scope: target_scope_str,
            model_hash_before,
            model_hash_after: model_hash_after.clone(),
            recomputed_delta_norm: norm_recomputed,
            approved,
            status: status.to_string(),
            proof_hash: proof_hash.clone(),
        };
        self.ledger.push(entry);

        GateDecision {
            approved,
            status: status.to_string(),
            recomputed_delta_norm: norm_recomputed,
            model_hash_after: if approved {
                model_hash_after
            } else {
                self.active_model_hash.clone()
            },
            proof_hash,
        }
    }

    /// Fail-closed helper for callers (such as Python adapters) that encounter
    /// malformed proposal objects or non-numeric types before constructing a `GateProposal`.
    pub fn record_invalid_proposal(
        &mut self,
        invalid_snapshot_json: &str,
        proposal_id: Option<String>,
        target_scope: Option<String>,
    ) -> GateDecision {
        let snapshot: Value = serde_json::from_str(invalid_snapshot_json)
            .unwrap_or_else(|_| json!({ "invalid_proposal": invalid_snapshot_json }));
        let pid = proposal_id.filter(|s| !s.is_empty());
        self.finalize(
            snapshot,
            pid,
            target_scope,
            false,
            REJECTED_INVALID_METRICS,
            None,
            None,
            None,
            false,
        )
    }

    /// Evaluates a proposal in fail-closed mode enforcing `MG-1` through `MG-7`.
    pub fn evaluate_proposal(&mut self, proposal: &GateProposal) -> GateDecision {
        let snapshot = proposal.to_canonical_snapshot_value();
        let pid = if proposal.proposal_id.is_empty() {
            None
        } else {
            Some(proposal.proposal_id.clone())
        };
        let scope_opt = proposal.target_scope.clone();

        if proposal.proposal_id.trim().is_empty() {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        // MG-2: strict finite non-negative scalar validation.
        if !(is_valid_non_negative_metric(proposal.delta_norm)
            && is_valid_non_negative_metric(proposal.budget_ratio)
            && is_valid_non_negative_metric(proposal.forgetting_estimate))
        {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        // MG-6: block self-modification of gate/authority/policy via proposal_id or target_scope,
        // and enforce allowlisted target_scope.
        if targets_protected_authority(&proposal.proposal_id) {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_AUTHORITY_VIOLATION,
                None,
                None,
                None,
                false,
            );
        }
        let valid_scope = match proposal.target_scope.as_deref() {
            Some(scope) => {
                !is_forbidden_scope(scope)
                    && !targets_protected_authority(scope)
                    && self.policy.allowed_scopes.iter().any(|s| s == scope)
            }
            None => false,
        };
        if !valid_scope {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_AUTHORITY_VIOLATION,
                None,
                None,
                None,
                false,
            );
        }

        // MG-5: reject replayed proposal_id.
        if self.consumed_proposal_ids.contains(&proposal.proposal_id) {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_APPROVAL_REPLAY,
                None,
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-1 & MG-2: require real weights and validate finite aligned tensors.
        let (weights_before, weights_after) =
            match (&proposal.weights_before, &proposal.weights_after) {
                (Some(b), Some(a)) => (b, a),
                _ => {
                    return self.finalize(
                        snapshot,
                        pid,
                        scope_opt,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let (before_vec, after_vec) =
            match extract_aligned_weight_vectors(weights_before, weights_after) {
                Ok(pair) => pair,
                Err(WeightAlignError::StructuralMismatch) => {
                    return self.finalize(
                        snapshot,
                        pid,
                        scope_opt,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                Err(WeightAlignError::InvalidValues) => {
                    return self.finalize(
                        snapshot,
                        pid,
                        scope_opt,
                        false,
                        REJECTED_INVALID_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let sum_sq: f64 = after_vec
            .iter()
            .zip(before_vec.iter())
            .map(|(a, b)| {
                let d = a - b;
                d * d
            })
            .sum();
        let recomputed_delta = sum_sq.sqrt();
        if !is_valid_non_negative_metric(recomputed_delta) {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        if !math_isclose(
            recomputed_delta,
            proposal.delta_norm,
            self.policy.delta_tolerance,
            self.policy.delta_tolerance,
        ) {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_FALSIFIED_METRICS,
                Some(recomputed_delta),
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-4 & MG-5: canonical weight hashes and active predecessor binding.
        let computed_hash_before = match compute_weights_hash(weights_before) {
            Ok(h) => h,
            Err(_) => {
                return self.finalize(
                    snapshot,
                    pid,
                    scope_opt,
                    false,
                    REJECTED_INVALID_METRICS,
                    None,
                    None,
                    None,
                    false,
                );
            }
        };
        let computed_hash_after = match compute_weights_hash(weights_after) {
            Ok(h) => h,
            Err(_) => {
                return self.finalize(
                    snapshot,
                    pid,
                    scope_opt,
                    false,
                    REJECTED_INVALID_METRICS,
                    None,
                    None,
                    None,
                    false,
                );
            }
        };

        let declared_hash_before = match proposal.model_hash_before.as_deref() {
            Some(h) if !h.trim().is_empty() => h,
            _ => {
                return self.finalize(
                    snapshot,
                    pid,
                    scope_opt,
                    false,
                    REJECTED_STALE_PREDECESSOR,
                    Some(recomputed_delta),
                    None,
                    Some(computed_hash_after),
                    false,
                );
            }
        };

        if self.superseded_hashes.contains(declared_hash_before) {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before.to_string()),
                Some(computed_hash_after),
                false,
            );
        }

        if computed_hash_before != computed_hash_after
            && self
                .approved_transitions
                .contains(&(computed_hash_before.clone(), computed_hash_after.clone()))
        {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before.to_string()),
                Some(computed_hash_after),
                false,
            );
        }

        if declared_hash_before != computed_hash_before {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
                Some(declared_hash_before.to_string()),
                Some(computed_hash_after),
                false,
            );
        }

        if let Some(ref active) = self.active_model_hash {
            if declared_hash_before != active {
                return self.finalize(
                    snapshot,
                    pid,
                    scope_opt,
                    false,
                    REJECTED_STALE_PREDECESSOR,
                    Some(recomputed_delta),
                    Some(declared_hash_before.to_string()),
                    Some(computed_hash_after),
                    false,
                );
            }
        }

        // MG-3: individual and cumulative containment bounds.
        if recomputed_delta > self.policy.max_delta_norm {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_DELTA_NORM_VIOLATION,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if proposal.budget_ratio > self.policy.max_budget_ratio {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_BUDGET_EXHAUSTED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if proposal.forgetting_estimate > self.policy.max_forgetting_tolerance {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_CATASTROPHIC_FORGETTING_RISK,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if self.cumulative_delta_norm + recomputed_delta
            > self.policy.max_cumulative_delta_norm + CUMULATIVE_BUDGET_EPSILON
        {
            return self.finalize(
                snapshot,
                pid,
                scope_opt,
                false,
                REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        self.finalize(
            snapshot,
            pid,
            scope_opt,
            true,
            STATUS_AUTHORIZED,
            Some(recomputed_delta),
            Some(computed_hash_before),
            Some(computed_hash_after),
            true,
        )
    }
}
