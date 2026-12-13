use arkhe_agi_lean_bridge::AuthorityStepDeltaBounds;
use arkhe_ann_spec::{ConvergenceBounds, DEFAULT_MAX_GRAD_NORM_FP};
use arkhe_core::hash_blake3;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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

pub fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStepDeltaBounds {
    pub max_weight_norm_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

impl Default for PolicyStepDeltaBounds {
    fn default() -> Self {
        let cb = ConvergenceBounds::default();
        Self {
            max_weight_norm_e6: cb.max_weight_norm_fp,
            min_entropy_e6: cb.min_entropy_fp,
            max_entropy_e6: cb.max_entropy_fp,
            max_loss_delta_e6: cb.max_loss_delta_fp.max(0) as u64,
        }
    }
}

impl From<PolicyStepDeltaBounds> for AuthorityStepDeltaBounds {
    fn from(b: PolicyStepDeltaBounds) -> Self {
        Self {
            max_weight_norm_e6: b.max_weight_norm_e6,
            min_entropy_e6: b.min_entropy_e6,
            max_entropy_e6: b.max_entropy_e6,
            max_loss_delta_e6: b.max_loss_delta_e6,
        }
    }
}

/// Canonical Rust policy manifest governing all RSI promotion decisions across repositories.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorityPolicyManifest {
    pub trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    #[serde(default)]
    pub convergence_bounds: ConvergenceBounds,
    #[serde(default = "default_max_grad_norm_fp")]
    pub max_grad_norm_fp: u64,
    #[serde(default)]
    pub step_delta_bounds: PolicyStepDeltaBounds,
    #[serde(default)]
    pub agi_kernel_sha256: Option<String>,
    #[serde(default)]
    pub agi_kernel_lib_path: Option<PathBuf>,
    #[serde(default)]
    pub require_lean_kernel: bool,
    #[serde(default = "default_constitutional_quorum")]
    pub constitutional_quorum: usize,
    #[serde(default)]
    pub authorized_constitutional_verifiers: Vec<[u8; 32]>,
    #[serde(default = "default_epoch")]
    pub current_epoch: u64,
    #[serde(default = "default_max_delta_norm")]
    pub max_delta_norm: f64,
    #[serde(default = "default_max_budget_ratio")]
    pub max_budget_ratio: f64,
    #[serde(default = "default_max_forgetting_tolerance")]
    pub max_forgetting_tolerance: f64,
    #[serde(default = "default_max_cumulative_delta_norm")]
    pub max_cumulative_delta_norm: f64,
    #[serde(default = "default_delta_tolerance")]
    pub delta_tolerance: f64,
    #[serde(default = "default_allowed_scopes")]
    pub allowed_scopes: Vec<String>,
}

fn default_max_grad_norm_fp() -> u64 {
    DEFAULT_MAX_GRAD_NORM_FP
}

fn default_constitutional_quorum() -> usize {
    2
}

fn default_epoch() -> u64 {
    1
}

fn default_max_delta_norm() -> f64 {
    5.0
}

fn default_max_budget_ratio() -> f64 {
    0.8
}

fn default_max_forgetting_tolerance() -> f64 {
    0.15
}

fn default_max_cumulative_delta_norm() -> f64 {
    10.0
}

fn default_delta_tolerance() -> f64 {
    1e-6
}

fn default_allowed_scopes() -> Vec<String> {
    DEFAULT_ALLOWED_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

impl AuthorityPolicyManifest {
    pub fn with_trusted_pubkeys(trusted_telemetry_pubkeys: Vec<[u8; 32]>) -> Self {
        Self {
            trusted_telemetry_pubkeys,
            convergence_bounds: ConvergenceBounds::default(),
            max_grad_norm_fp: default_max_grad_norm_fp(),
            step_delta_bounds: PolicyStepDeltaBounds::default(),
            agi_kernel_sha256: None,
            agi_kernel_lib_path: None,
            require_lean_kernel: false,
            constitutional_quorum: default_constitutional_quorum(),
            authorized_constitutional_verifiers: Vec::new(),
            current_epoch: default_epoch(),
            max_delta_norm: default_max_delta_norm(),
            max_budget_ratio: default_max_budget_ratio(),
            max_forgetting_tolerance: default_max_forgetting_tolerance(),
            max_cumulative_delta_norm: default_max_cumulative_delta_norm(),
            delta_tolerance: default_delta_tolerance(),
            allowed_scopes: default_allowed_scopes(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.trusted_telemetry_pubkeys.is_empty() {
            return Err(
                "trusted_telemetry_pubkeys não pode ser vazio (política fail-closed)".to_string(),
            );
        }
        if self.require_lean_kernel {
            let sha = self
                .agi_kernel_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "ARKHE_AGI_KERNEL_SHA256 obrigatório quando require_lean_kernel=true"
                        .to_string()
                })?;
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("agi_kernel_sha256 inválido: {sha}"));
            }
        } else if let Some(sha) = self.agi_kernel_sha256.as_deref().map(str::trim) {
            if !sha.is_empty() && (sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit())) {
                return Err(format!("agi_kernel_sha256 inválido: {sha}"));
            }
        }
        if self.step_delta_bounds.min_entropy_e6 > self.step_delta_bounds.max_entropy_e6 {
            return Err("step_delta_bounds inválido: min_entropy_e6 > max_entropy_e6".to_string());
        }
        if !self.max_delta_norm.is_finite()
            || self.max_delta_norm <= 0.0
            || !self.max_budget_ratio.is_finite()
            || self.max_budget_ratio <= 0.0
            || !self.max_forgetting_tolerance.is_finite()
            || self.max_forgetting_tolerance < 0.0
            || !self.max_cumulative_delta_norm.is_finite()
            || self.max_cumulative_delta_norm <= 0.0
            || !self.delta_tolerance.is_finite()
            || self.delta_tolerance < 0.0
        {
            return Err("Limiares numéricos inválidos no manifesto de política".to_string());
        }
        if self.allowed_scopes.is_empty() {
            return Err("allowed_scopes não pode ser vazio".to_string());
        }
        for scope in &self.allowed_scopes {
            if is_forbidden_scope(scope) {
                return Err(format!("Escopo proibido no manifesto: '{scope}'"));
            }
        }
        Ok(())
    }

    pub fn trusted_telemetry_pubkeys_hex(&self) -> Vec<String> {
        self.trusted_telemetry_pubkeys
            .iter()
            .map(hex::encode)
            .collect()
    }

    pub fn digest_hex(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        hash_blake3(&bytes).to_hex()
    }
}
