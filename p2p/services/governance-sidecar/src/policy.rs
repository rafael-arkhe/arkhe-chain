use arkhe_agi_lean_bridge::AuthorityStepDeltaBounds;
use arkhe_ann_spec::{ConvergenceBounds, DEFAULT_MAX_GRAD_NORM_FP};
use arkhe_core::hash_blake3;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use unicode_normalization::is_nfc;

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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
        arkhe_metacognition::GatePolicy::new(
            self.max_delta_norm,
            self.max_budget_ratio,
            self.max_forgetting_tolerance,
            self.max_cumulative_delta_norm,
            self.delta_tolerance,
            self.allowed_scopes.clone(),
        )
        .map_err(|err| format!("Política do gate inválida no manifesto: {err}"))?;
        Ok(())
    }

    pub fn trusted_telemetry_pubkeys_hex(&self) -> Vec<String> {
        self.trusted_telemetry_pubkeys
            .iter()
            .map(hex::encode)
            .collect()
    }

    /// Calcula o digest BLAKE3 hexadecimal canônico (determinístico, fail-closed) do manifesto.
    ///
    /// Rejeita qualquer campo `f64` não-finito (`NaN`/`Infinity`), caminhos não-UTF-8 e qualquer
    /// string ou chave JSON fora da forma canônica Unicode NFC antes de serializar em JCS (RFC 8785).
    pub fn try_digest_hex(&self) -> Result<String, String> {
        let float_fields = [
            ("max_delta_norm", self.max_delta_norm),
            ("max_budget_ratio", self.max_budget_ratio),
            ("max_forgetting_tolerance", self.max_forgetting_tolerance),
            ("max_cumulative_delta_norm", self.max_cumulative_delta_norm),
            ("delta_tolerance", self.delta_tolerance),
        ];
        for (field, value) in float_fields {
            if !value.is_finite() {
                return Err(format!(
                    "FAIL_CLOSED: campo numérico '{field}' não-finito ({value}) proibido no digest canônico do manifesto"
                ));
            }
        }
        if let Some(ref path) = self.agi_kernel_lib_path {
            let path_str = path.to_str().ok_or_else(|| {
                "FAIL_CLOSED: agi_kernel_lib_path não é UTF-8 válido para digest canônico"
                    .to_string()
            })?;
            if !is_nfc(path_str) {
                return Err(
                    "FAIL_CLOSED: agi_kernel_lib_path fora da forma normal Unicode NFC".to_string(),
                );
            }
        }

        let value = serde_json::to_value(self).map_err(|err| {
            format!("FAIL_CLOSED: falha ao serializar AuthorityPolicyManifest para JSON: {err}")
        })?;
        let mut canonical_bytes = Vec::new();
        write_canonical_json_value(&value, &mut canonical_bytes)?;
        Ok(hash_blake3(&canonical_bytes).to_hex())
    }
}

fn write_canonical_json_string(s: &str, out: &mut Vec<u8>) -> Result<(), String> {
    if !is_nfc(s) {
        return Err(format!(
            "FAIL_CLOSED: string fora da forma normal Unicode NFC proibida no digest canônico: {s:?}"
        ));
    }
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{9}' => out.extend_from_slice(b"\\t"),
            '\u{a}' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\u{d}' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
    Ok(())
}

fn write_canonical_json_number(n: &serde_json::Number, out: &mut Vec<u8>) -> Result<(), String> {
    if let Some(i) = n.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    let f = n
        .as_f64()
        .ok_or_else(|| format!("FAIL_CLOSED: número JSON inválido no digest canônico: {n}"))?;
    if !f.is_finite() {
        return Err(format!(
            "FAIL_CLOSED: número não-finito ({f}) proibido no digest canônico"
        ));
    }
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    if f.fract() == 0.0 && f.abs() < 1e21 {
        out.extend_from_slice(format!("{f:.0}").as_bytes());
        return Ok(());
    }
    let formatted = serde_json::to_string(&f)
        .map_err(|err| format!("FAIL_CLOSED: falha ao formatar float canônico: {err}"))?;
    out.extend_from_slice(formatted.as_bytes());
    Ok(())
}

fn write_canonical_json_value(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        serde_json::Value::Null => {
            out.extend_from_slice(b"null");
            Ok(())
        }
        serde_json::Value::Bool(true) => {
            out.extend_from_slice(b"true");
            Ok(())
        }
        serde_json::Value::Bool(false) => {
            out.extend_from_slice(b"false");
            Ok(())
        }
        serde_json::Value::Number(n) => write_canonical_json_number(n, out),
        serde_json::Value::String(s) => write_canonical_json_string(s, out),
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value(item, out)?;
            }
            out.push(b']');
            Ok(())
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&str, &serde_json::Value)> = Vec::with_capacity(map.len());
            for (key, val) in map {
                if !is_nfc(key) {
                    return Err(format!(
                        "FAIL_CLOSED: chave JSON fora da forma normal Unicode NFC: {key:?}"
                    ));
                }
                entries.push((key.as_str(), val));
            }
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_string(key, out)?;
                out.push(b':');
                write_canonical_json_value(val, out)?;
            }
            out.push(b'}');
            Ok(())
        }
    }
}
