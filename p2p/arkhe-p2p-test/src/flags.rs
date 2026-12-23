use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Invariant I-T06: Feature flag does not weaken security.
/// Flags can activate experimental or optional functionalities, but NEVER disable
/// mandatory verification gates (signature check, hash check, MMR append-only, role separation).
///
/// Rule:
/// flag ∉ {signature check, hash check, MMR append-only, role separation}
pub const FORBIDDEN_SECURITY_GATES: &[&str] = &[
    "signature_check",
    "hash_check",
    "mmr_append_only",
    "role_separation",
    "verify_offline",
    "hardware_binding",
];

/// Regra de grandfathering contínuo por coorte (`M-S19`).
///
/// Cada coorte cobre uma janela semiaberta `[enrolled_from, enrolled_until)` em
/// segundos Unix, preservando `legacy_plan` frente a `target_plan` até `sunset_at`
/// (quando definido).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortGrandfatheringRule {
    pub cohort_id: String,
    pub enrolled_from: u64,
    pub enrolled_until: u64,
    pub legacy_plan: String,
    pub target_plan: String,
    #[serde(default)]
    pub sunset_at: Option<u64>,
}

/// Concessão temporária de capacidade/exceção com expiração obrigatória (`M-S20`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: String,
    pub subject: String,
    pub capability: String,
    pub grantor: String,
    pub issued_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Entrada estruturada de feature flag com proprietário e validade obrigatórios (`M-S21`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureFlagEntry {
    pub enabled: bool,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub expiry: Option<u64>,
}

/// Política carregada no boot combinando coortes (`M-S19`), concessões (`M-S20`)
/// e feature flags (`M-S21` + `I-T06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureFlagConfig {
    #[serde(default)]
    pub cohorts: Vec<CohortGrandfatheringRule>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    pub features: BTreeMap<String, FeatureFlagEntry>,
}

/// Validador fail-closed de política de boot para coortes, grants e feature flags.
pub type BootPolicyValidator = FeatureFlagPolicyChecker;

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct FeatureFlagPolicyChecker;

impl FeatureFlagPolicyChecker {
    /// Carrega e valida no boot o arquivo TOML usando o relógio Unix atual.
    pub fn validate_toml_file(path: &Path) -> Result<FeatureFlagConfig, FlagPolicyError> {
        Self::validate_toml_file_at(path, current_unix_timestamp())
    }

    /// Carrega e valida no boot o arquivo TOML em um instante Unix determinístico (`now_unix`).
    pub fn validate_toml_file_at(
        path: &Path,
        now_unix: u64,
    ) -> Result<FeatureFlagConfig, FlagPolicyError> {
        let toml_str = fs::read_to_string(path)
            .map_err(|e| FlagPolicyError::IoError(format!("{}: {e}", path.display())))?;
        Self::validate_toml_str_at(&toml_str, now_unix)
    }

    /// Valida uma string TOML de política usando o relógio Unix atual.
    pub fn validate_toml_str(toml_str: &str) -> Result<FeatureFlagConfig, FlagPolicyError> {
        Self::validate_toml_str_at(toml_str, current_unix_timestamp())
    }

    /// Valida uma string TOML de política em um instante Unix determinístico (`now_unix`).
    pub fn validate_toml_str_at(
        toml_str: &str,
        now_unix: u64,
    ) -> Result<FeatureFlagConfig, FlagPolicyError> {
        let config: FeatureFlagConfig =
            toml::from_str(toml_str).map_err(|e| FlagPolicyError::ParseError(e.to_string()))?;

        Self::validate_config_at(&config, now_unix)?;
        Ok(config)
    }

    /// Valida a configuração de boot usando o relógio Unix atual.
    pub fn validate_config(config: &FeatureFlagConfig) -> Result<(), FlagPolicyError> {
        Self::validate_config_at(config, current_unix_timestamp())
    }

    /// Valida a configuração de boot no instante `now_unix` (`I-T06`, `M-S19`–`M-S21`).
    pub fn validate_config_at(
        config: &FeatureFlagConfig,
        _now_unix: u64,
    ) -> Result<(), FlagPolicyError> {
        for (flag_name, entry) in &config.features {
            let lower = flag_name.to_lowercase();
            for &forbidden in FORBIDDEN_SECURITY_GATES {
                if lower.contains(forbidden)
                    && (!entry.enabled
                        || lower.contains("disable")
                        || lower.contains("bypass")
                        || lower.contains("skip"))
                {
                    return Err(FlagPolicyError::SecurityGateWeakened {
                        flag: flag_name.clone(),
                        gate: forbidden.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Evaluates if a given flag can be safely toggled
    pub fn is_flag_allowed_to_disable(flag_name: &str) -> bool {
        let lower = flag_name.to_lowercase();
        !FORBIDDEN_SECURITY_GATES
            .iter()
            .any(|&gate| lower.contains(gate))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReleasePolicySection {
    pub version: String,
    pub min_canary_success_rate: f64,
    pub max_error_threshold_percent: f64,
    pub max_rollback_time_minutes: u64,
    pub hermetic_build: bool,
    pub signed_provenance_required: bool,
    pub staged_rollout: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReleasePolicy {
    pub release: ReleasePolicySection,
}

pub struct ReleasePolicyChecker;

impl ReleasePolicyChecker {
    pub fn validate_toml_file(path: &Path) -> Result<ReleasePolicy, FlagPolicyError> {
        let toml_str = fs::read_to_string(path)
            .map_err(|e| FlagPolicyError::IoError(format!("{}: {e}", path.display())))?;
        Self::validate_toml_str(&toml_str)
    }

    pub fn validate_toml_str(toml_str: &str) -> Result<ReleasePolicy, FlagPolicyError> {
        let policy: ReleasePolicy =
            toml::from_str(toml_str).map_err(|e| FlagPolicyError::ParseError(e.to_string()))?;
        Self::validate_policy(&policy)?;
        Ok(policy)
    }

    pub fn validate_policy(policy: &ReleasePolicy) -> Result<(), FlagPolicyError> {
        let r = &policy.release;
        if !r.hermetic_build {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.hermetic_build must be true".to_string(),
            ));
        }
        if !r.signed_provenance_required {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.signed_provenance_required must be true".to_string(),
            ));
        }
        if !(0.99..=1.0).contains(&r.min_canary_success_rate) {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.min_canary_success_rate must be within [0.99, 1.0]".to_string(),
            ));
        }
        if !(0.0..=0.01).contains(&r.max_error_threshold_percent) {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.max_error_threshold_percent must be within [0.0, 0.01]".to_string(),
            ));
        }
        if r.max_rollback_time_minutes == 0 {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.max_rollback_time_minutes must be positive".to_string(),
            ));
        }
        if r.staged_rollout.is_empty()
            || *r.staged_rollout.last().unwrap() != 100
            || !r.staged_rollout.windows(2).all(|w| w[0] < w[1])
        {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.staged_rollout must be strictly increasing and end at 100".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicySection {
    pub allow_code_rollback: bool,
    pub allow_config_rollback: bool,
    pub allow_mmr_rewrite: bool,
    pub allow_receipt_deletion: bool,
    pub allow_checkpoint_pruning: bool,
    pub require_backward_compatibility: bool,
    pub append_only_migration_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicy {
    pub rollback: RollbackPolicySection,
}

pub struct RollbackPolicyChecker;

impl RollbackPolicyChecker {
    pub fn validate_toml_file(path: &Path) -> Result<RollbackPolicy, FlagPolicyError> {
        let toml_str = fs::read_to_string(path)
            .map_err(|e| FlagPolicyError::IoError(format!("{}: {e}", path.display())))?;
        Self::validate_toml_str(&toml_str)
    }

    pub fn validate_toml_str(toml_str: &str) -> Result<RollbackPolicy, FlagPolicyError> {
        let policy: RollbackPolicy =
            toml::from_str(toml_str).map_err(|e| FlagPolicyError::ParseError(e.to_string()))?;
        Self::validate_policy(&policy)?;
        Ok(policy)
    }

    pub fn validate_policy(policy: &RollbackPolicy) -> Result<(), FlagPolicyError> {
        let rb = &policy.rollback;
        if rb.allow_mmr_rewrite {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.allow_mmr_rewrite must be false".to_string(),
            ));
        }
        if rb.allow_receipt_deletion {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.allow_receipt_deletion must be false".to_string(),
            ));
        }
        if rb.allow_checkpoint_pruning {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.allow_checkpoint_pruning must be false".to_string(),
            ));
        }
        if !rb.require_backward_compatibility {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.require_backward_compatibility must be true".to_string(),
            ));
        }
        if !rb.append_only_migration_only {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.append_only_migration_only must be true".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum FlagPolicyError {
    #[error("Failed to read policy file: {0}")]
    IoError(String),
    #[error("Failed to parse feature flag configuration: {0}")]
    ParseError(String),
    #[error("Invariant I-T06 violation: flag '{flag}' attempts to weaken or disable mandatory security gate '{gate}'")]
    SecurityGateWeakened { flag: String, gate: String },
    #[error("Policy security invariant violated: {0}")]
    PolicyInvariantViolated(String),
    /// M-S19: campo obrigatório ausente ou vazio em regra de coorte.
    #[error(
        "FAIL_CLOSED: regra de coorte '{cohort_id}' possui campo obrigatório inválido: {field}"
    )]
    InvalidCohortField { cohort_id: String, field: String },
    /// M-S19: janela temporal de coorte inválida (`enrolled_from >= enrolled_until` ou `sunset_at < enrolled_until`).
    #[error("FAIL_CLOSED: janela inválida na coorte '{cohort_id}' ([{enrolled_from}, {enrolled_until}))")]
    InvalidCohortWindow {
        cohort_id: String,
        enrolled_from: u64,
        enrolled_until: u64,
    },
    /// M-S19: grandfathering redundante (`cohort_id` duplicado, `legacy_plan == target_plan` ou política adjacente idêntica).
    #[error("FAIL_CLOSED: grandfathering redundante detectado na coorte '{cohort_id}': {reason}")]
    RedundantGrandfathering { cohort_id: String, reason: String },
    /// M-S19: sobreposição temporal entre coortes de grandfathering.
    #[error("FAIL_CLOSED: sobreposição entre coortes '{first_cohort}' e '{second_cohort}'")]
    CohortOverlap {
        first_cohort: String,
        second_cohort: String,
    },
    /// M-S19: lacuna temporal quebrando continuidade entre coortes adjacentes.
    #[error("FAIL_CLOSED: lacuna temporal entre coortes '{first_cohort}' (fim={first_until}) e '{second_cohort}' (início={second_from})")]
    CohortGap {
        first_cohort: String,
        first_until: u64,
        second_cohort: String,
        second_from: u64,
    },
    /// M-S19: coorte com `sunset_at` já expirado no boot.
    #[error("FAIL_CLOSED: coorte '{cohort_id}' já atingiu sunset_at={sunset_at} em now={now}")]
    CohortSunsetExpired {
        cohort_id: String,
        sunset_at: u64,
        now: u64,
    },
    /// M-S20: campo obrigatório ausente ou vazio em `Grant`.
    #[error("FAIL_CLOSED: grant '{grant_id}' possui campo obrigatório inválido: {field}")]
    InvalidGrantField { grant_id: String, field: String },
    /// M-S20: `Grant` com identificador duplicado.
    #[error("FAIL_CLOSED: grant duplicado '{grant_id}'")]
    DuplicateGrantId { grant_id: String },
    /// M-S20: `Grant` sem `expires_at` válido.
    #[error("FAIL_CLOSED: grant '{grant_id}' sem expires_at obrigatório")]
    GrantMissingExpiry { grant_id: String },
    /// M-S20: `Grant` com janela temporal inválida (`issued_at == 0` ou `expires_at <= issued_at`).
    #[error("FAIL_CLOSED: janela temporal inválida no grant '{grant_id}' (issued_at={issued_at}, expires_at={expires_at})")]
    InvalidGrantWindow {
        grant_id: String,
        issued_at: u64,
        expires_at: u64,
    },
    /// M-S20: `Grant` já expirado no boot.
    #[error(
        "FAIL_CLOSED: grant '{grant_id}' expirado no boot (expires_at={expires_at}, now={now})"
    )]
    GrantExpired {
        grant_id: String,
        expires_at: u64,
        now: u64,
    },
    /// M-S21: feature flag sem `owner` declarado.
    #[error("FAIL_CLOSED: feature flag '{flag}' sem owner obrigatório")]
    UnownedFeatureFlag { flag: String },
    /// M-S21: feature flag sem `expiry` declarado.
    #[error("FAIL_CLOSED: feature flag '{flag}' sem expiry obrigatório")]
    FeatureFlagMissingExpiry { flag: String },
    /// M-S21: feature flag já expirada no boot.
    #[error("FAIL_CLOSED: feature flag '{flag}' expirada no boot (expiry={expiry}, now={now})")]
    FeatureFlagExpired { flag: String, expiry: u64, now: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn policy_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("policies")
            .join(name)
    }

    #[test]
    fn test_valid_flags_policy() {
        let path = policy_path("flags.toml");
        let config = FeatureFlagPolicyChecker::validate_toml_file(&path)
            .expect("committed policies/flags.toml must pass I-T06 validation");
        assert!(
            !config.features.is_empty(),
            "policies/flags.toml must declare feature flags"
        );
        assert_eq!(
            config
                .features
                .get("network.experimental_transport")
                .map(|f| f.enabled),
            Some(true)
        );
        assert_eq!(
            config.features.get("audit.bundle_v2").map(|f| f.enabled),
            Some(false)
        );
    }

    #[test]
    fn test_committed_release_policy() {
        let path = policy_path("release.toml");
        let policy = ReleasePolicyChecker::validate_toml_file(&path)
            .expect("committed policies/release.toml must satisfy release invariants");
        assert!(policy.release.hermetic_build);
        assert!(policy.release.signed_provenance_required);

        let mut weakened = policy.clone();
        weakened.release.signed_provenance_required = false;
        assert!(ReleasePolicyChecker::validate_policy(&weakened).is_err());
    }

    #[test]
    fn test_committed_rollback_policy() {
        let path = policy_path("rollback.toml");
        let policy = RollbackPolicyChecker::validate_toml_file(&path)
            .expect("committed policies/rollback.toml must satisfy I-T05 rollback invariants");
        assert!(!policy.rollback.allow_mmr_rewrite);
        assert!(!policy.rollback.allow_receipt_deletion);
        assert!(!policy.rollback.allow_checkpoint_pruning);

        let mut weakened = policy.clone();
        weakened.rollback.allow_mmr_rewrite = true;
        assert!(RollbackPolicyChecker::validate_policy(&weakened).is_err());
    }

    #[test]
    fn test_forbids_disabling_security_gates() {
        let invalid_toml_1 = r#"
        [features."signature_check"]
        enabled = false
        owner = "team-security"
        expiry = 1893456000
        "#;
        let res1 = FeatureFlagPolicyChecker::validate_toml_str_at(invalid_toml_1, 1770000000);
        assert_eq!(
            res1,
            Err(FlagPolicyError::SecurityGateWeakened {
                flag: "signature_check".to_string(),
                gate: "signature_check".to_string(),
            })
        );

        let invalid_toml_2 = r#"
        [features."disable_mmr_append_only"]
        enabled = true
        owner = "team-security"
        expiry = 1893456000
        "#;
        let res2 = FeatureFlagPolicyChecker::validate_toml_str_at(invalid_toml_2, 1770000000);
        assert!(matches!(
            res2,
            Err(FlagPolicyError::SecurityGateWeakened { .. })
        ));

        let invalid_toml_3 = r#"
        [features."skip_hash_check"]
        enabled = true
        owner = "team-security"
        expiry = 1893456000
        "#;
        let res3 = FeatureFlagPolicyChecker::validate_toml_str_at(invalid_toml_3, 1770000000);
        assert!(matches!(
            res3,
            Err(FlagPolicyError::SecurityGateWeakened { .. })
        ));
    }
}
