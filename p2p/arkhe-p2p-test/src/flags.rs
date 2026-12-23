use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
        now_unix: u64,
    ) -> Result<(), FlagPolicyError> {
        Self::validate_cohorts(&config.cohorts, now_unix)?;
        Self::validate_grants(&config.grants, now_unix)?;
        Self::validate_features(&config.features, now_unix)?;
        Ok(())
    }

    /// M-S19: valida grandfathering contínuo por coorte (sem lacunas, sobreposições,
    /// duplicatas, regras redundantes ou `sunset_at` expirado no boot).
    fn validate_cohorts(
        cohorts: &[CohortGrandfatheringRule],
        now_unix: u64,
    ) -> Result<(), FlagPolicyError> {
        let mut seen_ids = BTreeSet::new();
        for rule in cohorts {
            let cohort_id = rule.cohort_id.trim();
            if cohort_id.is_empty() {
                return Err(FlagPolicyError::InvalidCohortField {
                    cohort_id: rule.cohort_id.clone(),
                    field: "cohort_id".to_string(),
                });
            }
            if !seen_ids.insert(cohort_id) {
                return Err(FlagPolicyError::RedundantGrandfathering {
                    cohort_id: cohort_id.to_string(),
                    reason: "cohort_id duplicado".to_string(),
                });
            }

            let legacy_plan = rule.legacy_plan.trim();
            if legacy_plan.is_empty() {
                return Err(FlagPolicyError::InvalidCohortField {
                    cohort_id: cohort_id.to_string(),
                    field: "legacy_plan".to_string(),
                });
            }
            let target_plan = rule.target_plan.trim();
            if target_plan.is_empty() {
                return Err(FlagPolicyError::InvalidCohortField {
                    cohort_id: cohort_id.to_string(),
                    field: "target_plan".to_string(),
                });
            }
            if legacy_plan == target_plan {
                return Err(FlagPolicyError::RedundantGrandfathering {
                    cohort_id: cohort_id.to_string(),
                    reason: format!("legacy_plan '{legacy_plan}' é idêntico ao target_plan"),
                });
            }
            if rule.enrolled_from >= rule.enrolled_until {
                return Err(FlagPolicyError::InvalidCohortWindow {
                    cohort_id: cohort_id.to_string(),
                    enrolled_from: rule.enrolled_from,
                    enrolled_until: rule.enrolled_until,
                });
            }
            if let Some(sunset_at) = rule.sunset_at {
                if sunset_at < rule.enrolled_until {
                    return Err(FlagPolicyError::InvalidCohortWindow {
                        cohort_id: cohort_id.to_string(),
                        enrolled_from: rule.enrolled_from,
                        enrolled_until: rule.enrolled_until,
                    });
                }
                if sunset_at <= now_unix {
                    return Err(FlagPolicyError::CohortSunsetExpired {
                        cohort_id: cohort_id.to_string(),
                        sunset_at,
                        now: now_unix,
                    });
                }
            }
        }

        let mut ordered: Vec<&CohortGrandfatheringRule> = cohorts.iter().collect();
        ordered.sort_by(|a, b| {
            a.enrolled_from
                .cmp(&b.enrolled_from)
                .then_with(|| a.enrolled_until.cmp(&b.enrolled_until))
                .then_with(|| a.cohort_id.cmp(&b.cohort_id))
        });

        for pair in ordered.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            if next.enrolled_from < prev.enrolled_until {
                return Err(FlagPolicyError::CohortOverlap {
                    first_cohort: prev.cohort_id.trim().to_string(),
                    second_cohort: next.cohort_id.trim().to_string(),
                });
            }
            if next.enrolled_from > prev.enrolled_until {
                return Err(FlagPolicyError::CohortGap {
                    first_cohort: prev.cohort_id.trim().to_string(),
                    first_until: prev.enrolled_until,
                    second_cohort: next.cohort_id.trim().to_string(),
                    second_from: next.enrolled_from,
                });
            }
            if prev.legacy_plan.trim() == next.legacy_plan.trim()
                && prev.target_plan.trim() == next.target_plan.trim()
                && prev.sunset_at == next.sunset_at
            {
                return Err(FlagPolicyError::RedundantGrandfathering {
                    cohort_id: next.cohort_id.trim().to_string(),
                    reason: format!(
                        "política adjacente idêntica à coorte '{}'",
                        prev.cohort_id.trim()
                    ),
                });
            }
        }
        Ok(())
    }

    /// M-S20: valida concessões (`Grant`) com `expires_at` obrigatório, ativo e sem bypass de `I-T06`.
    fn validate_grants(grants: &[Grant], now_unix: u64) -> Result<(), FlagPolicyError> {
        let mut seen_ids = BTreeSet::new();
        for grant in grants {
            let grant_id = grant.id.trim();
            if grant_id.is_empty() {
                return Err(FlagPolicyError::InvalidGrantField {
                    grant_id: grant.id.clone(),
                    field: "id".to_string(),
                });
            }
            if !seen_ids.insert(grant_id) {
                return Err(FlagPolicyError::DuplicateGrantId {
                    grant_id: grant_id.to_string(),
                });
            }
            if grant.subject.trim().is_empty() {
                return Err(FlagPolicyError::InvalidGrantField {
                    grant_id: grant_id.to_string(),
                    field: "subject".to_string(),
                });
            }
            let capability = grant.capability.trim();
            if capability.is_empty() {
                return Err(FlagPolicyError::InvalidGrantField {
                    grant_id: grant_id.to_string(),
                    field: "capability".to_string(),
                });
            }
            if grant.grantor.trim().is_empty() {
                return Err(FlagPolicyError::InvalidGrantField {
                    grant_id: grant_id.to_string(),
                    field: "grantor".to_string(),
                });
            }

            let lower_cap = capability.to_lowercase();
            for &forbidden in FORBIDDEN_SECURITY_GATES {
                if lower_cap.contains(forbidden) {
                    return Err(FlagPolicyError::SecurityGateWeakened {
                        flag: capability.to_string(),
                        gate: forbidden.to_string(),
                    });
                }
            }

            let expires_at = match grant.expires_at {
                Some(ts) if ts > 0 => ts,
                _ => {
                    return Err(FlagPolicyError::GrantMissingExpiry {
                        grant_id: grant_id.to_string(),
                    });
                }
            };
            if grant.issued_at == 0 || expires_at <= grant.issued_at {
                return Err(FlagPolicyError::InvalidGrantWindow {
                    grant_id: grant_id.to_string(),
                    issued_at: grant.issued_at,
                    expires_at,
                });
            }
            if expires_at <= now_unix {
                return Err(FlagPolicyError::GrantExpired {
                    grant_id: grant_id.to_string(),
                    expires_at,
                    now: now_unix,
                });
            }
        }
        Ok(())
    }

    /// M-S21 + I-T06: valida feature flags exigindo `owner` não vazio, `expiry` futuro
    /// e proibição estrita de enfraquecimento de portões de segurança.
    fn validate_features(
        features: &BTreeMap<String, FeatureFlagEntry>,
        now_unix: u64,
    ) -> Result<(), FlagPolicyError> {
        for (flag_name, entry) in features {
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

            let has_owner = entry
                .owner
                .as_deref()
                .map(|o| !o.trim().is_empty())
                .unwrap_or(false);
            if !has_owner {
                return Err(FlagPolicyError::UnownedFeatureFlag {
                    flag: flag_name.clone(),
                });
            }

            let expiry = match entry.expiry {
                Some(ts) if ts > 0 => ts,
                _ => {
                    return Err(FlagPolicyError::FeatureFlagMissingExpiry {
                        flag: flag_name.clone(),
                    });
                }
            };
            if expiry <= now_unix {
                return Err(FlagPolicyError::FeatureFlagExpired {
                    flag: flag_name.clone(),
                    expiry,
                    now: now_unix,
                });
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

    #[test]
    fn test_boot_rejects_redundant_grandfathering_and_unowned_flags() {
        const BOOT_NOW: u64 = 1770000000;

        // 1. Grandfathering redundante (legacy_plan == target_plan) deve falhar no boot (M-S19).
        let redundant_noop = r#"
        [[cohorts]]
        cohort_id = "cohort-noop"
        enrolled_from = 1767225600
        enrolled_until = 1782864000
        legacy_plan = "pro-v2"
        target_plan = "pro-v2"

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert!(matches!(
            BootPolicyValidator::validate_toml_str_at(redundant_noop, BOOT_NOW),
            Err(FlagPolicyError::RedundantGrandfathering { ref cohort_id, .. })
                if cohort_id == "cohort-noop"
        ));

        // 2. Grandfathering redundante por coortes adjacentes com política idêntica (M-S19).
        let redundant_adjacent = r#"
        [[cohorts]]
        cohort_id = "cohort-a"
        enrolled_from = 1767225600
        enrolled_until = 1775000000
        legacy_plan = "starter-v1"
        target_plan = "starter-v2"
        sunset_at = 1893456000

        [[cohorts]]
        cohort_id = "cohort-b"
        enrolled_from = 1775000000
        enrolled_until = 1782864000
        legacy_plan = "starter-v1"
        target_plan = "starter-v2"
        sunset_at = 1893456000

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert!(matches!(
            BootPolicyValidator::validate_toml_str_at(redundant_adjacent, BOOT_NOW),
            Err(FlagPolicyError::RedundantGrandfathering { ref cohort_id, .. })
                if cohort_id == "cohort-b"
        ));

        // 3. Feature flag sem owner deve falhar no boot (M-S21).
        let unowned_flag = r#"
        [features."net.unowned_opt"]
        enabled = true
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(unowned_flag, BOOT_NOW),
            Err(FlagPolicyError::UnownedFeatureFlag {
                flag: "net.unowned_opt".to_string(),
            })
        );

        // 4. Feature flag legada booleana sem owner/expiry é rejeitada no parse (Delete-first M-S21).
        let legacy_bare_bool = r#"
        [features]
        "net.legacy_bool" = true
        "#;
        assert!(matches!(
            BootPolicyValidator::validate_toml_str_at(legacy_bare_bool, BOOT_NOW),
            Err(FlagPolicyError::ParseError(_))
        ));

        // 5. Grant sem expires_at deve falhar no boot (M-S20).
        let grant_missing_expiry = r#"
        [[grants]]
        id = "grant-no-exp"
        subject = "tenant:acme"
        capability = "cal.anchor_batching"
        grantor = "governance@arkhe.network"
        issued_at = 1767225600

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(grant_missing_expiry, BOOT_NOW),
            Err(FlagPolicyError::GrantMissingExpiry {
                grant_id: "grant-no-exp".to_string(),
            })
        );

        // 6. Configuração válida com coortes contínuas, grant com expires_at e flag com owner/expiry passa.
        let valid_boot = r#"
        [[cohorts]]
        cohort_id = "cohort-2026-h2"
        enrolled_from = 1782864000
        enrolled_until = 1798761600
        legacy_plan = "pro-v1"
        target_plan = "pro-v2"
        sunset_at = 1893456000

        [[cohorts]]
        cohort_id = "cohort-2026-h1"
        enrolled_from = 1767225600
        enrolled_until = 1782864000
        legacy_plan = "starter-v1"
        target_plan = "starter-v2"
        sunset_at = 1893456000

        [[grants]]
        id = "grant-valid-001"
        subject = "tenant:acme"
        capability = "cal.anchor_batching"
        grantor = "governance@arkhe.network"
        issued_at = 1767225600
        expires_at = 1893456000

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        let parsed = BootPolicyValidator::validate_toml_str_at(valid_boot, BOOT_NOW)
            .expect("configuração válida M-S19–M-S21 deve passar no boot");
        assert_eq!(parsed.cohorts.len(), 2);
        assert_eq!(parsed.grants.len(), 1);
        assert_eq!(parsed.features.len(), 1);
    }

    #[test]
    fn test_boot_rejects_cohort_overlap_gap_and_expired_sunset() {
        const BOOT_NOW: u64 = 1770000000;

        let overlap = r#"
        [[cohorts]]
        cohort_id = "cohort-1"
        enrolled_from = 1767225600
        enrolled_until = 1780000000
        legacy_plan = "starter-v1"
        target_plan = "starter-v2"

        [[cohorts]]
        cohort_id = "cohort-2"
        enrolled_from = 1775000000
        enrolled_until = 1790000000
        legacy_plan = "pro-v1"
        target_plan = "pro-v2"

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(overlap, BOOT_NOW),
            Err(FlagPolicyError::CohortOverlap {
                first_cohort: "cohort-1".to_string(),
                second_cohort: "cohort-2".to_string(),
            })
        );

        let gap = r#"
        [[cohorts]]
        cohort_id = "cohort-1"
        enrolled_from = 1767225600
        enrolled_until = 1775000000
        legacy_plan = "starter-v1"
        target_plan = "starter-v2"

        [[cohorts]]
        cohort_id = "cohort-2"
        enrolled_from = 1776000000
        enrolled_until = 1790000000
        legacy_plan = "pro-v1"
        target_plan = "pro-v2"

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(gap, BOOT_NOW),
            Err(FlagPolicyError::CohortGap {
                first_cohort: "cohort-1".to_string(),
                first_until: 1775000000,
                second_cohort: "cohort-2".to_string(),
                second_from: 1776000000,
            })
        );

        let expired_sunset = r#"
        [[cohorts]]
        cohort_id = "cohort-old"
        enrolled_from = 1700000000
        enrolled_until = 1750000000
        legacy_plan = "starter-v1"
        target_plan = "starter-v2"
        sunset_at = 1770000000

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(expired_sunset, BOOT_NOW),
            Err(FlagPolicyError::CohortSunsetExpired {
                cohort_id: "cohort-old".to_string(),
                sunset_at: 1770000000,
                now: BOOT_NOW,
            })
        );
    }

    #[test]
    fn test_boot_rejects_expired_grant_and_missing_or_expired_flag_expiry() {
        const BOOT_NOW: u64 = 1770000000;

        let expired_grant = r#"
        [[grants]]
        id = "grant-expired"
        subject = "tenant:acme"
        capability = "cal.anchor_batching"
        grantor = "governance@arkhe.network"
        issued_at = 1760000000
        expires_at = 1770000000

        [features."net.safe_opt"]
        enabled = true
        owner = "team-p2p"
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(expired_grant, BOOT_NOW),
            Err(FlagPolicyError::GrantExpired {
                grant_id: "grant-expired".to_string(),
                expires_at: 1770000000,
                now: BOOT_NOW,
            })
        );

        let missing_flag_expiry = r#"
        [features."net.no_expiry"]
        enabled = true
        owner = "team-p2p"
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(missing_flag_expiry, BOOT_NOW),
            Err(FlagPolicyError::FeatureFlagMissingExpiry {
                flag: "net.no_expiry".to_string(),
            })
        );

        let expired_flag = r#"
        [features."net.expired"]
        enabled = true
        owner = "team-p2p"
        expiry = 1770000000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(expired_flag, BOOT_NOW),
            Err(FlagPolicyError::FeatureFlagExpired {
                flag: "net.expired".to_string(),
                expiry: 1770000000,
                now: BOOT_NOW,
            })
        );

        let blank_owner = r#"
        [features."net.blank_owner"]
        enabled = true
        owner = "   "
        expiry = 1893456000
        "#;
        assert_eq!(
            BootPolicyValidator::validate_toml_str_at(blank_owner, BOOT_NOW),
            Err(FlagPolicyError::UnownedFeatureFlag {
                flag: "net.blank_owner".to_string(),
            })
        );
    }
}
