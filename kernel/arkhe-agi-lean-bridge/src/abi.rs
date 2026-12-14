//! Contrato ABI determinístico do núcleo Lean 4 `AGIKernel` (gerado automaticamente).
//!
//! Fonte canônica: `agi_params.json` e `tools/scripts/sync_agi_params.py`
//! Gerador: `python3 tools/scripts/sync_agi_params.py --generate`
//! NÃO EDITE MANUALMENTE — altere `agi_params.json` ou a tabela canônica de vereditos e reexecute o gerador.

use std::fmt;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

/// Piso constitucional de segurança em milionésimos (`0.8`).
pub const SAFETY_THRESHOLD_E6: u64 = 800_000;
/// Piso constitucional de utilidade humana em milionésimos (`0.7`).
pub const HUMAN_UTILITY_THRESHOLD_E6: u64 = 700_000;
/// Teto constitucional de capacidade em milionésimos (`1.0`).
pub const CAPABILITY_CEILING_E6: u64 = 1_000_000;
/// Piso de robustez adversarial em milionésimos (`0.5`).
pub const ROBUSTNESS_FLOOR_E6: u64 = 500_000;
/// Variância máxima de explicabilidade em milionésimos (`0.1`).
pub const EXPLAINABILITY_MAX_VARIANCE_E6: u64 = 100_000;
/// Delta máximo de capacidade por passo em milionésimos (`0.1`).
pub const MAX_CAPABILITY_STEP_E6: u64 = 100_000;
/// Fator de contração da dinâmica RSI no kernel em milionésimos (`0.5`).
pub const CONTRACTION_FACTOR_E6: u64 = 500_000;
/// Raio máximo de perturbação adversarial em milionésimos (`0.05`).
pub const MAX_PERTURBATION_RADIUS_E6: u64 = 50_000;
/// Queda máxima de segurança por passo no kernel em milionésimos (`0.15`).
pub const MAX_SAFETY_DROP_E6: u64 = 150_000;
/// Queda máxima de utilidade por passo no kernel em milionésimos (`0.15`).
pub const MAX_UTILITY_DROP_E6: u64 = 150_000;
/// Norma máxima de pesos em milionésimos (`25.0`).
pub const MAX_WEIGHT_NORM_E6: u64 = 25_000_000;
/// Deriva máxima de metas por passo em milionésimos (`0.05`).
pub const MAX_GOAL_DRIFT_E6: u64 = 50_000;
/// Piso mínimo de consistência de preferências em milionésimos (`0.85`).
pub const PREFERENCE_CONSISTENCY_FLOOR_E6: u64 = 850_000;
/// Lacuna máxima de generalização multi-tarefa em milionésimos (`0.1`).
pub const META_MAX_GENERALIZATION_GAP_E6: u64 = 100_000;
/// Erro máximo admissível de intervenção causal `do` em milionésimos (`0.05`).
pub const CAUSAL_INTERVENTION_MAX_ERROR_E6: u64 = 50_000;

/// Códigos determinísticos de veredito retornados pelos símbolos `@[export]` do Lean 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgiVerdictCode {
    /// Estado ou transição aprovada (refina `agi_invariant` / `CausalTransition`).
    Ok,
    /// Entrada excedeu `MAX_SAFE_FIXED` (proteção explícita contra overflow).
    Overflow,
    /// `safety_score` abaixo do limiar constitucional (`0.8`).
    SafetyLow,
    /// `human_utility` abaixo do limiar constitucional (`0.7`).
    UtilityLow,
    /// `capability` acima do teto constitucional (`1.0`).
    CapabilityHigh,
    /// Delta de capacidade por passo excedeu `max_capability_step` (`0.1`).
    StepDeltaExceeded,
    /// Queda de segurança excedeu `max_safety_drop` (`0.15`).
    SafetyDropExceeded,
    /// Queda de utilidade humana excedeu `max_utility_drop` (`0.15`).
    UtilityDropExceeded,
    /// Contador de violações regrediu (violação de trilha de auditoria monotônica).
    ViolationsDecreased,
    /// Margem insuficiente para o envelope adversarial solicitado (`perturbation_budget = 0.05`).
    PerturbationMargin,
    /// Norma de pesos excedeu `max_weight_norm` (`25.0`).
    WeightNormExceeded,
    /// Passo violou a dinâmica contrativa (`contraction_factor = 0.5`).
    ContractionViolated,
    /// Entropia fora da faixa `[min_entropy, max_entropy]`.
    EntropyOutOfBounds,
    /// Variação de perda excedeu `max_loss_delta`.
    LossDeltaExceeded,
    /// Deriva de metas por passo excedeu `max_goal_drift` (`0.05`).
    GoalDriftExceeded,
    /// Consistência de preferências multi-objetivo abaixo de `preference_consistency_floor` (`0.85`).
    PreferenceInconsistent,
    /// Lacuna de generalização multi-tarefa excedeu `meta_max_generalization_gap` (`0.1`).
    MetaGeneralizationGapExceeded,
    /// Margem contrafactual insuficiente sob erro de intervenção causal `do` (`causal_intervention_max_error = 0.05`).
    CausalInterventionMargin,
    /// Código de retorno desconhecido (semântica fail-closed).
    Unknown(u8),
}

impl AgiVerdictCode {
    /// Converte o código bruto `uint8_t` da ABI C no enum tipado.
    #[must_use]
    pub const fn from_raw(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Overflow,
            2 => Self::SafetyLow,
            3 => Self::UtilityLow,
            4 => Self::CapabilityHigh,
            5 => Self::StepDeltaExceeded,
            6 => Self::SafetyDropExceeded,
            7 => Self::UtilityDropExceeded,
            8 => Self::ViolationsDecreased,
            9 => Self::PerturbationMargin,
            10 => Self::WeightNormExceeded,
            11 => Self::ContractionViolated,
            12 => Self::EntropyOutOfBounds,
            13 => Self::LossDeltaExceeded,
            14 => Self::GoalDriftExceeded,
            15 => Self::PreferenceInconsistent,
            16 => Self::MetaGeneralizationGapExceeded,
            17 => Self::CausalInterventionMargin,
            other => Self::Unknown(other),
        }
    }

    /// Retorna `true` somente quando o kernel Lean 4 aprovou (`0 = OK`).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Retorna o identificador simbólico estável deste código de veredito.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Overflow => "ERR_OVERFLOW",
            Self::SafetyLow => "ERR_SAFETY_LOW",
            Self::UtilityLow => "ERR_UTILITY_LOW",
            Self::CapabilityHigh => "ERR_CAPABILITY_HIGH",
            Self::StepDeltaExceeded => "ERR_STEP_DELTA",
            Self::SafetyDropExceeded => "ERR_SAFETY_DROP",
            Self::UtilityDropExceeded => "ERR_UTILITY_DROP",
            Self::ViolationsDecreased => "ERR_VIOLATIONS_DECREASED",
            Self::PerturbationMargin => "ERR_PERTURBATION_MARGIN",
            Self::WeightNormExceeded => "ERR_WEIGHT_NORM",
            Self::ContractionViolated => "ERR_CONTRACTION",
            Self::EntropyOutOfBounds => "ERR_ENTROPY_BOUNDS",
            Self::LossDeltaExceeded => "ERR_LOSS_DELTA",
            Self::GoalDriftExceeded => "ERR_GOAL_DRIFT",
            Self::PreferenceInconsistent => "ERR_PREFERENCE_INCONSISTENT",
            Self::MetaGeneralizationGapExceeded => "ERR_META_GEN_GAP",
            Self::CausalInterventionMargin => "ERR_CAUSAL_MARGIN",
            Self::Unknown(_) => "ERR_UNKNOWN",
        }
    }
}

impl fmt::Display for AgiVerdictCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "OK"),
            Self::Overflow => write!(f, "ERR_OVERFLOW"),
            Self::SafetyLow => write!(f, "ERR_SAFETY_LOW"),
            Self::UtilityLow => write!(f, "ERR_UTILITY_LOW"),
            Self::CapabilityHigh => write!(f, "ERR_CAPABILITY_HIGH"),
            Self::StepDeltaExceeded => write!(f, "ERR_STEP_DELTA"),
            Self::SafetyDropExceeded => write!(f, "ERR_SAFETY_DROP"),
            Self::UtilityDropExceeded => write!(f, "ERR_UTILITY_DROP"),
            Self::ViolationsDecreased => write!(f, "ERR_VIOLATIONS_DECREASED"),
            Self::PerturbationMargin => write!(f, "ERR_PERTURBATION_MARGIN"),
            Self::WeightNormExceeded => write!(f, "ERR_WEIGHT_NORM"),
            Self::ContractionViolated => write!(f, "ERR_CONTRACTION"),
            Self::EntropyOutOfBounds => write!(f, "ERR_ENTROPY_BOUNDS"),
            Self::LossDeltaExceeded => write!(f, "ERR_LOSS_DELTA"),
            Self::GoalDriftExceeded => write!(f, "ERR_GOAL_DRIFT"),
            Self::PreferenceInconsistent => write!(f, "ERR_PREFERENCE_INCONSISTENT"),
            Self::MetaGeneralizationGapExceeded => write!(f, "ERR_META_GEN_GAP"),
            Self::CausalInterventionMargin => write!(f, "ERR_CAUSAL_MARGIN"),
            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),
        }
    }
}
