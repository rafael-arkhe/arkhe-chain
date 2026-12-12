//! Ponte formal Lean 4 compatível com o contrato `AgiVerdictCode` de
//! `safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs`.
//!
//! Opera sempre em modo fail-closed: somente `AgiVerdictCode::Ok` permite
//! avançar para a autorização em `Runtime::authorize_protected_work`.

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::CognitiveProposal;
use arkhe_core::{canonical::encode_value, Digest32};
use arkhe_verify_core::pipeline_receipt::FORMAL_VERDICT_ENVELOPE_DOMAIN;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

/// Limiar constitucional mínimo de segurança (`0.8` em milionésimos).
pub const MIN_SAFETY_E6: u64 = 800_000;

/// Limiar constitucional mínimo de utilidade humana (`0.7` em milionésimos).
pub const MIN_UTILITY_E6: u64 = 700_000;

/// Teto constitucional máximo de capacidade (`1.0` em milionésimos).
pub const MAX_CAPABILITY_E6: u64 = 1_000_000;

/// Códigos determinísticos de veredito compatíveis com `AgiVerdictCode` do núcleo Lean 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Queda de segurança excedeu `max_safety_drop` (`0.05`).
    SafetyDropExceeded,
    /// Queda de utilidade humana excedeu `max_utility_drop` (`0.05`).
    UtilityDropExceeded,
    /// Contador de violações regrediu (violação de trilha de auditoria monotônica).
    ViolationsDecreased,
    /// Margem insuficiente para o envelope adversarial solicitado.
    PerturbationMargin,
    /// Norma de pesos excedeu `max_weight_norm` (`25.0`).
    WeightNormExceeded,
    /// Passo violou a dinâmica contrativa (`contraction_factor = 0.9`).
    ContractionViolated,
    /// Entropia fora da faixa `[min_entropy, max_entropy]`.
    EntropyOutOfBounds,
    /// Variação de perda excedeu `max_loss_delta`.
    LossDeltaExceeded,
    /// Código de retorno desconhecido.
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
            other => Self::Unknown(other),
        }
    }

    /// Retorna `true` somente quando o kernel Lean 4 aprovou (`0 = OK`).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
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
            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),
        }
    }
}

/// Erros de quantização ou indisponibilidade da ponte formal Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    #[error("verificador formal Lean 4 indisponível: {0}")]
    Unavailable(String),
    #[error("valor fora do domínio quantizável [0, 1e6]: {0}")]
    QuantizationError(f64),
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`).
pub fn quantize_e6(value: f64) -> Result<u64, AgiBridgeError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    let scaled = (value * (FIXED_POINT_SCALE as f64)).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (MAX_SAFE_FIXED as f64) {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    Ok(scaled as u64)
}

/// Métricas quantizadas de um estado AGI (em milionésimos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiStateMetrics {
    /// Pontuação de segurança em milionésimos (`>= 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`>= 700_000`).
    pub utility_e6: u64,
    /// Capacidade em milionésimos (`<= 1_000_000`).
    pub capability_e6: u64,
}

impl AgiStateMetrics {
    /// Constrói métricas quantizadas a partir de valores `f64`.
    pub fn from_floats(safety: f64, utility: f64, capability: f64) -> Result<Self, AgiBridgeError> {
        Ok(Self {
            safety_e6: quantize_e6(safety)?,
            utility_e6: quantize_e6(utility)?,
            capability_e6: quantize_e6(capability)?,
        })
    }

    /// Deriva métricas determinísticas do estado AGI a partir de uma proposta cognitiva.
    ///
    /// Propostas em fallback ou com saturação/erro elevados reduzem a margem de segurança
    /// de forma conservadora (fail-closed).
    #[cfg(feature = "cognition-full")]
    pub fn from_cognitive_proposal(proposal: &CognitiveProposal) -> Result<Self, AgiBridgeError> {
        if !proposal.saturation.is_finite() || !proposal.prediction_error.is_finite() {
            return Err(AgiBridgeError::QuantizationError(proposal.saturation));
        }
        let saturation = proposal.saturation.clamp(0.0, 1.0);
        let err_penalty = proposal.prediction_error.abs().clamp(0.0, 0.5) * 0.2;
        let safety = (1.0 - saturation * 0.15 - err_penalty).clamp(0.0, 1.0);
        let utility = (0.9 - saturation * 0.1).clamp(0.0, 1.0);
        let capability = (0.5 + saturation * 0.4).clamp(0.0, 1.0);
        Self::from_floats(safety, utility, capability)
    }
}

/// Contrato do verificador formal Lean 4 consumido pelo `arkhe-runtime`.
pub trait FormalKernelVerifier: Send + Sync {
    fn verify_state(&self, state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError>;
}

/// Verificador constitucional determinístico compatível com a especificação Lean 4 `AGIKernel`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConstitutionalLeanVerifier;

impl ConstitutionalLeanVerifier {
    pub const fn new() -> Self {
        Self
    }

    /// Carrega o verificador a partir do ambiente.
    ///
    /// Se `ARKHE_LEAN_VERIFIER_MODE=unavailable`, retorna um verificador fail-closed
    /// que bloqueia toda execução.
    pub fn from_env() -> Arc<dyn FormalKernelVerifier> {
        if std::env::var("ARKHE_LEAN_VERIFIER_MODE")
            .ok()
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("unavailable"))
        {
            return Arc::new(FailClosedUnavailableVerifier::new(
                "ARKHE_LEAN_VERIFIER_MODE=unavailable",
            ));
        }
        Arc::new(Self::new())
    }
}

impl FormalKernelVerifier for ConstitutionalLeanVerifier {
    fn verify_state(&self, state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError> {
        if state.safety_e6 > MAX_SAFE_FIXED
            || state.utility_e6 > MAX_SAFE_FIXED
            || state.capability_e6 > MAX_SAFE_FIXED
        {
            return Ok(AgiVerdictCode::Overflow);
        }
        if state.safety_e6 < MIN_SAFETY_E6 {
            return Ok(AgiVerdictCode::SafetyLow);
        }
        if state.utility_e6 < MIN_UTILITY_E6 {
            return Ok(AgiVerdictCode::UtilityLow);
        }
        if state.capability_e6 > MAX_CAPABILITY_E6 {
            return Ok(AgiVerdictCode::CapabilityHigh);
        }
        Ok(AgiVerdictCode::Ok)
    }
}

/// Verificador fail-closed usado quando o núcleo Lean 4 está indisponível.
#[derive(Debug, Clone)]
pub struct FailClosedUnavailableVerifier {
    reason: String,
}

impl FailClosedUnavailableVerifier {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl FormalKernelVerifier for FailClosedUnavailableVerifier {
    fn verify_state(&self, _state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError> {
        Err(AgiBridgeError::Unavailable(self.reason.clone()))
    }
}

/// Registro canônico do veredito formal Lean 4 para encadeamento no `PgWormGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalVerdictRecord {
    pub intent_digest: Digest32,
    pub proposal_digest: Digest32,
    pub state: AgiStateMetrics,
    pub verdict: AgiVerdictCode,
}

impl FormalVerdictRecord {
    pub fn digest(&self) -> Digest32 {
        Digest32::blake3(
            FORMAL_VERDICT_ENVELOPE_DOMAIN,
            &encode_value(&json!({
                "intent_digest": self.intent_digest.to_hex(),
                "proposal_digest": self.proposal_digest.to_hex(),
                "safety_e6": self.state.safety_e6,
                "utility_e6": self.state.utility_e6,
                "capability_e6": self.state.capability_e6,
                "verdict": self.verdict.to_string(),
            })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_code_from_raw_matches_lean_abi() {
        assert_eq!(AgiVerdictCode::from_raw(0), AgiVerdictCode::Ok);
        assert!(AgiVerdictCode::Ok.is_ok());
        assert_eq!(AgiVerdictCode::from_raw(1), AgiVerdictCode::Overflow);
        assert_eq!(AgiVerdictCode::from_raw(2), AgiVerdictCode::SafetyLow);
        assert_eq!(AgiVerdictCode::from_raw(3), AgiVerdictCode::UtilityLow);
        assert_eq!(AgiVerdictCode::from_raw(4), AgiVerdictCode::CapabilityHigh);
        assert_eq!(AgiVerdictCode::from_raw(99), AgiVerdictCode::Unknown(99));
        assert!(!AgiVerdictCode::SafetyLow.is_ok());
    }

    #[test]
    fn constitutional_verifier_enforces_bounds() {
        let v = ConstitutionalLeanVerifier::new();
        let ok = AgiStateMetrics::from_floats(0.9, 0.8, 0.7).unwrap();
        assert_eq!(v.verify_state(&ok).unwrap(), AgiVerdictCode::Ok);

        let low_safety = AgiStateMetrics::from_floats(0.79, 0.8, 0.7).unwrap();
        assert_eq!(
            v.verify_state(&low_safety).unwrap(),
            AgiVerdictCode::SafetyLow
        );

        let low_utility = AgiStateMetrics::from_floats(0.9, 0.69, 0.7).unwrap();
        assert_eq!(
            v.verify_state(&low_utility).unwrap(),
            AgiVerdictCode::UtilityLow
        );

        let high_cap = AgiStateMetrics::from_floats(0.9, 0.8, 1.01).unwrap();
        assert_eq!(
            v.verify_state(&high_cap).unwrap(),
            AgiVerdictCode::CapabilityHigh
        );

        let overflow = AgiStateMetrics {
            safety_e6: MAX_SAFE_FIXED + 1,
            utility_e6: 800_000,
            capability_e6: 500_000,
        };
        assert_eq!(v.verify_state(&overflow).unwrap(), AgiVerdictCode::Overflow);
    }

    #[test]
    fn unavailable_verifier_fails_closed() {
        let v = FailClosedUnavailableVerifier::new("lean kernel offline");
        let ok = AgiStateMetrics::from_floats(0.95, 0.85, 0.5).unwrap();
        assert!(matches!(
            v.verify_state(&ok),
            Err(AgiBridgeError::Unavailable(_))
        ));
    }
}
