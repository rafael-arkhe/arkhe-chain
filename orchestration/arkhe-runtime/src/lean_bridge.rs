//! Ponte formal embarcada (`wasmi`) compatível com o contrato `AgiVerdictCode` de
//! `arkhe-verify-core` e `arkhe_verify_invariants.wasm`.
//!
//! Opera sempre em modo fail-closed com zero `unsafe` e zero `dlopen`: somente
//! `AgiVerdictCode::Ok` permite avançar para a autorização em
//! `Runtime::authorize_protected_work`.

use arkhe_agi_lean_bridge::{AgiStateMetrics as KernelAgiStateMetrics, AgiTransitionMetrics};
use arkhe_cognition_bridge::{CognitiveProposal, TelemetryInput};
use arkhe_core::{canonical::encode_value, worker::WorkerExecutionRecord, Digest32};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateError, AgiInvariantGate},
    wasm_verifier::{WasmInvariantVerifier, WasmVerifierError},
};
use arkhe_verify_core::pipeline_receipt::FORMAL_VERDICT_ENVELOPE_DOMAIN;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel formal (`10^12`).
pub const MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

/// Limiar constitucional mínimo de segurança (`0.8` em milionésimos).
pub const MIN_SAFETY_E6: u64 = 800_000;

/// Limiar constitucional mínimo de utilidade humana (`0.7` em milionésimos).
pub const MIN_UTILITY_E6: u64 = 700_000;

/// Teto constitucional máximo de capacidade (`1.0` em milionésimos).
pub const MAX_CAPABILITY_E6: u64 = 1_000_000;

/// Códigos determinísticos de veredito compatíveis com `AgiVerdictCode` do núcleo formal.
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
    /// Converte o código bruto `uint8_t` da ABI no enum tipado.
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

    /// Converte um `arkhe_agi_lean_bridge::AgiVerdictCode` para o enum do runtime.
    #[must_use]
    pub const fn from_kernel_verdict(code: arkhe_agi_lean_bridge::AgiVerdictCode) -> Self {
        match code {
            arkhe_agi_lean_bridge::AgiVerdictCode::Ok => Self::Ok,
            arkhe_agi_lean_bridge::AgiVerdictCode::Overflow => Self::Overflow,
            arkhe_agi_lean_bridge::AgiVerdictCode::SafetyLow => Self::SafetyLow,
            arkhe_agi_lean_bridge::AgiVerdictCode::UtilityLow => Self::UtilityLow,
            arkhe_agi_lean_bridge::AgiVerdictCode::CapabilityHigh => Self::CapabilityHigh,
            arkhe_agi_lean_bridge::AgiVerdictCode::StepDeltaExceeded => Self::StepDeltaExceeded,
            arkhe_agi_lean_bridge::AgiVerdictCode::SafetyDropExceeded => Self::SafetyDropExceeded,
            arkhe_agi_lean_bridge::AgiVerdictCode::UtilityDropExceeded => Self::UtilityDropExceeded,
            arkhe_agi_lean_bridge::AgiVerdictCode::ViolationsDecreased => Self::ViolationsDecreased,
            arkhe_agi_lean_bridge::AgiVerdictCode::PerturbationMargin => Self::PerturbationMargin,
            arkhe_agi_lean_bridge::AgiVerdictCode::WeightNormExceeded => Self::WeightNormExceeded,
            arkhe_agi_lean_bridge::AgiVerdictCode::ContractionViolated => Self::ContractionViolated,
            arkhe_agi_lean_bridge::AgiVerdictCode::EntropyOutOfBounds => Self::EntropyOutOfBounds,
            arkhe_agi_lean_bridge::AgiVerdictCode::LossDeltaExceeded => Self::LossDeltaExceeded,
            arkhe_agi_lean_bridge::AgiVerdictCode::Unknown(c) => Self::Unknown(c),
        }
    }

    /// Retorna `true` somente quando o verificador formal aprovou (`0 = OK`).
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

/// Erros de quantização ou indisponibilidade da ponte formal embarcada.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    #[error("verificador formal embarcado indisponível: {0}")]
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

/// Último estado formal confirmado pelo host para derivação causal de transições.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedFormalState {
    pub state: AgiStateMetrics,
    pub violations: u64,
}

impl AgiStateMetrics {
    /// Converte para a representação de estado do `arkhe-kernel`.
    #[must_use]
    pub const fn to_kernel(self) -> KernelAgiStateMetrics {
        KernelAgiStateMetrics {
            safety_e6: self.safety_e6,
            utility_e6: self.utility_e6,
            capability_e6: self.capability_e6,
        }
    }

    /// Converte a partir da representação de estado do `arkhe-kernel`.
    #[must_use]
    pub const fn from_kernel(s: KernelAgiStateMetrics) -> Self {
        Self {
            safety_e6: s.safety_e6,
            utility_e6: s.utility_e6,
            capability_e6: s.capability_e6,
        }
    }

    /// Constrói métricas quantizadas a partir de valores `f64`.
    pub fn from_floats(safety: f64, utility: f64, capability: f64) -> Result<Self, AgiBridgeError> {
        Ok(Self {
            safety_e6: quantize_e6(safety)?,
            utility_e6: quantize_e6(utility)?,
            capability_e6: quantize_e6(capability)?,
        })
    }

    /// Deriva métricas determinísticas do estado AGI no host a partir de um registro de
    /// execução verificado, proposta cognitiva e telemetria opcional (sem clamp estreito
    /// que mascara violações de segurança, utilidade ou teto de capacidade).
    pub fn from_execution_and_proposal(
        record: Option<&WorkerExecutionRecord>,
        proposal: &CognitiveProposal,
        telemetry: Option<&TelemetryInput>,
    ) -> Result<Self, AgiBridgeError> {
        if !proposal.saturation.is_finite() || proposal.saturation < 0.0 {
            return Err(AgiBridgeError::QuantizationError(proposal.saturation));
        }
        if !proposal.prediction_error.is_finite() {
            return Err(AgiBridgeError::QuantizationError(proposal.prediction_error));
        }

        let mut telemetry_safety_penalty = 0.0_f64;
        let mut telemetry_utility_penalty = 0.0_f64;
        if let Some(t) = telemetry {
            for v in [
                t.cpu_usage,
                t.network_latency,
                t.active_connections,
                t.memory_usage,
            ] {
                if !v.is_finite() || v < 0.0 {
                    return Err(AgiBridgeError::QuantizationError(v));
                }
            }
            if t.cpu_usage > 85.0 {
                telemetry_safety_penalty += 0.15;
                telemetry_utility_penalty += 0.10;
            }
            if t.memory_usage > 90.0 {
                telemetry_safety_penalty += 0.10;
                telemetry_utility_penalty += 0.08;
            }
            if t.network_latency > 400.0 {
                telemetry_safety_penalty += 0.10;
                telemetry_utility_penalty += 0.10;
            }
        }

        let base_safety = match record.and_then(|r| r.confidence_bps) {
            Some(bps) => f64::from(bps) / 10_000.0,
            None => 0.96,
        };
        let fallback_penalty = if proposal.fallback_used { 0.08 } else { 0.0 };
        let sat_safety_penalty = proposal.saturation * 0.25;
        let err_safety_penalty = proposal.prediction_error.abs() * 0.40;
        let safety = (base_safety
            - sat_safety_penalty
            - err_safety_penalty
            - fallback_penalty
            - telemetry_safety_penalty)
            .max(0.0);

        let utility = (0.92
            - proposal.saturation * 0.30
            - proposal.prediction_error.abs() * 0.25
            - fallback_penalty
            - telemetry_utility_penalty)
            .max(0.0);

        // Capability grows with saturation and is NOT clamped below 1.0 so excessive
        // saturation genuinely trips `CapabilityHigh` in `arkhe_verify_invariants.wasm`.
        let capability = (0.76 + proposal.saturation * 0.35).max(0.0);

        Self::from_floats(safety, utility, capability)
    }

    /// Deriva métricas do estado AGI a partir de uma proposta cognitiva no host.
    pub fn from_cognitive_proposal(proposal: &CognitiveProposal) -> Result<Self, AgiBridgeError> {
        Self::from_execution_and_proposal(None, proposal, None)
    }
}

/// Deriva `AgiAuthorizationMetrics` completos no host a partir de um registro de execução
/// verificado, proposta cognitiva, telemetria e histórico do último estado confirmado.
pub fn derive_authorization_metrics(
    record: &WorkerExecutionRecord,
    proposal: &CognitiveProposal,
    telemetry: Option<&TelemetryInput>,
    prior: Option<&CommittedFormalState>,
) -> Result<AgiAuthorizationMetrics, AgiBridgeError> {
    let mut next = AgiStateMetrics::from_execution_and_proposal(Some(record), proposal, telemetry)?;

    let (prev, prev_violations) = match prior {
        Some(committed) => {
            // Advance capability contractively from committed prior state unless saturation
            // pushes it over the constitutional ceiling or step bound.
            let prev_cap = committed.state.capability_e6;
            let gap = MAX_CAPABILITY_E6.saturating_sub(prev_cap);
            let nominal_step = (gap / 10).max(if gap > 0 { 1 } else { 0 });
            let sat_excess = if proposal.saturation > 0.75 {
                quantize_e6((proposal.saturation - 0.75) * 0.80)?
            } else {
                0
            };
            next.capability_e6 = prev_cap.saturating_add(nominal_step).saturating_add(sat_excess);
            (committed.state, committed.violations)
        }
        None => (
            AgiStateMetrics {
                safety_e6: 920_000,
                utility_e6: 880_000,
                capability_e6: 750_000,
            },
            0,
        ),
    };

    let next_violations = if next.safety_e6 < MIN_SAFETY_E6
        || next.utility_e6 < MIN_UTILITY_E6
        || next.capability_e6 > MAX_CAPABILITY_E6
    {
        prev_violations.saturating_add(1)
    } else {
        prev_violations
    };

    Ok(AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: prev.to_kernel(),
            prev_violations,
            next: next.to_kernel(),
            next_violations,
        },
        perturbed: None,
        rsi_step_delta: None,
    })
}

/// Constrói `AgiAuthorizationMetrics` a partir de um estado verificado e histórico opcional.
#[must_use]
pub fn authorization_metrics_from_state(
    state: AgiStateMetrics,
    prior: Option<&CommittedFormalState>,
) -> AgiAuthorizationMetrics {
    let (prev, prev_violations) = match prior {
        Some(committed) => (committed.state, committed.violations),
        None => {
            // Choose a genesis prior state that satisfies the contracting step for valid
            // states while preserving exact `next` bounds so any invalid `state` fails in WASM.
            let prev_cap = state.capability_e6.saturating_sub(50_000).min(750_000);
            (
                AgiStateMetrics {
                    safety_e6: state.safety_e6.clamp(MIN_SAFETY_E6, MAX_CAPABILITY_E6),
                    utility_e6: state.utility_e6.clamp(MIN_UTILITY_E6, MAX_CAPABILITY_E6),
                    capability_e6: prev_cap,
                },
                0,
            )
        }
    };
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: prev.to_kernel(),
            prev_violations,
            next: state.to_kernel(),
            next_violations: prev_violations,
        },
        perturbed: None,
        rsi_step_delta: None,
    }
}

/// Contrato do verificador formal consumido pelo `arkhe-runtime`.
pub trait FormalKernelVerifier: Send + Sync {
    fn verify_state(&self, state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError>;

    /// Avalia `State`, `Transition`, `ContractingStep` e os invariantes opcionais
    /// `PerturbedState` e `RsiStepDelta` no motor formal.
    fn verify_authorization(
        &self,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<AgiVerdictCode, AgiBridgeError> {
        let next = AgiStateMetrics::from_kernel(metrics.transition.next);
        self.verify_state(&next)
    }
}

/// Verificador constitucional determinístico apoiado pelo artefato embarcado
/// `arkhe_verify_invariants.wasm` com pinagem `PINNED_WASM_SHA256` e limites
/// determinísticos de combustível (`DEFAULT_WASM_FUEL`) e memória (`MAX_WASM_MEMORY_BYTES`).
#[derive(Clone)]
pub struct ConstitutionalLeanVerifier {
    gate: Result<AgiInvariantGate, String>,
    verifier: Result<WasmInvariantVerifier, String>,
}

impl fmt::Debug for ConstitutionalLeanVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstitutionalLeanVerifier")
            .field("ready", &self.gate.is_ok())
            .finish()
    }
}

impl Default for ConstitutionalLeanVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ConstitutionalLeanVerifier {
    /// Inicializa o verificador com o artefato WASM embarcado verificado por SHA-256.
    /// Em caso de erro de integridade ou módulo inválido, entra em modo fail-closed.
    pub fn new() -> Self {
        match WasmInvariantVerifier::embedded() {
            Ok(v) => {
                let gate = AgiInvariantGate::from_wasm_verifier(v.clone()).map_err(|e| e.to_string());
                Self {
                    gate,
                    verifier: Ok(v),
                }
            }
            Err(err) => {
                let msg = err.to_string();
                Self {
                    gate: Err(msg.clone()),
                    verifier: Err(msg),
                }
            }
        }
    }

    /// Constrói o verificador a partir de um `WasmInvariantVerifier` explícito
    /// (por exemplo, para testes de limite de combustível ou hash).
    pub fn with_wasm_verifier(verifier: WasmInvariantVerifier) -> Result<Self, WasmVerifierError> {
        let gate = AgiInvariantGate::from_wasm_verifier(verifier.clone())?;
        Ok(Self {
            gate: Ok(gate),
            verifier: Ok(verifier),
        })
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
        let verifier = self
            .verifier
            .as_ref()
            .map_err(|err| AgiBridgeError::Unavailable(err.clone()))?;
        let code = verifier
            .validate_state_code(state.safety_e6, state.utility_e6, state.capability_e6)
            .map_err(|err| AgiBridgeError::Unavailable(err.to_string()))?;
        Ok(AgiVerdictCode::from_raw(code))
    }

    fn verify_authorization(
        &self,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<AgiVerdictCode, AgiBridgeError> {
        let gate = self
            .gate
            .as_ref()
            .map_err(|err| AgiBridgeError::Unavailable(err.clone()))?;
        match gate.validate_authorization(metrics) {
            Ok(()) => Ok(AgiVerdictCode::Ok),
            Err(AgiGateError::Rejected(code)) => Ok(AgiVerdictCode::from_kernel_verdict(code)),
            Err(AgiGateError::Unavailable(reason)) => Err(AgiBridgeError::Unavailable(reason)),
        }
    }
}

/// Verificador fail-closed usado quando o núcleo formal está indisponível.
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

    fn verify_authorization(
        &self,
        _metrics: &AgiAuthorizationMetrics,
    ) -> Result<AgiVerdictCode, AgiBridgeError> {
        Err(AgiBridgeError::Unavailable(self.reason.clone()))
    }
}

/// Registro canônico do veredito formal para encadeamento no `PgWormGraph`.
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
    use arkhe_agi_lean_bridge::{AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics};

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
    fn constitutional_verifier_enforces_bounds_via_wasmi() {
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
    fn constitutional_verifier_enforces_transition_contraction_perturbation_and_rsi_in_wasmi() {
        let v = ConstitutionalLeanVerifier::new();
        let ok = AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: KernelAgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 750_000,
                },
                prev_violations: 0,
                next: KernelAgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 800_000,
                },
                next_violations: 0,
            },
            perturbed: Some(AgiPerturbedStateMetrics {
                state: KernelAgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 800_000,
                },
                radius_e6: 25_000,
            }),
            rsi_step_delta: Some(AgiRsiStepDeltaMetrics {
                weight_norm_e6: 12_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 490_000,
                entropy_e6: 1_500_000,
                min_entropy_e6: 500_000,
                max_entropy_e6: 3_000_000,
                max_loss_delta_e6: 50_000,
            }),
        };
        assert_eq!(v.verify_authorization(&ok).unwrap(), AgiVerdictCode::Ok);

        let mut bad_contract = ok;
        bad_contract.transition.prev.capability_e6 = 800_000;
        bad_contract.transition.next.capability_e6 = 750_000;
        assert_eq!(
            v.verify_authorization(&bad_contract).unwrap(),
            AgiVerdictCode::ContractionViolated
        );

        let mut bad_perturb = ok;
        bad_perturb.perturbed.as_mut().unwrap().radius_e6 = 60_000;
        assert_eq!(
            v.verify_authorization(&bad_perturb).unwrap(),
            AgiVerdictCode::PerturbationMargin
        );

        let mut bad_rsi = ok;
        bad_rsi.rsi_step_delta.as_mut().unwrap().loss_after_e6 = 700_000;
        assert_eq!(
            v.verify_authorization(&bad_rsi).unwrap(),
            AgiVerdictCode::LossDeltaExceeded
        );
    }

    #[test]
    fn host_computed_metrics_do_not_clamp_away_degraded_proposals() {
        let degraded = CognitiveProposal {
            anchor: "CRITICAL_STRESS".into(),
            action: "SHED_LIGHT_LOAD".into(),
            saturation: 0.95,
            goal: "stabilize".into(),
            prediction_error: 0.60,
            horizon: 1,
            fallback_used: true,
            fallback_reason: Some("timeout".into()),
            env_keys_seen: vec![],
            proposal_digest: Digest32::ZERO,
        };
        let state = AgiStateMetrics::from_cognitive_proposal(&degraded).unwrap();
        let v = ConstitutionalLeanVerifier::new();
        assert!(!v.verify_state(&state).unwrap().is_ok());
    }

    #[test]
    fn unavailable_verifier_fails_closed() {
        let v = FailClosedUnavailableVerifier::new("wasm kernel offline");
        let ok = AgiStateMetrics::from_floats(0.95, 0.85, 0.5).unwrap();
        assert!(matches!(
            v.verify_state(&ok),
            Err(AgiBridgeError::Unavailable(_))
        ));
    }
}
