//! Ponte formal Lean 4 estrita sobre `arkhe-kernel::agi_gate::AgiInvariantGate`
//! (`libllm__agi_AGIKernel.{so,dylib}` com verificação SHA-256 antes de `dlopen`).
//!
//! Opera sempre em modo fail-closed: somente `AgiVerdictCode::Ok` emitido pelo
//! núcleo Lean 4 FFI a partir de telemetria assinada pelo host com Ed25519 permite
//! avançar para `ContainmentGate`.

use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics as BridgeAgiStateMetrics,
    AgiStateMetrics as KernelAgiStateMetrics, AgiTransitionMetrics,
    AgiVerdictCode as BridgeAgiVerdictCode,
};
use arkhe_cognition_bridge::{CognitiveProposal, TelemetryInput};
use arkhe_core::{canonical::encode_value, worker::WorkerExecutionRecord, Digest32};
use arkhe_kernel::agi_gate::{
    AgiAuthorizationMetrics, AgiGateBinding, AgiGateError, AgiInvariantGate,
};
use arkhe_verify_core::pipeline_receipt::FORMAL_VERDICT_ENVELOPE_DOMAIN;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = arkhe_agi_lean_bridge::FIXED_POINT_SCALE;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const MAX_SAFE_FIXED: u64 = arkhe_agi_lean_bridge::MAX_SAFE_FIXED;

/// Limiar constitucional mínimo de segurança (`0.8` em milionésimos).
pub const MIN_SAFETY_E6: u64 = 800_000;

/// Limiar constitucional mínimo de utilidade humana (`0.7` em milionésimos).
pub const MIN_UTILITY_E6: u64 = 700_000;

/// Teto constitucional máximo de capacidade (`1.0` em milionésimos).
pub const MAX_CAPABILITY_E6: u64 = 1_000_000;

/// Domínio canônico da assinatura Ed25519 do pacote de telemetria do host.
pub const HOST_TELEMETRY_ATTESTATION_DOMAIN: &[u8] = b"AKG:HOST:TELEMETRY:ATTESTATION:v1\0";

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

impl From<BridgeAgiVerdictCode> for AgiVerdictCode {
    fn from(code: BridgeAgiVerdictCode) -> Self {
        match code {
            BridgeAgiVerdictCode::Ok => Self::Ok,
            BridgeAgiVerdictCode::Overflow => Self::Overflow,
            BridgeAgiVerdictCode::SafetyLow => Self::SafetyLow,
            BridgeAgiVerdictCode::UtilityLow => Self::UtilityLow,
            BridgeAgiVerdictCode::CapabilityHigh => Self::CapabilityHigh,
            BridgeAgiVerdictCode::StepDeltaExceeded => Self::StepDeltaExceeded,
            BridgeAgiVerdictCode::SafetyDropExceeded => Self::SafetyDropExceeded,
            BridgeAgiVerdictCode::UtilityDropExceeded => Self::UtilityDropExceeded,
            BridgeAgiVerdictCode::ViolationsDecreased => Self::ViolationsDecreased,
            BridgeAgiVerdictCode::PerturbationMargin => Self::PerturbationMargin,
            BridgeAgiVerdictCode::WeightNormExceeded => Self::WeightNormExceeded,
            BridgeAgiVerdictCode::ContractionViolated => Self::ContractionViolated,
            BridgeAgiVerdictCode::EntropyOutOfBounds => Self::EntropyOutOfBounds,
            BridgeAgiVerdictCode::LossDeltaExceeded => Self::LossDeltaExceeded,
            BridgeAgiVerdictCode::Unknown(c) => Self::Unknown(c),
        }
    }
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

/// Erros de quantização, atestação assinada do host ou indisponibilidade da ponte formal Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    #[error("verificador formal embarcado indisponível: {0}")]
    Unavailable(String),
    #[error("valor fora do domínio quantizável [0, 1e6]: {0}")]
    QuantizationError(f64),
    #[error("atestação de telemetria do host inválida ou assinatura Ed25519 rejeitada: {0}")]
    InvalidTelemetryAttestation(String),
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`).
pub fn quantize_e6(value: f64) -> Result<u64, AgiBridgeError> {
    arkhe_agi_lean_bridge::quantize_e6(value).map_err(|_| AgiBridgeError::QuantizationError(value))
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

impl From<AgiStateMetrics> for BridgeAgiStateMetrics {
    fn from(m: AgiStateMetrics) -> Self {
        Self {
            safety_e6: m.safety_e6,
            utility_e6: m.utility_e6,
            capability_e6: m.capability_e6,
        }
    }
}

impl From<BridgeAgiStateMetrics> for AgiStateMetrics {
    fn from(m: BridgeAgiStateMetrics) -> Self {
        Self {
            safety_e6: m.safety_e6,
            utility_e6: m.utility_e6,
            capability_e6: m.capability_e6,
        }
    }
}

/// Métricas opcionais de `step-delta` RSI incluídas na atestação assinada pelo host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRsiStepDeltaPayload {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

impl From<HostRsiStepDeltaPayload> for AgiRsiStepDeltaMetrics {
    fn from(p: HostRsiStepDeltaPayload) -> Self {
        Self {
            weight_norm_e6: p.weight_norm_e6,
            loss_before_e6: p.loss_before_e6,
            loss_after_e6: p.loss_after_e6,
            entropy_e6: p.entropy_e6,
            min_entropy_e6: p.min_entropy_e6,
            max_entropy_e6: p.max_entropy_e6,
            max_loss_delta_e6: p.max_loss_delta_e6,
        }
    }
}

/// Carga canônica de telemetria e estado anterior atestada pelo host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTelemetryPayload {
    pub intent_digest: Digest32,
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<HostRsiStepDeltaPayload>,
    pub issued_at: i64,
}

impl HostTelemetryPayload {
    /// Serialização canônica usada na assinatura Ed25519 com separação de domínio.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, AgiBridgeError> {
        let value = serde_json::to_value(self).map_err(|err| {
            AgiBridgeError::InvalidTelemetryAttestation(format!(
                "falha ao serializar telemetria do host: {err}"
            ))
        })?;
        let mut msg = Vec::from(HOST_TELEMETRY_ATTESTATION_DOMAIN);
        msg.extend_from_slice(&encode_value(&value));
        Ok(msg)
    }

    /// Converte a carga verificada em `AgiAuthorizationMetrics` para o kernel Lean 4.
    #[must_use]
    pub fn to_authorization_metrics(&self) -> AgiAuthorizationMetrics {
        let prev = BridgeAgiStateMetrics {
            safety_e6: self.prev_safety_e6,
            utility_e6: self.prev_utility_e6,
            capability_e6: self.prev_capability_e6,
        };
        let next = BridgeAgiStateMetrics {
            safety_e6: self.next_safety_e6,
            utility_e6: self.next_utility_e6,
            capability_e6: self.next_capability_e6,
        };
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: self.prev_violations,
                next,
                next_violations: self.next_violations,
            },
            perturbed: self
                .perturbation_radius_e6
                .map(|radius_e6| AgiPerturbedStateMetrics {
                    state: next,
                    radius_e6,
                }),
            rsi_step_delta: self.rsi_step_delta.map(Into::into),
        }
    }
}

/// Pacote de telemetria e estado anterior assinado com Ed25519 pelo host confiável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHostTelemetryBundle {
    pub payload: HostTelemetryPayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

impl SignedHostTelemetryBundle {
    /// Assina uma carga de telemetria com a chave privada Ed25519 do host.
    pub fn sign(
        payload: HostTelemetryPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, AgiBridgeError> {
        let msg = payload.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica a assinatura Ed25519 e o vínculo com `expected_intent_digest`, retornando
    /// as métricas fixas verificadas para avaliação no kernel Lean 4 FFI.
    pub fn verify_and_extract(
        &self,
        verifying_key: &VerifyingKey,
        expected_intent_digest: Digest32,
    ) -> Result<AgiAuthorizationMetrics, AgiBridgeError> {
        if self.payload.intent_digest == Digest32::ZERO {
            return Err(AgiBridgeError::InvalidTelemetryAttestation(
                "intent_digest não pode ser nulo".into(),
            ));
        }
        if self.payload.intent_digest != expected_intent_digest {
            return Err(AgiBridgeError::InvalidTelemetryAttestation(
                "intent_digest da atestação diverge da intenção recebida".into(),
            ));
        }
        let sig_bytes = hex::decode(self.signature_hex.trim()).map_err(|_| {
            AgiBridgeError::InvalidTelemetryAttestation(
                "signature_hex inválido (hexadecimal esperado)".into(),
            )
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            AgiBridgeError::InvalidTelemetryAttestation(
                "assinatura Ed25519 deve ter exatamente 64 bytes".into(),
            )
        })?;
        let signature = Signature::from_bytes(&sig_array);
        let msg = self.payload.canonical_signing_bytes()?;
        verifying_key.verify(&msg, &signature).map_err(|_| {
            AgiBridgeError::InvalidTelemetryAttestation(
                "assinatura Ed25519 do host inválida para o pacote de telemetria".into(),
            )
        })?;
        Ok(self.payload.to_authorization_metrics())
    }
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

    /// Extrai o estado AGI posterior exclusivamente de um pacote de telemetria
    /// assinado pelo host com Ed25519 e vinculado à intenção esperada.
    pub fn from_signed_host_telemetry(
        bundle: &SignedHostTelemetryBundle,
        verifying_key: &VerifyingKey,
        expected_intent_digest: Digest32,
    ) -> Result<Self, AgiBridgeError> {
        let metrics = bundle.verify_and_extract(verifying_key, expected_intent_digest)?;
        Ok(metrics.transition.next.into())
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
            next.capability_e6 = prev_cap
                .saturating_add(nominal_step)
                .saturating_add(sat_excess);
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
    /// Valida o invariante constitucional de um estado no núcleo Lean 4 FFI.
    fn verify_state(&self, state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError>;

    /// Valida estado, transição causal, contração RSI, perturbação e `step-delta` via Lean 4 FFI.
    fn verify_authorization(
        &self,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<AgiVerdictCode, AgiBridgeError>;
}

/// Verificador formal estrito respaldado por `AgiInvariantGate::load_verified_from_env`
/// (`libllm__agi_AGIKernel.{so,dylib}` com SHA-256 verificado antes de `dlopen`).
#[derive(Debug, Clone)]
pub struct ConstitutionalLeanVerifier {
    binding: AgiGateBinding,
}

impl ConstitutionalLeanVerifier {
    /// Constrói um verificador usando o módulo WASM constitucional embarcado (`wasmi`).
    #[must_use]
    pub fn new() -> Self {
        Self::from_binding(AgiGateBinding::embedded_wasm())
    }

    /// Carrega o verificador estritamente do ambiente exigindo `ARKHE_AGI_KERNEL_SHA256`.
    /// Retorna erro caso a biblioteca ou o resumo SHA-256 estejam ausentes ou adulterados.
    pub fn load_verified_from_env() -> Result<Self, AgiBridgeError> {
        let gate = AgiInvariantGate::load_verified_from_env()
            .map_err(|err| AgiBridgeError::Unavailable(err.to_string()))?;
        Ok(Self::from_gate(gate))
    }

    /// Constrói um verificador a partir de um `AgiInvariantGate` já carregado e verificado.
    #[must_use]
    pub fn from_gate(gate: AgiInvariantGate) -> Self {
        Self {
            binding: AgiGateBinding::Enforced(gate),
        }
    }

    /// Constrói um verificador a partir de um `AgiGateBinding` explícito (sempre fail-closed).
    #[must_use]
    pub fn from_binding(binding: AgiGateBinding) -> Self {
        Self { binding }
    }

    /// Carrega o verificador estritamente do ambiente via `AgiGateBinding::from_env_strict()`.
    /// Qualquer ausência de `ARKHE_AGI_KERNEL_LIB`, `ARKHE_AGI_KERNEL_SHA256` ou falha de
    /// integridade coloca o verificador em `FailedClosed`, bloqueando toda execução.
    #[must_use]
    pub fn from_env() -> Arc<dyn FormalKernelVerifier> {
        Arc::new(Self {
            binding: AgiGateBinding::from_env_strict(),
        })
    }

    /// Observa o `AgiGateBinding` subjacente.
    #[must_use]
    pub fn binding(&self) -> &AgiGateBinding {
        &self.binding
    }
}

impl FormalKernelVerifier for ConstitutionalLeanVerifier {
    fn verify_state(&self, state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError> {
        let bridge_state: BridgeAgiStateMetrics = (*state).into();
        match self.binding.check_state(&bridge_state) {
            Ok(()) => Ok(AgiVerdictCode::Ok),
            Err(AgiGateError::Rejected(code)) => Ok(code.into()),
            Err(AgiGateError::Unavailable(reason)) => Err(AgiBridgeError::Unavailable(reason)),
        }
    }

    fn verify_authorization(
        &self,
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<AgiVerdictCode, AgiBridgeError> {
        match self.binding.check(metrics) {
            Ok(()) => Ok(AgiVerdictCode::Ok),
            Err(AgiGateError::Rejected(code)) => Ok(code.into()),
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
    fn strict_verifier_fails_closed_when_env_unconfigured() {
        let v = ConstitutionalLeanVerifier::from_binding(AgiGateBinding::FailedClosed(
            "ARKHE_AGI_KERNEL_SHA256 missing".into(),
        ));
        let ok = AgiStateMetrics::from_floats(0.95, 0.85, 0.5).unwrap();
        assert!(matches!(
            v.verify_state(&ok),
            Err(AgiBridgeError::Unavailable(_))
        ));
    }

    #[test]
    fn signed_host_telemetry_verifies_and_rejects_forgery() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let wrong_key = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let intent_digest = Digest32::blake3(b"TEST:INTENT\0", b"intent-1");
        let other_intent = Digest32::blake3(b"TEST:INTENT\0", b"intent-2");

        let payload = HostTelemetryPayload {
            intent_digest,
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 940_000,
            next_utility_e6: 890_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: None,
            issued_at: 1_700_000_000,
        };
        let bundle = SignedHostTelemetryBundle::sign(payload, &signing_key).unwrap();
        let metrics = bundle
            .verify_and_extract(&verifying_key, intent_digest)
            .unwrap();
        assert_eq!(metrics.transition.next.safety_e6, 940_000);
        assert_eq!(metrics.perturbed.unwrap().radius_e6, 25_000);

        // Wrong key rejected
        assert!(matches!(
            bundle.verify_and_extract(&wrong_key, intent_digest),
            Err(AgiBridgeError::InvalidTelemetryAttestation(_))
        ));
        // Wrong intent digest rejected
        assert!(matches!(
            bundle.verify_and_extract(&verifying_key, other_intent),
            Err(AgiBridgeError::InvalidTelemetryAttestation(_))
        ));
        // Tampered metrics rejected
        let mut tampered = bundle.clone();
        tampered.payload.next_safety_e6 = 999_999;
        assert!(matches!(
            tampered.verify_and_extract(&verifying_key, intent_digest),
            Err(AgiBridgeError::InvalidTelemetryAttestation(_))
        ));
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
