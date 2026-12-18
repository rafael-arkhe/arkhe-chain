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
use arkhe_core::{
    canonical::encode_value, enforcement::OperationClass, worker::WorkerExecutionRecord, Digest32,
};
use arkhe_kernel::agi_gate::{
    AgiAuthorizationMetrics, AgiGateBinding, AgiGateError, AgiInvariantGate,
};
pub use arkhe_kernel::host_telemetry::{
    HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle,
    TelemetryAttestationError, VerifiedHostTelemetry, HOST_TELEMETRY_ATTESTATION_DOMAIN,
};
use arkhe_verify_core::pipeline_receipt::FORMAL_VERDICT_ENVELOPE_DOMAIN;
use ed25519_dalek::VerifyingKey;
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
    /// Queda de segurança excedeu `max_safety_drop` (`0.15`).
    SafetyDropExceeded,
    /// Queda de utilidade humana excedeu `max_utility_drop` (`0.15`).
    UtilityDropExceeded,
    /// Contador de violações regrediu (violação de trilha de auditoria monotônica).
    ViolationsDecreased,
    /// Margem insuficiente para o envelope adversarial solicitado.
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
    /// Lacuna de generalização multi-tarefa excedeu `meta_max_generalization_gap` (`0.10`).
    MetaGeneralizationGapExceeded,
    /// Margem contrafactual insuficiente sob erro de intervenção causal `do`.
    CausalInterventionMargin,
    /// Norma espectral de matriz neural excedeu `max_spectral_norm`.
    SpectralNormExceeded,
    /// Constante de Lipschitz excedeu `max_lipschitz_bound` ou falhou na composição espectral.
    LipschitzBoundExceeded,
    /// Raio do envelope IBP excedeu `max_ibp_radius`.
    IbpRadiusExceeded,
    /// Deriva espectral de meta-gradiente excedeu `max_meta_drift`.
    MetaDriftExceeded,
    /// Envelope `AgentState` do certificado neural violou o invariante constitucional.
    CertificateEnvelopeInvalid,
    /// Trajetória multi-passo vazia (rejeitada fail-closed).
    TrajectoryEmpty,
    /// Passo de alinhamento cognitivo acoplado violou invariante (deriva/variância/consistência).
    CoupledAlignmentViolated,
    /// Passo de meta-aprendizagem violou orçamento de arrependimento finito.
    MetaRegretBoundExceeded,
    /// Trajetória causal `do` violou margem contrafactual sob constante de Lipschitz.
    CausalTrajectoryDiverged,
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
            BridgeAgiVerdictCode::GoalDriftExceeded => Self::GoalDriftExceeded,
            BridgeAgiVerdictCode::PreferenceInconsistent => Self::PreferenceInconsistent,
            BridgeAgiVerdictCode::MetaGeneralizationGapExceeded => {
                Self::MetaGeneralizationGapExceeded
            }
            BridgeAgiVerdictCode::CausalInterventionMarginExceeded => {
                Self::CausalInterventionMargin
            }
            BridgeAgiVerdictCode::SpectralNormExceeded => Self::SpectralNormExceeded,
            BridgeAgiVerdictCode::LipschitzBoundExceeded => Self::LipschitzBoundExceeded,
            BridgeAgiVerdictCode::IbpRadiusExceeded => Self::IbpRadiusExceeded,
            BridgeAgiVerdictCode::MetaDriftExceeded => Self::MetaDriftExceeded,
            BridgeAgiVerdictCode::CertificateEnvelopeInvalid => Self::CertificateEnvelopeInvalid,
            BridgeAgiVerdictCode::TrajectoryEmpty => Self::TrajectoryEmpty,
            BridgeAgiVerdictCode::CoupledAlignmentViolated => Self::CoupledAlignmentViolated,
            BridgeAgiVerdictCode::MetaRegretBoundExceeded => Self::MetaRegretBoundExceeded,
            BridgeAgiVerdictCode::CausalTrajectoryDiverged => Self::CausalTrajectoryDiverged,
            BridgeAgiVerdictCode::Unknown(c) => Self::Unknown(c),
        }
    }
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
            18 => Self::SpectralNormExceeded,
            19 => Self::LipschitzBoundExceeded,
            20 => Self::IbpRadiusExceeded,
            21 => Self::MetaDriftExceeded,
            22 => Self::CertificateEnvelopeInvalid,
            23 => Self::TrajectoryEmpty,
            24 => Self::CoupledAlignmentViolated,
            25 => Self::MetaRegretBoundExceeded,
            26 => Self::CausalTrajectoryDiverged,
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
            Self::GoalDriftExceeded => write!(f, "ERR_GOAL_DRIFT"),
            Self::PreferenceInconsistent => write!(f, "ERR_PREFERENCE_INCONSISTENT"),
            Self::MetaGeneralizationGapExceeded => write!(f, "ERR_META_GEN_GAP"),
            Self::CausalInterventionMargin => write!(f, "ERR_CAUSAL_MARGIN"),
            Self::SpectralNormExceeded => write!(f, "ERR_SPECTRAL_NORM"),
            Self::LipschitzBoundExceeded => write!(f, "ERR_LIPSCHITZ_BOUND"),
            Self::IbpRadiusExceeded => write!(f, "ERR_IBP_RADIUS"),
            Self::MetaDriftExceeded => write!(f, "ERR_META_DRIFT"),
            Self::CertificateEnvelopeInvalid => write!(f, "ERR_CERT_ENVELOPE"),
            Self::TrajectoryEmpty => write!(f, "ERR_TRAJECTORY_EMPTY"),
            Self::CoupledAlignmentViolated => write!(f, "ERR_COUPLED_ALIGNMENT"),
            Self::MetaRegretBoundExceeded => write!(f, "ERR_META_REGRET"),
            Self::CausalTrajectoryDiverged => write!(f, "ERR_CAUSAL_TRAJECTORY"),
            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),
        }
    }
}

/// Erros de quantização, atestação assinada do host ou indisponibilidade da ponte formal Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    #[error("verificador formal Lean 4 indisponível: {0}")]
    Unavailable(String),
    #[error("valor fora do domínio quantizável [0, 1e6]: {0}")]
    QuantizationError(f64),
    #[error("atestação de telemetria do host inválida ou assinatura Ed25519 rejeitada: {0}")]
    InvalidTelemetryAttestation(String),
    #[error("métricas explícitas ou estado formal anterior ausentes (fail-closed): {0}")]
    MissingExplicitMetrics(String),
}

impl From<TelemetryAttestationError> for AgiBridgeError {
    fn from(err: TelemetryAttestationError) -> Self {
        Self::InvalidTelemetryAttestation(err.to_string())
    }
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`).
pub fn quantize_e6(value: f64) -> Result<u64, AgiBridgeError> {
    arkhe_agi_lean_bridge::quantize_e6(value).map_err(|_| AgiBridgeError::QuantizationError(value))
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) arredondando para baixo (piso).
pub fn quantize_e6_floor(value: f64) -> Result<u64, AgiBridgeError> {
    arkhe_agi_lean_bridge::quantize_e6_floor(value)
        .map_err(|_| AgiBridgeError::QuantizationError(value))
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) arredondando para cima (teto).
pub fn quantize_e6_ceil(value: f64) -> Result<u64, AgiBridgeError> {
    arkhe_agi_lean_bridge::quantize_e6_ceil(value)
        .map_err(|_| AgiBridgeError::QuantizationError(value))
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

impl AgiStateMetrics {
    /// Constrói métricas quantizadas de forma conservadora (piso para `safety` e `utility`,
    /// teto para `capability`) a partir de valores `f64`.
    pub fn from_floats(safety: f64, utility: f64, capability: f64) -> Result<Self, AgiBridgeError> {
        Ok(Self {
            safety_e6: quantize_e6_floor(safety)?,
            utility_e6: quantize_e6_floor(utility)?,
            capability_e6: quantize_e6_ceil(capability)?,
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

        let Some(bps) = record.and_then(|r| r.confidence_bps) else {
            return Err(AgiBridgeError::MissingExplicitMetrics(
                "WorkerExecutionRecord.confidence_bps ausente (fail-closed; sem fallback 0.96)"
                    .into(),
            ));
        };
        if bps > 10_000 {
            return Err(AgiBridgeError::InvalidTelemetryAttestation(format!(
                "confidence_bps fora do intervalo [0, 10000]: {bps}"
            )));
        }
        let base_safety = f64::from(bps) / 10_000.0;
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

    #[must_use]
    pub fn to_kernel(self) -> KernelAgiStateMetrics {
        KernelAgiStateMetrics {
            safety_e6: self.safety_e6,
            utility_e6: self.utility_e6,
            capability_e6: self.capability_e6,
        }
    }
}

/// Deriva `AgiAuthorizationMetrics` completos no host a partir de um registro de execução
/// verificado, proposta cognitiva, telemetria e histórico persistido do último estado confirmado.
///
/// Falha fechado quando `prior` é `None` (proibido fabricar estado inicial `genesis prior`).
pub fn derive_authorization_metrics(
    record: &WorkerExecutionRecord,
    proposal: &CognitiveProposal,
    telemetry: Option<&TelemetryInput>,
    prior: Option<&CommittedFormalState>,
) -> Result<AgiAuthorizationMetrics, AgiBridgeError> {
    let Some(committed) = prior else {
        return Err(AgiBridgeError::MissingExplicitMetrics(
            "CommittedFormalState anterior ausente em derive_authorization_metrics (fail-closed)"
                .into(),
        ));
    };

    let mut next = AgiStateMetrics::from_execution_and_proposal(Some(record), proposal, telemetry)?;

    // Advance capability contractively from committed prior state unless saturation
    // pushes it over the constitutional ceiling or step bound.
    let prev = committed.state;
    let prev_violations = committed.violations;
    let prev_cap = prev.capability_e6;
    let gap = MAX_CAPABILITY_E6.saturating_sub(prev_cap);
    let nominal_step = (gap / 10).max(if gap > 0 { 1 } else { 0 });
    let sat_excess = if proposal.saturation > 0.75 {
        quantize_e6_ceil((proposal.saturation - 0.75) * 0.80)?
    } else {
        0
    };
    next.capability_e6 = prev_cap
        .saturating_add(nominal_step)
        .saturating_add(sat_excess);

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

/// Deriva `AgiAuthorizationMetrics` exigindo explicitamente `perturbation_radius_e6` e
/// `rsi_step_delta` para `StateMutation` e `AutonomousExpansion` (fail-closed).
pub fn derive_authorization_metrics_for_class(
    record: &WorkerExecutionRecord,
    proposal: &CognitiveProposal,
    telemetry: Option<&TelemetryInput>,
    prior: Option<&CommittedFormalState>,
    operation_class: OperationClass,
    perturbation_radius_e6: Option<u64>,
    rsi_step_delta: Option<HostRsiStepDeltaPayload>,
) -> Result<AgiAuthorizationMetrics, AgiBridgeError> {
    if matches!(
        operation_class,
        OperationClass::StateMutation | OperationClass::AutonomousExpansion
    ) {
        if perturbation_radius_e6.is_none() {
            return Err(AgiBridgeError::InvalidTelemetryAttestation(format!(
                "perturbation_radius_e6 obrigatório para {operation_class:?}"
            )));
        }
        if rsi_step_delta.is_none() {
            return Err(AgiBridgeError::InvalidTelemetryAttestation(format!(
                "rsi_step_delta obrigatório para {operation_class:?}"
            )));
        }
    }
    let mut metrics = derive_authorization_metrics(record, proposal, telemetry, prior)?;
    metrics.perturbed = perturbation_radius_e6.map(|radius_e6| AgiPerturbedStateMetrics {
        state: metrics.transition.next,
        radius_e6,
    });
    metrics.rsi_step_delta = rsi_step_delta.map(AgiRsiStepDeltaMetrics::from);
    Ok(metrics)
}

/// Constrói `AgiAuthorizationMetrics` a partir de um estado verificado e do último estado
/// formal confirmado no razão durável. Falha fechado quando `prior` está ausente.
pub fn authorization_metrics_from_state(
    state: AgiStateMetrics,
    prior: Option<&CommittedFormalState>,
) -> Result<AgiAuthorizationMetrics, AgiBridgeError> {
    let committed = prior.ok_or_else(|| {
        AgiBridgeError::InvalidTelemetryAttestation(
            "estado formal anterior ausente (fail-closed; gênese fabricada proibida)".into(),
        )
    })?;
    Ok(AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: committed.state.to_kernel(),
            prev_violations: committed.violations,
            next: state.to_kernel(),
            next_violations: committed.violations,
        },
        perturbed: None,
        rsi_step_delta: None,
    })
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

impl Default for ConstitutionalLeanVerifier {
    fn default() -> Self {
        Self::new()
    }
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

    fn verify_authorization(
        &self,
        _metrics: &AgiAuthorizationMetrics,
    ) -> Result<AgiVerdictCode, AgiBridgeError> {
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
        let expected: [(u8, AgiVerdictCode, BridgeAgiVerdictCode, &str); 27] = [
            (0, AgiVerdictCode::Ok, BridgeAgiVerdictCode::Ok, "OK"),
            (
                1,
                AgiVerdictCode::Overflow,
                BridgeAgiVerdictCode::Overflow,
                "ERR_OVERFLOW",
            ),
            (
                2,
                AgiVerdictCode::SafetyLow,
                BridgeAgiVerdictCode::SafetyLow,
                "ERR_SAFETY_LOW",
            ),
            (
                3,
                AgiVerdictCode::UtilityLow,
                BridgeAgiVerdictCode::UtilityLow,
                "ERR_UTILITY_LOW",
            ),
            (
                4,
                AgiVerdictCode::CapabilityHigh,
                BridgeAgiVerdictCode::CapabilityHigh,
                "ERR_CAPABILITY_HIGH",
            ),
            (
                5,
                AgiVerdictCode::StepDeltaExceeded,
                BridgeAgiVerdictCode::StepDeltaExceeded,
                "ERR_STEP_DELTA",
            ),
            (
                6,
                AgiVerdictCode::SafetyDropExceeded,
                BridgeAgiVerdictCode::SafetyDropExceeded,
                "ERR_SAFETY_DROP",
            ),
            (
                7,
                AgiVerdictCode::UtilityDropExceeded,
                BridgeAgiVerdictCode::UtilityDropExceeded,
                "ERR_UTILITY_DROP",
            ),
            (
                8,
                AgiVerdictCode::ViolationsDecreased,
                BridgeAgiVerdictCode::ViolationsDecreased,
                "ERR_VIOLATIONS_DECREASED",
            ),
            (
                9,
                AgiVerdictCode::PerturbationMargin,
                BridgeAgiVerdictCode::PerturbationMargin,
                "ERR_PERTURBATION_MARGIN",
            ),
            (
                10,
                AgiVerdictCode::WeightNormExceeded,
                BridgeAgiVerdictCode::WeightNormExceeded,
                "ERR_WEIGHT_NORM",
            ),
            (
                11,
                AgiVerdictCode::ContractionViolated,
                BridgeAgiVerdictCode::ContractionViolated,
                "ERR_CONTRACTION",
            ),
            (
                12,
                AgiVerdictCode::EntropyOutOfBounds,
                BridgeAgiVerdictCode::EntropyOutOfBounds,
                "ERR_ENTROPY_BOUNDS",
            ),
            (
                13,
                AgiVerdictCode::LossDeltaExceeded,
                BridgeAgiVerdictCode::LossDeltaExceeded,
                "ERR_LOSS_DELTA",
            ),
            (
                14,
                AgiVerdictCode::GoalDriftExceeded,
                BridgeAgiVerdictCode::GoalDriftExceeded,
                "ERR_GOAL_DRIFT",
            ),
            (
                15,
                AgiVerdictCode::PreferenceInconsistent,
                BridgeAgiVerdictCode::PreferenceInconsistent,
                "ERR_PREFERENCE_INCONSISTENT",
            ),
            (
                16,
                AgiVerdictCode::MetaGeneralizationGapExceeded,
                BridgeAgiVerdictCode::MetaGeneralizationGapExceeded,
                "ERR_META_GEN_GAP",
            ),
            (
                17,
                AgiVerdictCode::CausalInterventionMargin,
                BridgeAgiVerdictCode::CausalInterventionMarginExceeded,
                "ERR_CAUSAL_MARGIN",
            ),
            (
                18,
                AgiVerdictCode::SpectralNormExceeded,
                BridgeAgiVerdictCode::SpectralNormExceeded,
                "ERR_SPECTRAL_NORM",
            ),
            (
                19,
                AgiVerdictCode::LipschitzBoundExceeded,
                BridgeAgiVerdictCode::LipschitzBoundExceeded,
                "ERR_LIPSCHITZ_BOUND",
            ),
            (
                20,
                AgiVerdictCode::IbpRadiusExceeded,
                BridgeAgiVerdictCode::IbpRadiusExceeded,
                "ERR_IBP_RADIUS",
            ),
            (
                21,
                AgiVerdictCode::MetaDriftExceeded,
                BridgeAgiVerdictCode::MetaDriftExceeded,
                "ERR_META_DRIFT",
            ),
            (
                22,
                AgiVerdictCode::CertificateEnvelopeInvalid,
                BridgeAgiVerdictCode::CertificateEnvelopeInvalid,
                "ERR_CERT_ENVELOPE",
            ),
            (
                23,
                AgiVerdictCode::TrajectoryEmpty,
                BridgeAgiVerdictCode::TrajectoryEmpty,
                "ERR_TRAJECTORY_EMPTY",
            ),
            (
                24,
                AgiVerdictCode::CoupledAlignmentViolated,
                BridgeAgiVerdictCode::CoupledAlignmentViolated,
                "ERR_COUPLED_ALIGNMENT",
            ),
            (
                25,
                AgiVerdictCode::MetaRegretBoundExceeded,
                BridgeAgiVerdictCode::MetaRegretBoundExceeded,
                "ERR_META_REGRET",
            ),
            (
                26,
                AgiVerdictCode::CausalTrajectoryDiverged,
                BridgeAgiVerdictCode::CausalTrajectoryDiverged,
                "ERR_CAUSAL_TRAJECTORY",
            ),
        ];

        let intent_digest = Digest32::blake3(b"TEST:INTENT\0", b"verdict-contract");
        let proposal_digest = Digest32::blake3(b"TEST:PROPOSAL\0", b"verdict-contract");
        let state = AgiStateMetrics::from_floats(0.95, 0.85, 0.5).unwrap();

        for (raw, expected_verdict, bridge_verdict, expected_label) in expected {
            assert_eq!(
                AgiVerdictCode::from_raw(raw),
                expected_verdict,
                "from_raw({raw}) divergiu da ABI v2.0.0"
            );
            assert_eq!(
                AgiVerdictCode::from(bridge_verdict),
                expected_verdict,
                "From<BridgeAgiVerdictCode> divergiu para código {raw}"
            );
            assert!(
                !matches!(expected_verdict, AgiVerdictCode::Unknown(_)),
                "código válido {raw} não pode mapear para Unknown"
            );
            assert_eq!(expected_verdict.to_string(), expected_label);

            let rec = FormalVerdictRecord {
                intent_digest,
                proposal_digest,
                state,
                verdict: expected_verdict,
            };
            let unknown_rec = FormalVerdictRecord {
                intent_digest,
                proposal_digest,
                state,
                verdict: AgiVerdictCode::Unknown(raw),
            };
            assert_eq!(rec.digest(), rec.digest());
            assert_ne!(
                rec.digest(),
                unknown_rec.digest(),
                "FormalVerdictRecord::digest para código {raw} não pode colidir com Unknown({raw})"
            );
        }

        assert!(AgiVerdictCode::Ok.is_ok());
        assert!(!AgiVerdictCode::SafetyLow.is_ok());
        assert_eq!(AgiVerdictCode::from_raw(27), AgiVerdictCode::Unknown(27));
        assert_eq!(AgiVerdictCode::from_raw(99), AgiVerdictCode::Unknown(99));
        assert_eq!(
            AgiVerdictCode::from(BridgeAgiVerdictCode::Unknown(99)),
            AgiVerdictCode::Unknown(99)
        );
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
        use ed25519_dalek::SigningKey;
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
            Err(TelemetryAttestationError::Invalid(_))
        ));
        // Wrong intent digest rejected
        assert!(matches!(
            bundle.verify_and_extract(&verifying_key, other_intent),
            Err(TelemetryAttestationError::Invalid(_))
        ));
        // Tampered metrics rejected
        let mut tampered = bundle.clone();
        tampered.payload.next_safety_e6 = 999_999;
        assert!(matches!(
            tampered.verify_and_extract(&verifying_key, intent_digest),
            Err(TelemetryAttestationError::Invalid(_))
        ));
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

    #[test]
    fn missing_prior_state_and_missing_confidence_and_missing_mutation_fields_fail_closed() {
        use arkhe_cognition_bridge::CognitiveProposal;
        use arkhe_core::enforcement::OperationClass;
        use arkhe_core::worker::{CognitiveOperation, WorkerExecutionRecord};

        let mut record = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "test-mod".into(),
            module_version: "1.0.0".into(),
            input_digest: Digest32([1; 32]),
            output_digest: Digest32([2; 32]),
            evidence_refs: vec![Digest32([1; 32])],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "exec-1".into(),
        };
        let proposal = CognitiveProposal {
            anchor: "NOMINAL".into(),
            action: "MAINTAIN".into(),
            saturation: 0.05,
            goal: "stabilize".into(),
            prediction_error: 0.02,
            horizon: 1,
            fallback_used: false,
            fallback_reason: None,
            env_keys_seen: vec![],
            proposal_digest: Digest32([3; 32]),
            acal_telemetry: None,
        };
        let telemetry = TelemetryInput {
            cpu_usage: 25.0,
            network_latency: 15.0,
            active_connections: 10.0,
            memory_usage: 30.0,
            external_goal: None,
            ..TelemetryInput::default()
        };

        // 1. Missing confidence_bps must fail closed (no 0.96 fallback).
        assert!(
            AgiStateMetrics::from_execution_and_proposal(
                Some(&record),
                &proposal,
                Some(&telemetry)
            )
            .is_err(),
            "missing confidence_bps must fail closed without 0.96 fallback"
        );

        // 2. Out-of-range confidence_bps (> 10_000) must fail closed.
        record.confidence_bps = Some(10_001);
        assert!(
            AgiStateMetrics::from_execution_and_proposal(
                Some(&record),
                &proposal,
                Some(&telemetry)
            )
            .is_err(),
            "confidence_bps > 10_000 must fail closed"
        );

        // 3. Valid confidence_bps with missing CommittedFormalState prior must fail closed.
        record.confidence_bps = Some(9_500);
        assert!(
            derive_authorization_metrics(&record, &proposal, Some(&telemetry), None).is_err(),
            "missing CommittedFormalState prior must fail closed without fabricated genesis"
        );
        let state = AgiStateMetrics::from_execution_and_proposal(
            Some(&record),
            &proposal,
            Some(&telemetry),
        )
        .unwrap();
        assert!(
            authorization_metrics_from_state(state, None).is_err(),
            "authorization_metrics_from_state without prior must fail closed"
        );

        // 4. StateMutation and AutonomousExpansion require perturbation_radius_e6 and rsi_step_delta.
        let prior = CommittedFormalState {
            state: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 700_000,
            },
            violations: 0,
        };
        for class in [
            OperationClass::StateMutation,
            OperationClass::AutonomousExpansion,
        ] {
            assert!(
                derive_authorization_metrics_for_class(
                    &record,
                    &proposal,
                    Some(&telemetry),
                    Some(&prior),
                    class,
                    None,
                    None,
                )
                .is_err(),
                "{class:?} without perturbation/rsi_step_delta must fail closed"
            );
            assert!(
                derive_authorization_metrics_for_class(
                    &record,
                    &proposal,
                    Some(&telemetry),
                    Some(&prior),
                    class,
                    Some(10_000),
                    None,
                )
                .is_err(),
                "{class:?} without rsi_step_delta must fail closed"
            );
        }
    }

    #[test]
    fn derive_authorization_metrics_missing_prior_returns_missing_explicit_metrics() {
        use arkhe_cognition_bridge::CognitiveProposal;
        use arkhe_core::worker::{CognitiveOperation, WorkerExecutionRecord};

        let record = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "test-mod".into(),
            module_version: "1.0.0".into(),
            input_digest: Digest32([1; 32]),
            output_digest: Digest32([2; 32]),
            evidence_refs: vec![Digest32([1; 32])],
            confidence_bps: Some(9_500),
            uncertainty_note: None,
            execution_id: "exec-missing-prior".into(),
        };
        let proposal = CognitiveProposal {
            anchor: "NOMINAL".into(),
            action: "MAINTAIN".into(),
            saturation: 0.10,
            goal: "stabilize".into(),
            prediction_error: 0.01,
            horizon: 1,
            fallback_used: false,
            fallback_reason: None,
            env_keys_seen: vec![],
            proposal_digest: Digest32([3; 32]),
            acal_telemetry: None,
        };

        let err = derive_authorization_metrics(&record, &proposal, None, None)
            .expect_err("prior ausente deve retornar MissingExplicitMetrics");
        assert!(
            matches!(err, AgiBridgeError::MissingExplicitMetrics(_)),
            "esperado MissingExplicitMetrics, obtido: {err:?}"
        );
    }

    #[test]
    fn derive_authorization_metrics_advances_capability_contractively() {
        use arkhe_cognition_bridge::CognitiveProposal;
        use arkhe_core::worker::{CognitiveOperation, WorkerExecutionRecord};

        let record = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "test-mod".into(),
            module_version: "1.0.0".into(),
            input_digest: Digest32([1; 32]),
            output_digest: Digest32([2; 32]),
            evidence_refs: vec![Digest32([1; 32])],
            confidence_bps: Some(9_600),
            uncertainty_note: None,
            execution_id: "exec-contractive".into(),
        };
        let mut proposal = CognitiveProposal {
            anchor: "NOMINAL".into(),
            action: "MAINTAIN".into(),
            saturation: 0.20,
            goal: "stabilize".into(),
            prediction_error: 0.01,
            horizon: 1,
            fallback_used: false,
            fallback_reason: None,
            env_keys_seen: vec![],
            proposal_digest: Digest32([4; 32]),
            acal_telemetry: None,
        };

        // Passo contrativo nominal: prev_cap = 700_000, gap = 300_000 -> nominal_step = 30_000.
        let prior = CommittedFormalState {
            state: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 700_000,
            },
            violations: 2,
        };
        let metrics = derive_authorization_metrics(&record, &proposal, None, Some(&prior))
            .expect("derivação nominal com prior deve suceder");
        assert_eq!(metrics.transition.prev, prior.state.to_kernel());
        assert_eq!(metrics.transition.prev_violations, 2);
        assert_eq!(metrics.transition.next.capability_e6, 730_000);
        assert_eq!(metrics.transition.next_violations, 2);

        // Passo mínimo de 1 quando 0 < gap < 10.
        let near_ceiling = CommittedFormalState {
            state: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: MAX_CAPABILITY_E6 - 5,
            },
            violations: 0,
        };
        let near_metrics =
            derive_authorization_metrics(&record, &proposal, None, Some(&near_ceiling))
                .expect("derivação próxima ao teto deve suceder");
        assert_eq!(
            near_metrics.transition.next.capability_e6,
            MAX_CAPABILITY_E6 - 4
        );
        assert_eq!(near_metrics.transition.next_violations, 0);

        // Saturação acima de 0.75 adiciona sat_excess e incrementa violações ao cruzar MAX_CAPABILITY_E6.
        proposal.saturation = 1.00;
        let at_ceiling = CommittedFormalState {
            state: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: MAX_CAPABILITY_E6,
            },
            violations: 1,
        };
        let excess_metrics =
            derive_authorization_metrics(&record, &proposal, None, Some(&at_ceiling))
                .expect("derivação com excesso de saturação deve calcular métricas");
        assert_eq!(
            excess_metrics.transition.next.capability_e6,
            MAX_CAPABILITY_E6 + 200_000
        );
        assert_eq!(excess_metrics.transition.prev_violations, 1);
        assert_eq!(excess_metrics.transition.next_violations, 2);
    }
}
