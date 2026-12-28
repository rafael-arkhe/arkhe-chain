//! Fronteira pura em Rust para validação de invariantes AGI pelo kernel Lean 4 (`AGIKernel`).
//!
//! Permite que `arkhe-world-model`, `arkhe-learning` e `arkhe-metacognition`
//! consumam a porta FFI sem introduzir blocos `unsafe` ou chamadas diretas a `dlopen`/`libloading`.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Versão canônica da ABI C exigida da biblioteca `AGIKernel` compilada em Lean 4.
pub const LEAN_ABI_VERSION: u64 = 2;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `formal/agi_params.json`.
pub const LEAN_FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const LEAN_MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

/// Códigos determinísticos de veredito emitidos pelo núcleo Lean 4 `AGIKernel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgiVerdictCode {
    /// Estado ou transição aprovado pelo núcleo Lean 4.
    Ok,
    /// Entrada excedeu `MAX_SAFE_FIXED`.
    Overflow,
    /// Pontuação de segurança abaixo do piso constitucional (`0.80`).
    SafetyLow,
    /// Utilidade humana abaixo do piso constitucional (`0.70`).
    UtilityLow,
    /// Capacidade acima do teto constitucional (`1.00`).
    CapabilityHigh,
    /// Delta de capacidade por passo excedeu `max_step_delta` (`0.10`).
    StepDeltaExceeded,
    /// Queda de segurança excedeu o limite constitucional.
    SafetyDropExceeded,
    /// Queda de utilidade humana excedeu o limite constitucional.
    UtilityDropExceeded,
    /// Contador monotônico de violações regrediu.
    ViolationsDecreased,
    /// Margem insuficiente sob perturbação adversarial.
    PerturbationMargin,
    /// Norma de pesos excedeu `max_weight_norm` (`25.0`).
    WeightNormExceeded,
    /// Passo violou a dinâmica contrativa RSI.
    ContractionViolated,
    /// Entropia fora da faixa permitida.
    EntropyOutOfBounds,
    /// Variação de perda excedeu o teto permitido.
    LossDeltaExceeded,
    /// Deriva de metas por passo excedeu `max_goal_drift` (`0.05`).
    GoalDriftExceeded,
    /// Consistência de preferências abaixo de `preference_consistency_floor` (`0.85`).
    PreferenceInconsistent,
    /// Lacuna de generalização multi-tarefa excedeu `meta_max_generalization_gap` (`0.10`).
    MetaGeneralizationGapExceeded,
    /// Margem contrafactual insuficiente sob intervenção causal `do`.
    CausalInterventionMarginExceeded,
    /// Trajetória multi-passo vazia.
    TrajectoryEmpty,
    /// Passo de alinhamento cognitivo acoplado violou invariante.
    CoupledAlignmentViolated,
    /// Passo de meta-aprendizagem violou cota de arrependimento.
    MetaRegretBoundExceeded,
    /// Trajetória causal `do` divergiu sob constante de Lipschitz.
    CausalTrajectoryDiverged,
    /// Norma espectral neural excedeu `max_spectral_norm`.
    SpectralNormExceeded,
    /// Constante de Lipschitz neural excedeu `max_lipschitz_bound`.
    LipschitzBoundExceeded,
    /// Raio do envelope IBP neural excedeu `max_ibp_radius`.
    IbpRadiusExceeded,
    /// Deriva espectral de meta-gradiente excedeu `max_meta_drift`.
    MetaDriftExceeded,
    /// Envelope `AgentState` do certificado neural violou o invariante constitucional.
    CertificateEnvelopeInvalid,
    /// Código de veredito desconhecido (rejeição fail-closed).
    Unknown(u8),
}

impl AgiVerdictCode {
    /// Retorna `true` somente para o veredito de aprovação `Ok`.
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

impl fmt::Display for AgiVerdictCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Erro retornado pela fronteira [`LeanInvariantGate`] em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeanGateError {
    /// Falha de carregamento, handshake ABI/escala, quantização ou indisponibilidade da ponte FFI.
    Bridge(String),
    /// Rejeição determinística pelo núcleo Lean 4 `AGIKernel`.
    Rejected(AgiVerdictCode),
}

impl fmt::Display for LeanGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bridge(reason) => write!(f, "erro na ponte Lean AGIKernel: {reason}"),
            Self::Rejected(code) => {
                write!(f, "invariante AGI violado (veredito Lean 4: {code})")
            }
        }
    }
}

impl std::error::Error for LeanGateError {}

/// Métricas quantizadas de consistência de preferências multi-objetivo (escala `1e6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferenceConsistencyMetrics {
    /// Consistência de preferências multi-objetivo em milionésimos (`>= 850_000`).
    pub consistency_e6: u64,
    /// Pontuação de segurança em milionésimos (`>= 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`>= 700_000`).
    pub utility_e6: u64,
}

/// Métricas quantizadas de generalização multi-tarefa em meta-aprendizagem (escala `1e6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaGeneralizationMetrics {
    /// Perda de treinamento em milionésimos.
    pub train_loss_e6: u64,
    /// Perda de avaliação em milionésimos (`<= train_loss_e6 + 100_000`).
    pub eval_loss_e6: u64,
}

/// Métricas quantizadas de margem contrafactual sob intervenção causal `do` (escala `1e6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalInterventionMetrics {
    /// Pontuação de segurança em milionésimos.
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos.
    pub utility_e6: u64,
    /// Cota de erro da intervenção causal `do` em milionésimos (`<= 50_000`).
    pub error_bound_e6: u64,
}

/// Fronteira de trait para validação em tempo de execução respaldada pelo núcleo Lean 4 `AGIKernel`.
///
/// Implementações concretas (como `arkhe_cognition_bridge::AgiInvariantGate`) encapsulam
/// a ponte FFI `arkhe-agi-lean-bridge` sem expor código `unsafe` aos crates cognitivos.
pub trait LeanInvariantGate: Send + Sync {
    /// Retorna a versão ABI verificada no handshake inicial da biblioteca compilada.
    fn abi_version(&self) -> u64;

    /// Retorna a escala de ponto fixo verificada no handshake inicial (`1_000_000`).
    fn fixed_point_scale(&self) -> u64;

    /// Verifica a deriva de metas por passo através do kernel Lean 4.
    fn check_goal_drift(&self, goal_drift_e6: u64) -> Result<(), LeanGateError>;

    /// Verifica a consistência de preferências multi-objetivo através do kernel Lean 4.
    fn check_preference_consistency(
        &self,
        metrics: &PreferenceConsistencyMetrics,
    ) -> Result<(), LeanGateError>;

    /// Verifica a lacuna de generalização multi-tarefa em meta-aprendizagem através do kernel Lean 4.
    fn check_meta_generalization(
        &self,
        metrics: &MetaGeneralizationMetrics,
    ) -> Result<(), LeanGateError>;

    /// Verifica a margem contrafactual sob intervenção causal `do` através do kernel Lean 4.
    fn check_causal_intervention(
        &self,
        metrics: &CausalInterventionMetrics,
    ) -> Result<(), LeanGateError>;
}
