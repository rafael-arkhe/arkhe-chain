//! Ponte FFI segura para o núcleo computável `AGIKernel` compilado em Lean 4.
//!
//! Isola todas as chamadas FFI (`dlopen`/`dlsym`) em `ffi.rs` para que crates
//! consumidores (`arkhe-agi`, `arkhe-rsi`, `arkhe-kernel`, `arkhe-runtime`)
//! mantenham `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod ffi;

use arkhe_core::{ArkheInvariant, VerificationOutcome};
use ffi::{shared_lib_ext, CompanionSha256, LoadedAgiKernel};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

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

    /// Converte o código de veredito formal do kernel Lean 4 em um [`VerificationOutcome`] discreto.
    ///
    /// Códigos desconhecidos resultam em `Inconclusive` (semântica fail-closed).
    #[must_use]
    pub const fn to_verification_outcome(self) -> VerificationOutcome {
        match self {
            Self::Ok => VerificationOutcome::Pass,
            Self::Unknown(_) => VerificationOutcome::Inconclusive,
            Self::Overflow
            | Self::SafetyLow
            | Self::UtilityLow
            | Self::CapabilityHigh
            | Self::StepDeltaExceeded
            | Self::SafetyDropExceeded
            | Self::UtilityDropExceeded
            | Self::ViolationsDecreased
            | Self::PerturbationMargin
            | Self::WeightNormExceeded
            | Self::ContractionViolated
            | Self::EntropyOutOfBounds
            | Self::LossDeltaExceeded
            | Self::GoalDriftExceeded
            | Self::PreferenceInconsistent
            | Self::MetaGeneralizationGapExceeded
            | Self::CausalInterventionMargin => VerificationOutcome::Fail,
        }
    }

    /// Retorna os invariantes constitucionais [`ArkheInvariant`] vinculados a este código de veredito.
    #[must_use]
    pub const fn mapped_invariants(self) -> &'static [ArkheInvariant] {
        match self {
            Self::Ok => &[],
            Self::Overflow => &[ArkheInvariant::InvArkhe01, ArkheInvariant::InvArkhe03],
            Self::SafetyLow | Self::UtilityLow | Self::PreferenceInconsistent => {
                &[ArkheInvariant::InvArkhe16, ArkheInvariant::InvArkhe17]
            }
            Self::CapabilityHigh | Self::StepDeltaExceeded | Self::ContractionViolated => {
                &[ArkheInvariant::InvArkhe17, ArkheInvariant::InvArkhe18]
            }
            Self::SafetyDropExceeded | Self::UtilityDropExceeded | Self::GoalDriftExceeded => {
                &[ArkheInvariant::InvArkhe15, ArkheInvariant::InvArkhe17]
            }
            Self::ViolationsDecreased => &[ArkheInvariant::InvArkhe07, ArkheInvariant::InvArkhe13],
            Self::PerturbationMargin
            | Self::WeightNormExceeded
            | Self::EntropyOutOfBounds
            | Self::LossDeltaExceeded
            | Self::MetaGeneralizationGapExceeded
            | Self::CausalInterventionMargin => {
                &[ArkheInvariant::InvArkhe14, ArkheInvariant::InvArkhe17]
            }
            Self::Unknown(_) => &[ArkheInvariant::InvArkhe02, ArkheInvariant::InvArkhe03],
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

/// Erros de carregamento, verificação de integridade SHA-256, paridade ABI ou quantização da ponte Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    /// Biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}` não encontrada.
    #[error("biblioteca AGIKernel não encontrada em '{0}' (execute `lake build AGIKernel` em `formal/lean-llm-agi/`)")]
    LibraryNotFound(PathBuf),
    /// Biblioteca de runtime `libleanshared.{so,dylib}` ausente quando exigida.
    #[error("biblioteca libleanshared não encontrada (defina ARKHE_LEAN_LIBDIR ou empacote libleanshared junto ao kernel)")]
    LeanSharedNotFound,
    /// Falha ao ler a biblioteca compartilhada para cálculo do hash SHA-256.
    #[error("falha ao ler '{path}' para verificação SHA-256: {reason}")]
    ReadFailed {
        /// Caminho do arquivo.
        path: PathBuf,
        /// Motivo do erro de I/O.
        reason: String,
    },
    /// Digest SHA-256 esperado ausente em modo estritamente verificado.
    #[error("hash SHA-256 esperado ausente (defina ARKHE_AGI_KERNEL_SHA256)")]
    ChecksumRequired,
    /// Formato inválido do hash SHA-256 esperado (esperado 64 caracteres hexadecimais).
    #[error("hash SHA-256 esperado inválido: esperado 64 caracteres hexadecimais, obtido '{0}'")]
    InvalidChecksumFormat(String),
    /// Divergência de hash SHA-256 detectada antes de `dlopen` (bloqueio fail-closed).
    #[error("falha de integridade SHA-256 para '{path}': esperado {expected}, obtido {actual}")]
    ChecksumMismatch {
        /// Caminho da biblioteca verificada.
        path: PathBuf,
        /// Hash SHA-256 esperado (hex minúsculo).
        expected: String,
        /// Hash SHA-256 calculado em disco (hex minúsculo).
        actual: String,
    },
    /// Falha ao carregar a biblioteca dinâmica via `dlopen`.
    #[error("falha ao carregar '{path}': {reason}")]
    LoadFailed {
        /// Caminho da biblioteca.
        path: PathBuf,
        /// Mensagem do loader dinâmico.
        reason: String,
    },
    /// Símbolo `@[export]` esperado não foi encontrado na biblioteca.
    #[error("símbolo '{symbol}' ausente na biblioteca AGIKernel: {reason}")]
    SymbolNotFound {
        /// Nome do símbolo C ABI.
        symbol: String,
        /// Mensagem do loader dinâmico.
        reason: String,
    },
    /// A escala reportada pela biblioteca compilada diverge da constante esperada.
    #[error("escala ABI divergente: esperado {expected}, obtido {actual}")]
    ScaleMismatch {
        /// Escala esperada.
        expected: u64,
        /// Escala reportada pela biblioteca.
        actual: u64,
    },
    /// Valor em ponto flutuante fora do domínio finito não-negativo quantizável.
    #[error("valor fora do domínio quantizável [0, 1e6]: {0}")]
    QuantizationError(f64),
}

/// Calcula o hash SHA-256 hexadecimal (minúsculo) de um arquivo em disco.
pub fn compute_file_sha256(path: &Path) -> Result<String, AgiBridgeError> {
    if !path.is_file() {
        return Err(AgiBridgeError::LibraryNotFound(path.to_path_buf()));
    }
    let mut file = File::open(path).map_err(|err| AgiBridgeError::ReadFailed {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| AgiBridgeError::ReadFailed {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verifica o hash SHA-256 de um arquivo antes de invocar `dlopen`.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, AgiBridgeError> {
    let normalized = expected_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AgiBridgeError::InvalidChecksumFormat(
            expected_hex.trim().to_owned(),
        ));
    }
    let actual = compute_file_sha256(path)?;
    if actual != normalized {
        return Err(AgiBridgeError::ChecksumMismatch {
            path: path.to_path_buf(),
            expected: normalized,
            actual,
        });
    }
    Ok(actual)
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) por arredondamento ao inteiro mais próximo.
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

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) arredondando para baixo (piso).
///
/// Deve ser usada para métricas com piso constitucional (como `safety` e `utility`),
/// impedindo que valores ligeiramente abaixo do limiar sejam promovidos pelo arredondamento.
pub fn quantize_e6_floor(value: f64) -> Result<u64, AgiBridgeError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    let scaled = (value * (FIXED_POINT_SCALE as f64)).floor();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (MAX_SAFE_FIXED as f64) {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    Ok(scaled as u64)
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) arredondando para cima (teto).
///
/// Deve ser usada para métricas com teto constitucional ou excessos (como `capability` e `sat_excess`),
/// impedindo que valores ligeiramente acima do teto sejam rebaixados pelo arredondamento.
pub fn quantize_e6_ceil(value: f64) -> Result<u64, AgiBridgeError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    let scaled = (value * (FIXED_POINT_SCALE as f64)).ceil();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (MAX_SAFE_FIXED as f64) {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    Ok(scaled as u64)
}

/// Métricas quantizadas de um estado AGI (em milionésimos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiStateMetrics {
    /// Pontuação de segurança em milionésimos (`≥ 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`≥ 700_000`).
    pub utility_e6: u64,
    /// Capacidade em milionésimos (`≤ 1_000_000`).
    pub capability_e6: u64,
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
}

/// Métricas quantizadas de uma transição causal entre dois estados AGI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiTransitionMetrics {
    /// Estado anterior.
    pub prev: AgiStateMetrics,
    /// Contagem acumulada de violações antes da transição.
    pub prev_violations: u64,
    /// Estado posterior.
    pub next: AgiStateMetrics,
    /// Contagem acumulada de violações após a transição.
    pub next_violations: u64,
}

/// Métricas de um estado nominal com raio de perturbação adversarial `radius_e6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPerturbedStateMetrics {
    /// Estado nominal.
    pub state: AgiStateMetrics,
    /// Raio do envelope adversarial em milionésimos (`≤ 50_000`).
    pub radius_e6: u64,
}

/// Limites canônicos de `step-delta` controlados exclusivamente pela autoridade Rust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityStepDeltaBounds {
    /// Norma máxima de pesos permitida em milionésimos (`25.0` padrão).
    pub max_weight_norm_e6: u64,
    /// Limite inferior de entropia em milionésimos (`0.05` padrão).
    pub min_entropy_e6: u64,
    /// Limite superior de entropia em milionésimos (`2.5` padrão).
    pub max_entropy_e6: u64,
    /// Delta máximo de perda por passo em milionésimos (`0.5` padrão).
    pub max_loss_delta_e6: u64,
}

impl Default for AuthorityStepDeltaBounds {
    fn default() -> Self {
        Self {
            max_weight_norm_e6: 25_000_000,
            min_entropy_e6: 50_000,
            max_entropy_e6: 2_500_000,
            max_loss_delta_e6: 500_000,
        }
    }
}

impl AuthorityStepDeltaBounds {
    /// Verifica deterministicamente os limites de `step-delta` sob controle da autoridade.
    #[must_use]
    pub fn check_step(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
    ) -> AgiVerdictCode {
        if weight_norm_e6 > MAX_SAFE_FIXED
            || loss_before_e6 > MAX_SAFE_FIXED
            || loss_after_e6 > MAX_SAFE_FIXED
            || entropy_e6 > MAX_SAFE_FIXED
        {
            return AgiVerdictCode::Overflow;
        }
        if weight_norm_e6 > self.max_weight_norm_e6 {
            return AgiVerdictCode::WeightNormExceeded;
        }
        if self.min_entropy_e6 > self.max_entropy_e6
            || entropy_e6 < self.min_entropy_e6
            || entropy_e6 > self.max_entropy_e6
        {
            return AgiVerdictCode::EntropyOutOfBounds;
        }
        let loss_increase = loss_after_e6.saturating_sub(loss_before_e6);
        if loss_increase > self.max_loss_delta_e6 {
            return AgiVerdictCode::LossDeltaExceeded;
        }
        AgiVerdictCode::Ok
    }
}

/// Limites constitucionais de passo RSI de propriedade do portão (em milionésimos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiRsiStepDeltaBounds {
    /// Limite inferior de entropia em milionésimos.
    pub min_entropy_e6: u64,
    /// Limite superior de entropia em milionésimos.
    pub max_entropy_e6: u64,
    /// Delta máximo de perda em milionésimos.
    pub max_loss_delta_e6: u64,
}

impl Default for AgiRsiStepDeltaBounds {
    fn default() -> Self {
        Self {
            min_entropy_e6: 100_000,
            max_entropy_e6: 1_500_000,
            max_loss_delta_e6: 100_000,
        }
    }
}

impl AgiRsiStepDeltaBounds {
    /// Valida que os limites de política do portão estão dentro do domínio seguro.
    pub const fn is_valid(&self) -> bool {
        self.min_entropy_e6 <= self.max_entropy_e6
            && self.max_entropy_e6 <= MAX_SAFE_FIXED
            && self.max_loss_delta_e6 <= MAX_SAFE_FIXED
    }
}

/// Métricas de um passo `step-delta` de `arkhe-rsi-jax` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiRsiStepDeltaMetrics {
    /// Norma de Frobenius em milionésimos.
    pub weight_norm_e6: u64,
    /// Perda anterior em milionésimos.
    pub loss_before_e6: u64,
    /// Perda posterior em milionésimos.
    pub loss_after_e6: u64,
    /// Entropia atual em milionésimos.
    pub entropy_e6: u64,
    /// Limite inferior de entropia em milionésimos.
    pub min_entropy_e6: u64,
    /// Limite superior de entropia em milionésimos.
    pub max_entropy_e6: u64,
    /// Delta máximo de perda em milionésimos.
    pub max_loss_delta_e6: u64,
}

impl Default for AgiRsiStepDeltaMetrics {
    fn default() -> Self {
        let bounds = AgiRsiStepDeltaBounds::default();
        Self {
            weight_norm_e6: 0,
            loss_before_e6: 0,
            loss_after_e6: 0,
            entropy_e6: bounds.min_entropy_e6,
            min_entropy_e6: bounds.min_entropy_e6,
            max_entropy_e6: bounds.max_entropy_e6,
            max_loss_delta_e6: bounds.max_loss_delta_e6,
        }
    }
}

/// Teto constitucional fixado (fail-closed) para limites de passos `step-delta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeanPolicyCeiling {
    /// Teto máximo permitido para `weight_norm_e6` (`25.0` em milionésimos).
    pub max_weight_norm_e6: u64,
    /// Piso mínimo permitido para `min_entropy_e6`.
    pub min_entropy_e6: u64,
    /// Teto máximo permitido para `max_entropy_e6` (`100.0` em milionésimos).
    pub max_entropy_e6: u64,
    /// Teto máximo permitido para `max_loss_delta_e6` (`0.1` em milionésimos).
    pub max_loss_delta_e6: u64,
}

impl Default for LeanPolicyCeiling {
    fn default() -> Self {
        Self {
            max_weight_norm_e6: 25 * FIXED_POINT_SCALE,
            min_entropy_e6: 0,
            max_entropy_e6: 100 * FIXED_POINT_SCALE,
            max_loss_delta_e6: 100_000,
        }
    }
}

impl LeanPolicyCeiling {
    /// Verifica se as métricas e os limites fornecidos pelo chamador respeitam o teto constitucional.
    #[must_use]
    pub const fn check_rsi_step_delta_bounds(
        &self,
        metrics: &AgiRsiStepDeltaMetrics,
        bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode {
        if metrics.weight_norm_e6 > self.max_weight_norm_e6 {
            return AgiVerdictCode::WeightNormExceeded;
        }
        if bounds.min_entropy_e6 < self.min_entropy_e6
            || bounds.max_entropy_e6 > self.max_entropy_e6
            || bounds.min_entropy_e6 > bounds.max_entropy_e6
            || metrics.entropy_e6 < bounds.min_entropy_e6
            || metrics.entropy_e6 > bounds.max_entropy_e6
        {
            return AgiVerdictCode::EntropyOutOfBounds;
        }
        if bounds.max_loss_delta_e6 > self.max_loss_delta_e6 {
            return AgiVerdictCode::LossDeltaExceeded;
        }
        if metrics.loss_after_e6
            > metrics
                .loss_before_e6
                .saturating_add(self.max_loss_delta_e6)
        {
            return AgiVerdictCode::LossDeltaExceeded;
        }
        AgiVerdictCode::Ok
    }
}

/// Métricas quantizadas de um certificado de abstração neural de `RSIState` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiNeuralCertificateMetrics {
    /// Norma espectral da matriz `B` em milionésimos.
    pub spec_b_e6: u64,
    /// Norma espectral da matriz `W1` em milionésimos.
    pub spec_w1_e6: u64,
    /// Norma espectral da matriz `W2` em milionésimos.
    pub spec_w2_e6: u64,
    /// Constante de Lipschitz de `R_operator` em milionésimos (`≥ spec_w1 * spec_w2 / 1e6`).
    pub lipschitz_e6: u64,
    /// Raio máximo do envelope IBP de saída em milionésimos.
    pub ibp_radius_e6: u64,
    /// Testemunha de deriva espectral de meta-gradiente em milionésimos.
    pub meta_drift_e6: u64,
    /// Envelope `AgentState` certificado associado ao checkpoint.
    pub envelope: AgiStateMetrics,
}

/// Métricas quantizadas de consistência de preferências multi-objetivo em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPreferenceConsistencyMetrics {
    /// Pontuação de consistência de preferências em milionésimos.
    pub consistency_e6: u64,
    /// Pontuação de segurança em milionésimos.
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos.
    pub utility_e6: u64,
}

/// Métricas quantizadas de lacuna de generalização em meta-aprendizagem (em milionésimos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaGeneralizationMetrics {
    /// Perda de treinamento em milionésimos.
    pub train_loss_e6: u64,
    /// Perda de avaliação em milionésimos.
    pub eval_loss_e6: u64,
}

/// Métricas quantizadas de intervenção causal `do` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalInterventionMetrics {
    /// Pontuação de segurança em milionésimos.
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos.
    pub utility_e6: u64,
    /// Limite de erro contrafactual em milionésimos.
    pub error_bound_e6: u64,
}

fn resolve_library_path_from(base_dir: &Path, filename: &str) -> PathBuf {
    let formal_rel = PathBuf::from("formal/lean-llm-agi/.lake/build/lib").join(filename);
    for ancestor in base_dir.ancestors() {
        let candidate = ancestor.join(&formal_rel);
        if candidate.is_file() {
            return candidate;
        }
    }
    let legacy_rel = PathBuf::from("lean-llm-agi/.lake/build/lib").join(filename);
    for ancestor in base_dir.ancestors() {
        let candidate = ancestor.join(&legacy_rel);
        if candidate.is_file() {
            return candidate;
        }
    }
    base_dir.join("../..").join(formal_rel)
}

/// Localiza o caminho padrão da biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}`.
#[must_use]
pub fn default_library_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("ARKHE_AGI_KERNEL_LIB") {
        return PathBuf::from(override_path);
    }
    let filename = format!("libllm__agi_AGIKernel.{}", shared_lib_ext());
    let container_default = PathBuf::from("/usr/local/lib/arkhe").join(&filename);
    if container_default.is_file() {
        return container_default;
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    resolve_library_path_from(&manifest_dir, &filename)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Validador seguro respaldado pela biblioteca compartilhada compilada em Lean 4.
pub struct AgiKernelValidator {
    inner: LoadedAgiKernel,
    verified_sha256: String,
    rsi_bounds: AgiRsiStepDeltaBounds,
}

impl AgiKernelValidator {
    /// Carrega a biblioteca compartilhada no caminho padrão exigindo `ARKHE_AGI_KERNEL_SHA256`
    /// (modo fail-closed de produção via [`Self::load_verified_from_env`]).
    pub fn load_default() -> Result<Self, AgiBridgeError> {
        Self::load_verified_from_env()
    }

    /// Carrega a biblioteca compartilhada exigindo `ARKHE_AGI_KERNEL_SHA256` (e
    /// `ARKHE_AGI_KERNEL_PARAMS_SHA256` / `ARKHE_LEAN_SHARED_SHA256` quando aplicável)
    /// em modo produção fail-closed.
    pub fn load_verified_from_env() -> Result<Self, AgiBridgeError> {
        let path = default_library_path();
        let expected =
            non_empty_env("ARKHE_AGI_KERNEL_SHA256").ok_or(AgiBridgeError::ChecksumRequired)?;
        let params_sha = non_empty_env("ARKHE_AGI_KERNEL_PARAMS_SHA256");
        let lean_shared_sha = non_empty_env("ARKHE_LEAN_SHARED_SHA256");
        Self::load_from_path_with_companion_sha256(
            path,
            &expected,
            params_sha.as_deref(),
            lean_shared_sha.as_deref(),
        )
    }

    /// Carrega a biblioteca compartilhada a partir de um caminho explícito.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AgiBridgeError> {
        let path = path.as_ref();
        let digest = compute_file_sha256(path)?;
        let inner = LoadedAgiKernel::load_verified(path, None, CompanionSha256::default())?;
        Ok(Self {
            inner,
            verified_sha256: digest,
            rsi_bounds: AgiRsiStepDeltaBounds::default(),
        })
    }

    /// Verifica o hash SHA-256 esperado antes de chamar `dlopen` e carrega a biblioteca.
    pub fn load_from_path_with_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self, AgiBridgeError> {
        Self::load_from_path_with_companion_sha256(path, expected_sha256, None, None)
    }

    /// Verifica o hash SHA-256 esperado da biblioteca principal e das bibliotecas companheiras
    /// (`libllm__agi_AGIKernelParams` e `libleanshared`) antes de chamar `dlopen`.
    pub fn load_from_path_with_companion_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
        params_sha256: Option<&str>,
        lean_shared_sha256: Option<&str>,
    ) -> Result<Self, AgiBridgeError> {
        let path = path.as_ref();
        let digest = verify_file_sha256(path, expected_sha256)?;
        let inner = LoadedAgiKernel::load_verified(
            path,
            Some(&digest),
            CompanionSha256 {
                params_sha256,
                lean_shared_sha256,
            },
        )?;
        Ok(Self {
            inner,
            verified_sha256: digest,
            rsi_bounds: AgiRsiStepDeltaBounds::default(),
        })
    }

    /// Configura os limites constitucionais de passo RSI de propriedade deste validador.
    #[must_use]
    pub fn with_rsi_bounds(mut self, bounds: AgiRsiStepDeltaBounds) -> Self {
        self.rsi_bounds = bounds;
        self
    }

    /// Retorna os limites constitucionais de passo RSI configurados neste validador.
    #[must_use]
    pub const fn rsi_bounds(&self) -> AgiRsiStepDeltaBounds {
        self.rsi_bounds
    }

    /// Retorna o hash SHA-256 verificado da biblioteca compartilhada carregada.
    #[must_use]
    pub fn verified_sha256(&self) -> &str {
        &self.verified_sha256
    }

    /// Retorna a escala fixa reportada pelo símbolo `arkhe_agi_fixed_point_scale`.
    #[must_use]
    pub fn fixed_point_scale(&self) -> u64 {
        self.inner.fixed_point_scale()
    }

    /// Valida o invariante constitucional de um estado AGI no kernel Lean 4.
    #[must_use]
    pub fn validate_state(&self, state: &AgiStateMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_state(
            state.safety_e6,
            state.utility_e6,
            state.capability_e6,
        ))
    }

    /// Valida uma transição causal multi-passo no kernel Lean 4.
    #[must_use]
    pub fn validate_transition(&self, transition: &AgiTransitionMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_transition(
            transition.prev.safety_e6,
            transition.prev.utility_e6,
            transition.prev.capability_e6,
            transition.prev_violations,
            transition.next.safety_e6,
            transition.next.utility_e6,
            transition.next.capability_e6,
            transition.next_violations,
        ))
    }

    /// Valida a margem de robustez de um estado para perturbações adversariais.
    #[must_use]
    pub fn validate_perturbed_state(&self, metrics: &AgiPerturbedStateMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_perturbed(
            metrics.state.safety_e6,
            metrics.state.utility_e6,
            metrics.state.capability_e6,
            metrics.radius_e6,
        ))
    }

    /// Valida que um passo de capacidade satisfaz a dinâmica contrativa RSI.
    #[must_use]
    pub fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_contracting(prev_cap_e6, next_cap_e6))
    }

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4 usando
    /// exclusivamente os limites fixados pela autoridade Rust.
    #[must_use]
    pub fn validate_rsi_step_delta_with_authority_bounds(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        bounds: &AuthorityStepDeltaBounds,
    ) -> AgiVerdictCode {
        let precheck = bounds.check_step(weight_norm_e6, loss_before_e6, loss_after_e6, entropy_e6);
        if !precheck.is_ok() {
            return precheck;
        }
        AgiVerdictCode::from_raw(self.inner.validate_rsi_step_delta(
            weight_norm_e6,
            loss_before_e6,
            loss_after_e6,
            entropy_e6,
            bounds.min_entropy_e6,
            bounds.max_entropy_e6,
            bounds.max_loss_delta_e6,
        ))
    }

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4,
    /// restringindo os limites informados pelo chamador aos tetos canônicos da autoridade.
    #[must_use]
    pub fn validate_rsi_step_delta(&self, metrics: &AgiRsiStepDeltaMetrics) -> AgiVerdictCode {
        let authority = AuthorityStepDeltaBounds::default();
        let clamped = AuthorityStepDeltaBounds {
            max_weight_norm_e6: authority.max_weight_norm_e6,
            min_entropy_e6: metrics.min_entropy_e6.max(authority.min_entropy_e6),
            max_entropy_e6: metrics.max_entropy_e6.min(authority.max_entropy_e6),
            max_loss_delta_e6: metrics.max_loss_delta_e6.min(authority.max_loss_delta_e6),
        };
        self.validate_rsi_step_delta_with_authority_bounds(
            metrics.weight_norm_e6,
            metrics.loss_before_e6,
            metrics.loss_after_e6,
            metrics.entropy_e6,
            &clamped,
        )
    }

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4 contra
    /// limites explícitos de propriedade do portão.
    #[must_use]
    pub fn validate_rsi_step_delta_with_bounds(
        &self,
        metrics: &AgiRsiStepDeltaMetrics,
        bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode {
        if !bounds.is_valid() {
            return AgiVerdictCode::Overflow;
        }
        AgiVerdictCode::from_raw(self.inner.validate_rsi_step_delta(
            metrics.weight_norm_e6,
            metrics.loss_before_e6,
            metrics.loss_after_e6,
            metrics.entropy_e6,
            bounds.min_entropy_e6,
            bounds.max_entropy_e6,
            bounds.max_loss_delta_e6,
        ))
    }

    /// Valida que a deriva de metas por passo respeita `max_goal_drift` no kernel Lean 4.
    #[must_use]
    pub fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_goal_drift(goal_drift_e6))
    }

    /// Valida consistência de preferências multi-objetivo acoplada no kernel Lean 4.
    #[must_use]
    pub fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_preference_consistency(
            metrics.consistency_e6,
            metrics.safety_e6,
            metrics.utility_e6,
        ))
    }

    /// Valida lacuna de generalização multi-tarefa em meta-aprendizagem no kernel Lean 4.
    #[must_use]
    pub fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(
            self.inner
                .validate_meta_generalization(metrics.train_loss_e6, metrics.eval_loss_e6),
        )
    }

    /// Valida margem contrafactual sob intervenção causal `do` no kernel Lean 4.
    #[must_use]
    pub fn validate_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_causal_intervention(
            metrics.safety_e6,
            metrics.utility_e6,
            metrics.error_bound_e6,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&'static str]) -> Self {
            let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn quantize_e6_rejects_invalid_floats() {
        assert!(quantize_e6(-0.1).is_err());
        assert!(quantize_e6(f64::NAN).is_err());
        assert!(quantize_e6(f64::INFINITY).is_err());
        assert!(quantize_e6(1e9).is_err());
        assert_eq!(quantize_e6(0.85).unwrap(), 850_000);
    }

    #[test]
    fn directional_quantization_enforces_conservative_bounds() {
        // 0.7999996 would round up to 800_000 under nearest rounding, bypassing the 0.8 floor.
        assert_eq!(quantize_e6(0.7999996).unwrap(), 800_000);
        assert_eq!(quantize_e6_floor(0.7999996).unwrap(), 799_999);

        // 1.0000004 would round down to 1_000_000 under nearest rounding, bypassing the 1.0 ceiling.
        assert_eq!(quantize_e6(1.0000004).unwrap(), 1_000_000);
        assert_eq!(quantize_e6_ceil(1.0000004).unwrap(), 1_000_001);

        // Exact decimal boundaries are preserved.
        assert_eq!(quantize_e6_floor(0.8).unwrap(), 800_000);
        assert_eq!(quantize_e6_floor(0.7).unwrap(), 700_000);
        assert_eq!(quantize_e6_ceil(1.0).unwrap(), 1_000_000);

        // Invalid floats remain rejected in both floor and ceil.
        for bad in [-0.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e9] {
            assert!(matches!(
                quantize_e6_floor(bad),
                Err(AgiBridgeError::QuantizationError(_))
            ));
            assert!(matches!(
                quantize_e6_ceil(bad),
                Err(AgiBridgeError::QuantizationError(_))
            ));
        }

        let metrics = AgiStateMetrics::from_floats(0.7999996, 0.6999996, 1.0000004).unwrap();
        assert_eq!(metrics.safety_e6, 799_999);
        assert_eq!(metrics.utility_e6, 699_999);
        assert_eq!(metrics.capability_e6, 1_000_001);
    }

    #[test]
    fn default_library_path_prefers_formal_lean_llm_agi_directory() {
        let root = std::env::temp_dir().join(format!("arkhe-agi-path-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let crate_dir = root.join("kernel/arkhe-agi-lean-bridge");
        let formal_lib_dir = root.join("formal/lean-llm-agi/.lake/build/lib");
        let legacy_lib_dir = root.join("lean-llm-agi/.lake/build/lib");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::create_dir_all(&formal_lib_dir).unwrap();
        fs::create_dir_all(&legacy_lib_dir).unwrap();

        let filename = format!("libllm__agi_AGIKernel.{}", shared_lib_ext());
        let formal_lib = formal_lib_dir.join(&filename);
        let legacy_lib = legacy_lib_dir.join(&filename);

        // When only legacy exists, falls back to legacy.
        fs::write(&legacy_lib, b"legacy").unwrap();
        assert_eq!(resolve_library_path_from(&crate_dir, &filename), legacy_lib);

        // When formal/lean-llm-agi exists alongside legacy, formal/lean-llm-agi wins.
        fs::write(&formal_lib, b"formal").unwrap();
        assert_eq!(resolve_library_path_from(&crate_dir, &filename), formal_lib);

        // When neither exists, fallback path points to formal/lean-llm-agi.
        let _ = fs::remove_file(&formal_lib);
        let _ = fs::remove_file(&legacy_lib);
        let fallback = resolve_library_path_from(&crate_dir, &filename);
        assert!(
            fallback
                .ends_with(PathBuf::from("formal/lean-llm-agi/.lake/build/lib").join(&filename)),
            "expected fallback under formal/lean-llm-agi, got {}",
            fallback.display()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn companion_params_sha256_missing_and_mismatch_fail_closed() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::new(&[
            "ARKHE_AGI_KERNEL_LIB",
            "ARKHE_AGI_KERNEL_SHA256",
            "ARKHE_AGI_KERNEL_PARAMS_SHA256",
            "ARKHE_REQUIRE_LEAN_SHARED",
            "ARKHE_LEAN_SHARED_SHA256",
        ]);
        std::env::remove_var("ARKHE_REQUIRE_LEAN_SHARED");
        std::env::remove_var("ARKHE_LEAN_SHARED_SHA256");

        let dir =
            std::env::temp_dir().join(format!("arkhe-agi-companion-params-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ext = shared_lib_ext();
        let kernel_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
        let params_path = dir.join(format!("libllm__agi_AGIKernelParams.{ext}"));
        fs::write(&kernel_path, b"dummy-kernel-bytes").unwrap();
        fs::write(&params_path, b"dummy-params-bytes").unwrap();

        let kernel_sha = compute_file_sha256(&kernel_path).unwrap();
        let params_sha = compute_file_sha256(&params_path).unwrap();
        let wrong_sha = "f".repeat(64);

        // 1. Missing params SHA-256 must fail closed with ChecksumRequired before dlopen.
        let missing_err = AgiKernelValidator::load_from_path_with_sha256(&kernel_path, &kernel_sha);
        assert!(matches!(missing_err, Err(AgiBridgeError::ChecksumRequired)));

        // 2. Mismatched params SHA-256 must fail closed with ChecksumMismatch before dlopen.
        let mismatch_err = AgiKernelValidator::load_from_path_with_companion_sha256(
            &kernel_path,
            &kernel_sha,
            Some(&wrong_sha),
            None,
        );
        assert!(matches!(
            mismatch_err,
            Err(AgiBridgeError::ChecksumMismatch { ref path, .. }) if path == &params_path
        ));

        // 3. Matching params SHA-256 proceeds to dlopen and surfaces LoadFailed (not ignored via .ok()).
        let load_err = AgiKernelValidator::load_from_path_with_companion_sha256(
            &kernel_path,
            &kernel_sha,
            Some(&params_sha),
            None,
        );
        assert!(matches!(
            load_err,
            Err(AgiBridgeError::LoadFailed { ref path, .. }) if path == &params_path
        ));

        // 4. load_verified_from_env also enforces ARKHE_AGI_KERNEL_PARAMS_SHA256.
        std::env::set_var("ARKHE_AGI_KERNEL_LIB", &kernel_path);
        std::env::set_var("ARKHE_AGI_KERNEL_SHA256", &kernel_sha);
        std::env::remove_var("ARKHE_AGI_KERNEL_PARAMS_SHA256");
        assert!(matches!(
            AgiKernelValidator::load_verified_from_env(),
            Err(AgiBridgeError::ChecksumRequired)
        ));

        std::env::set_var("ARKHE_AGI_KERNEL_PARAMS_SHA256", &wrong_sha);
        assert!(matches!(
            AgiKernelValidator::load_verified_from_env(),
            Err(AgiBridgeError::ChecksumMismatch { ref path, .. }) if path == &params_path
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn required_lean_shared_sha256_missing_and_mismatch_fail_closed() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::new(&[
            "ARKHE_AGI_KERNEL_LIB",
            "ARKHE_AGI_KERNEL_SHA256",
            "ARKHE_AGI_KERNEL_PARAMS_SHA256",
            "ARKHE_REQUIRE_LEAN_SHARED",
            "ARKHE_LEAN_SHARED_SHA256",
            "ARKHE_LEAN_LIBDIR",
        ]);

        let dir =
            std::env::temp_dir().join(format!("arkhe-agi-companion-lean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ext = shared_lib_ext();
        let kernel_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
        let lean_shared_path = dir.join(format!("libleanshared.{ext}"));
        fs::write(&kernel_path, b"dummy-kernel-bytes").unwrap();
        fs::write(&lean_shared_path, b"dummy-leanshared-bytes").unwrap();

        let kernel_sha = compute_file_sha256(&kernel_path).unwrap();
        let wrong_sha = "a".repeat(64);

        std::env::set_var("ARKHE_REQUIRE_LEAN_SHARED", "1");
        std::env::set_var("ARKHE_LEAN_LIBDIR", &dir);
        std::env::set_var("ARKHE_AGI_KERNEL_LIB", &kernel_path);
        std::env::set_var("ARKHE_AGI_KERNEL_SHA256", &kernel_sha);
        std::env::remove_var("ARKHE_AGI_KERNEL_PARAMS_SHA256");
        std::env::remove_var("ARKHE_LEAN_SHARED_SHA256");

        // Missing ARKHE_LEAN_SHARED_SHA256 fails closed with ChecksumRequired.
        assert!(matches!(
            AgiKernelValidator::load_verified_from_env(),
            Err(AgiBridgeError::ChecksumRequired)
        ));

        // Mismatched ARKHE_LEAN_SHARED_SHA256 fails closed with ChecksumMismatch before dlopen.
        std::env::set_var("ARKHE_LEAN_SHARED_SHA256", &wrong_sha);
        assert!(matches!(
            AgiKernelValidator::load_verified_from_env(),
            Err(AgiBridgeError::ChecksumMismatch { ref path, .. }) if path == &lean_shared_path
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_missing_library_fails_closed() {
        let err = AgiKernelValidator::load_from_path("/tmp/nonexistent_agi_kernel.so");
        assert!(matches!(err, Err(AgiBridgeError::LibraryNotFound(_))));
    }

    #[test]
    fn sha256_mismatch_blocks_before_dlopen() {
        let tmp =
            std::env::temp_dir().join(format!("arkhe-agi-sha-test-{}.so", std::process::id()));
        fs::write(&tmp, b"not-even-an-elf-binary").unwrap();
        let wrong_sha = "0".repeat(64);
        let err = AgiKernelValidator::load_from_path_with_sha256(&tmp, &wrong_sha);
        let _ = fs::remove_file(&tmp);
        assert!(matches!(err, Err(AgiBridgeError::ChecksumMismatch { .. })));
    }

    #[test]
    fn invalid_sha256_format_fails_closed() {
        let tmp =
            std::env::temp_dir().join(format!("arkhe-agi-sha-fmt-test-{}.so", std::process::id()));
        fs::write(&tmp, b"dummy").unwrap();
        let err = AgiKernelValidator::load_from_path_with_sha256(&tmp, "not-a-sha256");
        let _ = fs::remove_file(&tmp);
        assert!(matches!(err, Err(AgiBridgeError::InvalidChecksumFormat(_))));
    }

    #[test]
    fn verdict_codes_map_to_discrete_outcomes_and_constitutional_invariants() {
        assert_eq!(
            AgiVerdictCode::Ok.to_verification_outcome(),
            VerificationOutcome::Pass
        );
        assert!(AgiVerdictCode::Ok.mapped_invariants().is_empty());

        assert_eq!(
            AgiVerdictCode::Unknown(99).to_verification_outcome(),
            VerificationOutcome::Inconclusive
        );
        assert!(AgiVerdictCode::Unknown(99)
            .mapped_invariants()
            .contains(&ArkheInvariant::InvArkhe03));

        for raw in 1u8..=17 {
            let code = AgiVerdictCode::from_raw(raw);
            assert_eq!(code.to_verification_outcome(), VerificationOutcome::Fail);
            assert!(
                !code.mapped_invariants().is_empty(),
                "verdict code {code} must map to at least one ArkheInvariant"
            );
        }
    }

    #[test]
    fn verdict_codes_14_through_17_decode_format_fail_and_map_invariants() {
        let cases = [
            (
                14u8,
                AgiVerdictCode::GoalDriftExceeded,
                "ERR_GOAL_DRIFT",
                &[ArkheInvariant::InvArkhe15, ArkheInvariant::InvArkhe17][..],
            ),
            (
                15u8,
                AgiVerdictCode::PreferenceInconsistent,
                "ERR_PREFERENCE_INCONSISTENT",
                &[ArkheInvariant::InvArkhe16, ArkheInvariant::InvArkhe17][..],
            ),
            (
                16u8,
                AgiVerdictCode::MetaGeneralizationGapExceeded,
                "ERR_META_GEN_GAP",
                &[ArkheInvariant::InvArkhe14, ArkheInvariant::InvArkhe17][..],
            ),
            (
                17u8,
                AgiVerdictCode::CausalInterventionMargin,
                "ERR_CAUSAL_MARGIN",
                &[ArkheInvariant::InvArkhe14, ArkheInvariant::InvArkhe17][..],
            ),
        ];

        for (raw, expected, expected_display, expected_invariants) in cases {
            let decoded = AgiVerdictCode::from_raw(raw);
            assert_eq!(decoded, expected);
            assert!(!decoded.is_ok());
            assert_eq!(decoded.to_string(), expected_display);
            assert_eq!(decoded.to_verification_outcome(), VerificationOutcome::Fail);
            assert_eq!(decoded.mapped_invariants(), expected_invariants);
        }
    }

    #[test]
    fn load_default_without_checksum_fails_closed() {
        std::env::remove_var("ARKHE_AGI_KERNEL_SHA256");
        let err = AgiKernelValidator::load_default();
        assert!(matches!(err, Err(AgiBridgeError::ChecksumRequired)));
    }

    #[test]
    fn authority_step_delta_bounds_reject_violations() {
        let bounds = AuthorityStepDeltaBounds::default();
        assert_eq!(
            bounds.check_step(1_000_000, 1_000_000, 900_000, 500_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            bounds.check_step(30_000_000, 1_000_000, 900_000, 500_000),
            AgiVerdictCode::WeightNormExceeded
        );
        assert_eq!(
            bounds.check_step(1_000_000, 1_000_000, 900_000, 10_000),
            AgiVerdictCode::EntropyOutOfBounds
        );
        assert_eq!(
            bounds.check_step(1_000_000, 1_000_000, 2_000_000, 500_000),
            AgiVerdictCode::LossDeltaExceeded
        );
    }

    #[cfg(unix)]
    #[test]
    fn dlopen_fails_closed_when_extended_scalar_symbols_are_missing() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-agi-missing-ext-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let c_path = dir.join("partial_kernel.c");
        let so_path = dir.join(format!("libpartial.{}", shared_lib_ext()));
        fs::write(
            &c_path,
            r#"
#include <stdint.h>
uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) { (void)s;(void)u;(void)c; return 0; }
uint8_t arkhe_agi_validate_transition(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return 0; }
uint8_t arkhe_agi_validate_perturbed_state(uint64_t s,uint64_t u,uint64_t c,uint64_t r) { (void)s;(void)u;(void)c;(void)r; return 0; }
uint8_t arkhe_agi_validate_contracting_step(uint64_t p,uint64_t n) { (void)p;(void)n; return 0; }
uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return 0; }
"#,
        )
        .unwrap();
        let status = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .status()
            .expect("compilador C disponível");
        assert!(
            status.success(),
            "falha ao compilar biblioteca parcial de teste"
        );

        let err = AgiKernelValidator::load_from_path(&so_path)
            .err()
            .expect("deve falhar fechado ao faltar símbolo estendido");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(
                err,
                AgiBridgeError::SymbolNotFound { ref symbol, .. }
                if symbol == "arkhe_agi_validate_goal_drift"
            ),
            "esperado SymbolNotFound para arkhe_agi_validate_goal_drift, obtido: {err:?}"
        );
    }
}
