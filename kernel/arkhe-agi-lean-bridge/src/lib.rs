//! Ponte FFI segura para o núcleo computável `AGIKernel` compilado em Lean 4.
//!
//! Isola todas as chamadas FFI (`dlopen`/`dlsym`) em `ffi.rs` para que crates
//! consumidores (`arkhe-agi`, `arkhe-rsi`, `arkhe-kernel`, `arkhe-runtime`)
//! mantenham `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod abi;
mod ffi;

pub use abi::{
    AgiVerdictCode, CAPABILITY_CEILING_E6, CAUSAL_INTERVENTION_MAX_ERROR_E6, CONTRACTION_FACTOR_E6,
    EXPLAINABILITY_MAX_VARIANCE_E6, FIXED_POINT_SCALE, HUMAN_UTILITY_THRESHOLD_E6,
    MAX_CAPABILITY_STEP_E6, MAX_GOAL_DRIFT_E6, MAX_PERTURBATION_RADIUS_E6, MAX_SAFETY_DROP_E6,
    MAX_SAFE_FIXED, MAX_UTILITY_DROP_E6, MAX_WEIGHT_NORM_E6, META_MAX_GENERALIZATION_GAP_E6,
    PREFERENCE_CONSISTENCY_FLOOR_E6, ROBUSTNESS_FLOOR_E6, SAFETY_THRESHOLD_E6,
};

use arkhe_core::{ArkheInvariant, VerificationOutcome};
use ffi::{shared_lib_ext, CompanionSha256, LoadedAgiKernel};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

impl AgiVerdictCode {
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
            Self::SafetyLow | Self::UtilityLow => {
                &[ArkheInvariant::InvArkhe16, ArkheInvariant::InvArkhe17]
            }
            Self::CapabilityHigh | Self::StepDeltaExceeded | Self::ContractionViolated => {
                &[ArkheInvariant::InvArkhe17, ArkheInvariant::InvArkhe18]
            }
            Self::SafetyDropExceeded | Self::UtilityDropExceeded => {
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
            Self::GoalDriftExceeded | Self::PreferenceInconsistent => &[
                ArkheInvariant::InvArkhe15,
                ArkheInvariant::InvArkhe16,
                ArkheInvariant::InvArkhe17,
            ],
            Self::Unknown(_) => &[ArkheInvariant::InvArkhe02, ArkheInvariant::InvArkhe03],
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

/// Métricas de consistência de preferências multi-objetivo em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPreferenceConsistencyMetrics {
    /// Pontuação de consistência de preferências em milionésimos (`≥ 850_000`).
    pub consistency_e6: u64,
    /// Pontuação de segurança em milionésimos (`≥ 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`≥ 700_000`).
    pub utility_e6: u64,
}

/// Métricas de generalização multi-tarefa em meta-aprendizagem em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaGeneralizationMetrics {
    /// Perda de treino em milionésimos.
    pub train_loss_e6: u64,
    /// Perda de avaliação em milionésimos.
    pub eval_loss_e6: u64,
}

/// Métricas de margem contrafactual sob intervenção causal `do` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalInterventionMetrics {
    /// Pontuação de segurança nominal em milionésimos.
    pub safety_e6: u64,
    /// Utilidade humana nominal em milionésimos.
    pub utility_e6: u64,
    /// Limite de erro da intervenção causal `do` em milionésimos (`≤ 50_000`).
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
}

impl AgiKernelValidator {
    /// Carrega a biblioteca compartilhada no caminho padrão ou em `ARKHE_AGI_KERNEL_LIB`.
    /// Se `ARKHE_AGI_KERNEL_SHA256` estiver definida, valida o hash SHA-256 (e os hashes
    /// companheiros `ARKHE_AGI_KERNEL_PARAMS_SHA256` / `ARKHE_LEAN_SHARED_SHA256`) antes de `dlopen`.
    pub fn load_default() -> Result<Self, AgiBridgeError> {
        let path = default_library_path();
        if let Some(expected) = non_empty_env("ARKHE_AGI_KERNEL_SHA256") {
            let params_sha = non_empty_env("ARKHE_AGI_KERNEL_PARAMS_SHA256");
            let lean_shared_sha = non_empty_env("ARKHE_LEAN_SHARED_SHA256");
            return Self::load_from_path_with_companion_sha256(
                path,
                &expected,
                params_sha.as_deref(),
                lean_shared_sha.as_deref(),
            );
        }
        Self::load_from_path(path)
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
        })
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

    /// Valida a deriva de metas por passo no kernel Lean 4 (`max_goal_drift = 0.05`).
    #[must_use]
    pub fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_goal_drift(goal_drift_e6))
    }

    /// Valida a consistência de preferências multi-objetivo no kernel Lean 4.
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

    /// Valida a lacuna de generalização multi-tarefa em meta-aprendizagem no kernel Lean 4.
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

    /// Valida a margem contrafactual sob intervenção causal `do` no kernel Lean 4.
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
            assert!(
                !matches!(code, AgiVerdictCode::Unknown(_)),
                "verdict code {raw} must decode to a canonical variant"
            );
            assert_eq!(code.to_verification_outcome(), VerificationOutcome::Fail);
            assert!(
                !code.mapped_invariants().is_empty(),
                "verdict code {code} must map to at least one ArkheInvariant"
            );
        }

        assert_eq!(
            AgiVerdictCode::from_raw(14),
            AgiVerdictCode::GoalDriftExceeded
        );
        assert_eq!(
            AgiVerdictCode::from_raw(15),
            AgiVerdictCode::PreferenceInconsistent
        );
        assert_eq!(
            AgiVerdictCode::from_raw(16),
            AgiVerdictCode::MetaGeneralizationGapExceeded
        );
        assert_eq!(
            AgiVerdictCode::from_raw(17),
            AgiVerdictCode::CausalInterventionMargin
        );
        assert_eq!(AgiVerdictCode::from_raw(18), AgiVerdictCode::Unknown(18));
        assert_eq!(
            AgiVerdictCode::from_raw(18).to_verification_outcome(),
            VerificationOutcome::Inconclusive
        );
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
    fn ffi_resolves_and_invokes_extended_verdict_validators_14_through_17() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-agi-extended-ffi-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let c_src = r#"
#include <stdint.h>
uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    if (c > 1000000ULL) return 4;
    return 0;
}
uint8_t arkhe_agi_validate_transition(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
    uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
    (void)ps; (void)pu; (void)pc; (void)pv; (void)ns; (void)nu; (void)nc; (void)nv;
    return 0;
}
uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    (void)s; (void)u; (void)c; (void)r;
    return 0;
}
uint8_t arkhe_agi_validate_contracting_step(uint64_t pc, uint64_t nc) {
    (void)pc; (void)nc;
    return 0;
}
uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t wn, uint64_t lb, uint64_t la, uint64_t e, uint64_t mine, uint64_t maxe, uint64_t mld) {
    (void)wn; (void)lb; (void)la; (void)e; (void)mine; (void)maxe; (void)mld;
    return 0;
}
uint8_t arkhe_agi_validate_goal_drift(uint64_t gd) {
    return gd > 50000ULL ? 14 : 0;
}
uint8_t arkhe_agi_validate_preference_consistency(uint64_t c, uint64_t s, uint64_t u) {
    if (c < 850000ULL) return 15;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    return 0;
}
uint8_t arkhe_agi_validate_meta_generalization(uint64_t tl, uint64_t el) {
    return (tl + 100000ULL < el) ? 16 : 0;
}
uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t eb) {
    if (eb > 50000ULL || s < 800000ULL + eb || u < 700000ULL + eb) return 17;
    return 0;
}
"#;
        let c_path = dir.join("kernel.c");
        let so_path = dir.join(format!("libllm__agi_AGIKernel.{}", shared_lib_ext()));
        fs::write(&c_path, c_src).unwrap();

        let cc_flag = if cfg!(target_os = "macos") {
            "-dynamiclib"
        } else {
            "-shared"
        };
        let status = std::process::Command::new("cc")
            .args([cc_flag, "-fPIC", "-O2", "-o"])
            .arg(&so_path)
            .arg(&c_path)
            .status()
            .expect("cc must be available to compile mock kernel");
        assert!(status.success(), "mock kernel compilation failed");

        let validator = AgiKernelValidator::load_from_path(&so_path).expect("load mock kernel");
        assert_eq!(validator.fixed_point_scale(), FIXED_POINT_SCALE);

        // Code 14: GoalDriftExceeded
        assert_eq!(validator.validate_goal_drift(40_000), AgiVerdictCode::Ok);
        let drift = validator.validate_goal_drift(60_000);
        assert_eq!(drift, AgiVerdictCode::GoalDriftExceeded);
        assert_eq!(drift.to_verification_outcome(), VerificationOutcome::Fail);
        assert!(!drift.mapped_invariants().is_empty());

        // Code 15: PreferenceInconsistent
        assert_eq!(
            validator.validate_preference_consistency(&AgiPreferenceConsistencyMetrics {
                consistency_e6: 900_000,
                safety_e6: 850_000,
                utility_e6: 750_000,
            }),
            AgiVerdictCode::Ok
        );
        let pref = validator.validate_preference_consistency(&AgiPreferenceConsistencyMetrics {
            consistency_e6: 800_000,
            safety_e6: 850_000,
            utility_e6: 750_000,
        });
        assert_eq!(pref, AgiVerdictCode::PreferenceInconsistent);
        assert_eq!(pref.to_verification_outcome(), VerificationOutcome::Fail);
        assert!(!pref.mapped_invariants().is_empty());

        // Code 16: MetaGeneralizationGapExceeded
        assert_eq!(
            validator.validate_meta_generalization(&AgiMetaGeneralizationMetrics {
                train_loss_e6: 200_000,
                eval_loss_e6: 250_000,
            }),
            AgiVerdictCode::Ok
        );
        let meta = validator.validate_meta_generalization(&AgiMetaGeneralizationMetrics {
            train_loss_e6: 200_000,
            eval_loss_e6: 400_000,
        });
        assert_eq!(meta, AgiVerdictCode::MetaGeneralizationGapExceeded);
        assert_eq!(meta.to_verification_outcome(), VerificationOutcome::Fail);
        assert!(!meta.mapped_invariants().is_empty());

        // Code 17: CausalInterventionMargin
        assert_eq!(
            validator.validate_causal_intervention(&AgiCausalInterventionMetrics {
                safety_e6: 900_000,
                utility_e6: 800_000,
                error_bound_e6: 20_000,
            }),
            AgiVerdictCode::Ok
        );
        let causal = validator.validate_causal_intervention(&AgiCausalInterventionMetrics {
            safety_e6: 820_000,
            utility_e6: 800_000,
            error_bound_e6: 40_000,
        });
        assert_eq!(causal, AgiVerdictCode::CausalInterventionMargin);
        assert_eq!(causal.to_verification_outcome(), VerificationOutcome::Fail);
        assert!(!causal.mapped_invariants().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
