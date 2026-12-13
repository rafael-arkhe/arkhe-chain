//! Ponte FFI segura para o núcleo computável `AGIKernel` compilado em Lean 4.
//!
//! Isola todas as chamadas FFI (`dlopen`/`dlsym`) em `ffi.rs` para que crates
//! consumidores (`arkhe-agi`, `arkhe-rsi`, `arkhe-kernel`, `arkhe-runtime`)
//! mantenham `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod ffi;

use arkhe_core::{ArkheInvariant, VerificationOutcome};
use ffi::{shared_lib_ext, LoadedAgiKernel};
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
            | Self::LossDeltaExceeded => VerificationOutcome::Fail,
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
            | Self::LossDeltaExceeded => &[ArkheInvariant::InvArkhe14, ArkheInvariant::InvArkhe17],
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
            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),
        }
    }
}

/// Erros de carregamento, verificação de integridade SHA-256, paridade ABI ou quantização da ponte Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    /// Biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}` não encontrada.
    #[error("biblioteca AGIKernel não encontrada em '{0}' (execute `lake build AGIKernel` em `lean-llm-agi/`)")]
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
    /// Constrói métricas quantizadas a partir de valores `f64`.
    pub fn from_floats(safety: f64, utility: f64, capability: f64) -> Result<Self, AgiBridgeError> {
        Ok(Self {
            safety_e6: quantize_e6(safety)?,
            utility_e6: quantize_e6(utility)?,
            capability_e6: quantize_e6(capability)?,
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

    let rel = PathBuf::from("lean-llm-agi/.lake/build/lib").join(&filename);
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for ancestor in manifest_dir.ancestors() {
        let candidate = ancestor.join(&rel);
        if candidate.is_file() {
            return candidate;
        }
    }
    manifest_dir.join("../../..").join(rel)
}

/// Validador seguro respaldado pela biblioteca compartilhada compilada em Lean 4.
pub struct AgiKernelValidator {
    inner: LoadedAgiKernel,
    verified_sha256: String,
}

impl AgiKernelValidator {
    /// Carrega a biblioteca compartilhada no caminho padrão ou em `ARKHE_AGI_KERNEL_LIB`,
    /// exigindo `ARKHE_AGI_KERNEL_SHA256` em modo estritamente fail-closed.
    pub fn load_default() -> Result<Self, AgiBridgeError> {
        Self::load_verified_from_env()
    }

    /// Carrega a biblioteca compartilhada exigindo `ARKHE_AGI_KERNEL_SHA256` (modo produção fail-closed).
    pub fn load_verified_from_env() -> Result<Self, AgiBridgeError> {
        let path = default_library_path();
        let expected = std::env::var("ARKHE_AGI_KERNEL_SHA256")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or(AgiBridgeError::ChecksumRequired)?;
        Self::load_from_path_with_sha256(path, &expected)
    }

    /// Carrega a biblioteca compartilhada a partir de um caminho explícito.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AgiBridgeError> {
        let path = path.as_ref();
        let digest = compute_file_sha256(path)?;
        let inner = LoadedAgiKernel::load_verified(path, None)?;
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
        let path = path.as_ref();
        let digest = verify_file_sha256(path, expected_sha256)?;
        let inner = LoadedAgiKernel::load_verified(path, Some(&digest))?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn quantize_e6_rejects_invalid_floats() {
        assert!(quantize_e6(-0.1).is_err());
        assert!(quantize_e6(f64::NAN).is_err());
        assert!(quantize_e6(f64::INFINITY).is_err());
        assert!(quantize_e6(1e9).is_err());
        assert_eq!(quantize_e6(0.85).unwrap(), 850_000);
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

        for raw in 1u8..=13 {
            let code = AgiVerdictCode::from_raw(raw);
            assert_eq!(code.to_verification_outcome(), VerificationOutcome::Fail);
            assert!(
                !code.mapped_invariants().is_empty(),
                "verdict code {code} must map to at least one ArkheInvariant"
            );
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
}
