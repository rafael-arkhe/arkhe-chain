//! Núcleo canônico Rust dos invariantes espectrais (I157–I160) e entropia
//! construtiva (I167) do Catedral OS v152.
//!
//! Implementa:
//! - Validação de domínio fail-closed (`NaN`, `±∞`, negativos, overflow de soma e `alpha <= 1.0`);
//! - Identidade exata O(n) para anti-flatness `A_alpha` via variância ponderada
//!   `A_alpha = sum_i p_i (p_i^(alpha-1) - mu_q)^2`, algebricamente idêntica a
//!   `sum_{i < j} p_i p_j (p_i^(alpha-1) - p_j^(alpha-1))^2`, sem amostragem truncada;
//! - Níveis diádicos exatos por aritmética de bits (`handover_level` e `log2_ceil`).

use std::collections::BTreeMap;
use std::fmt;

/// Erros de validação de domínio fail-closed para os invariantes v152.
#[derive(Debug, Clone, PartialEq)]
pub enum CatedralV152Error {
    /// O espectro contém valor não-finito (`NaN`, `+inf` ou `-inf`).
    NonFiniteSpectrumValue { index: usize, value: f64 },
    /// O espectro contém valor estritamente negativo.
    NegativeSpectrumValue { index: usize, value: f64 },
    /// A soma acumulada do espectro extrapolou para valor não-finito.
    NonFiniteTotal,
    /// O expoente `alpha` é não-finito ou não satisfaz `alpha > 1.0`.
    InvalidAlpha { alpha: f64 },
}

impl fmt::Display for CatedralV152Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteSpectrumValue { index, value } => write!(
                f,
                "espectro inválido no índice {index}: valor não-finito ({value})"
            ),
            Self::NegativeSpectrumValue { index, value } => write!(
                f,
                "espectro inválido no índice {index}: valor negativo ({value})"
            ),
            Self::NonFiniteTotal => write!(
                f,
                "espectro inválido: soma total não-finita (overflow numérico)"
            ),
            Self::InvalidAlpha { alpha } => write!(
                f,
                "parâmetro alpha inválido ({alpha}): deve ser finito e estritamente maior que 1.0"
            ),
        }
    }
}

impl std::error::Error for CatedralV152Error {}

/// Valida todos os elementos do espectro (finitos e não-negativos) e retorna a soma total.
fn validate_spectrum(spectrum: &[f64]) -> Result<f64, CatedralV152Error> {
    let mut total = 0.0_f64;
    for (index, &value) in spectrum.iter().enumerate() {
        if !value.is_finite() {
            return Err(CatedralV152Error::NonFiniteSpectrumValue { index, value });
        }
        if value < 0.0 {
            return Err(CatedralV152Error::NegativeSpectrumValue { index, value });
        }
        total += value;
    }
    if !total.is_finite() {
        return Err(CatedralV152Error::NonFiniteTotal);
    }
    Ok(total)
}

/// Valida o expoente `alpha` (finito e estritamente maior que 1.0).
fn validate_alpha(alpha: f64) -> Result<(), CatedralV152Error> {
    if !alpha.is_finite() || alpha <= 1.0 {
        return Err(CatedralV152Error::InvalidAlpha { alpha });
    }
    Ok(())
}

/// Handover espectral completo (I157–I160).
#[derive(Debug, Clone, PartialEq)]
pub struct SpectralHandover {
    pub phi_irr: f64,
    pub phi_crit: f64,
    pub anti_flatness: f64,
    pub shells: BTreeMap<usize, Vec<f64>>,
    pub source: String,
}

impl SpectralHandover {
    /// Extrai todos os invariantes espectrais I157–I160 de um espectro validado.
    pub fn extract(spectrum: &[f64], source: impl Into<String>) -> Result<Self, CatedralV152Error> {
        Ok(Self {
            phi_irr: compute_phi_irr(spectrum)?,
            phi_crit: godel_threshold(spectrum.len()),
            anti_flatness: compute_anti_flatness(spectrum, 1.5)?,
            shells: organize_in_shells(spectrum)?,
            source: source.into(),
        })
    }
}

/// I157: coerência irredutível universal, saturada em 1.0.
#[must_use]
pub fn irreducible_coherence(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    (1.5 * (n as f64).ln().log2()).clamp(0.0, 1.0)
}

/// I158: limiar de Gödel normalizado em 1.0.
#[must_use]
pub fn godel_threshold(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    (1.0 / (n as f64).log2()).min(1.0)
}

/// I157: entropia de Rényi-2 do espectro normalizado limitada por `irreducible_coherence(n)`.
pub fn compute_phi_irr(spectrum: &[f64]) -> Result<f64, CatedralV152Error> {
    let total = validate_spectrum(spectrum)?;
    let n = spectrum.len();
    if n <= 2 || total <= 0.0 {
        return Ok(0.0);
    }
    let sum_sq: f64 = spectrum
        .iter()
        .map(|&x| {
            let p = x / total;
            p * p
        })
        .sum();
    if sum_sq <= 0.0 {
        return Ok(0.0);
    }
    let renyi_2 = (-sum_sq.log2()).max(0.0);
    Ok(renyi_2.min(irreducible_coherence(n)))
}

/// I158: verifica se o espectro cruzou o limiar de Gödel.
pub fn is_godel_threshold_reached(spectrum: &[f64]) -> Result<bool, CatedralV152Error> {
    let phi_irr = compute_phi_irr(spectrum)?;
    let n = spectrum.len();
    if n <= 2 {
        return Ok(false);
    }
    Ok(phi_irr >= godel_threshold(n))
}

/// I159: anti-flatness `A_alpha` exata em O(n) sobre o espectro completo normalizado.
///
/// Usa a identidade algébrica exata (para `sum_i p_i = 1` e `q_i = p_i^(alpha - 1)`):
///
/// ```text
/// sum_{i < j} p_i p_j (q_i - q_j)^2 = sum_i p_i (q_i - mu_q)^2,
///   onde mu_q = sum_i p_i q_i
/// ```
///
/// A forma centrada em `mu_q` é O(n) em tempo, O(1) em memória auxiliar e
/// numericamente não-negativa sem cancelamento catastrófico em espectros planos.
pub fn compute_anti_flatness(spectrum: &[f64], alpha: f64) -> Result<f64, CatedralV152Error> {
    validate_alpha(alpha)?;
    let total = validate_spectrum(spectrum)?;
    if spectrum.len() < 2 || total <= 0.0 {
        return Ok(0.0);
    }
    let exponent = alpha - 1.0;

    // Passagem 1: média ponderada mu_q = sum_i p_i * q_i = sum_i p_i^alpha.
    let mut mu_q = 0.0_f64;
    for &x in spectrum {
        if x > 0.0 {
            let p = x / total;
            mu_q += p * p.powf(exponent);
        }
    }

    // Passagem 2: variância ponderada exata A_alpha = sum_i p_i * (q_i - mu_q)^2.
    let mut acc = 0.0_f64;
    for &x in spectrum {
        if x > 0.0 {
            let p = x / total;
            let diff = p.powf(exponent) - mu_q;
            acc += p * diff * diff;
        }
    }

    Ok(acc.max(0.0))
}

/// I160: nível da casca diádica `floor(log2(idx))` do handover 1-based.
#[must_use]
pub fn handover_level(idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    (usize::BITS - 1 - idx.leading_zeros()) as usize
}

/// I160: distribui o espectro em cascas diádicas por nível.
pub fn organize_in_shells(
    spectrum: &[f64],
) -> Result<BTreeMap<usize, Vec<f64>>, CatedralV152Error> {
    validate_spectrum(spectrum)?;
    let mut shells: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    for (idx, &val) in spectrum.iter().enumerate() {
        shells.entry(handover_level(idx + 1)).or_default().push(val);
    }
    Ok(shells)
}

/// Teto inteiro exato de `log2(n)`.
#[must_use]
pub fn log2_ceil(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    (usize::BITS - (n - 1).leading_zeros()) as usize
}

/// I167 (componente espectral): `S~ = -sum p log2 p + log2 N`.
pub fn spectral_entropy(spectrum: &[f64], n_total: usize) -> Result<f64, CatedralV152Error> {
    let total = validate_spectrum(spectrum)?;
    if total <= 0.0 {
        return Ok(0.0);
    }
    let shannon: f64 = spectrum
        .iter()
        .filter(|&&x| x > 0.0)
        .map(|&x| {
            let p = x / total;
            -p * p.log2()
        })
        .sum();
    let log_n = if n_total > 0 {
        (n_total as f64).log2()
    } else {
        0.0
    };
    Ok(shannon + log_n)
}

/// I167: entropia construtiva `V~ = S~ + A_alpha - Phi_crit - ceil(log2 n_handovers)`.
pub fn constructive_entropy(
    spectrum: &[f64],
    n_total: usize,
    n_handovers: usize,
    alpha: f64,
) -> Result<f64, CatedralV152Error> {
    let s_tilde = spectral_entropy(spectrum, n_total)?;
    let a = compute_anti_flatness(spectrum, alpha)?;
    let phi_crit = godel_threshold(n_total);
    let cost = log2_ceil(n_handovers) as f64;
    Ok(s_tilde + a - phi_crit - cost)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_anti_flatness_quadratic(spectrum: &[f64], alpha: f64) -> f64 {
        let total: f64 = spectrum.iter().sum();
        let p: Vec<f64> = spectrum.iter().map(|&x| x / total).collect();
        let q: Vec<f64> = p
            .iter()
            .map(|&pi| if pi > 0.0 { pi.powf(alpha - 1.0) } else { 0.0 })
            .collect();
        let mut acc = 0.0;
        for i in 0..p.len() {
            for j in (i + 1)..p.len() {
                let d = q[i] - q[j];
                acc += p[i] * p[j] * d * d;
            }
        }
        acc
    }

    #[test]
    fn anti_flatness_exact_o_n_matches_quadratic_small_and_large() {
        let small = vec![0.1, 0.2, 0.3, 0.4, 0.0];
        let large: Vec<f64> = (0..256)
            .map(|i| {
                if i < 100 {
                    1.0 / (i as f64 + 1.0)
                } else {
                    10.0 / (i as f64 - 98.0)
                }
            })
            .collect();

        for &alpha in &[1.25, 1.5, 2.0, 3.0] {
            let got_small = compute_anti_flatness(&small, alpha).unwrap();
            let ref_small = reference_anti_flatness_quadratic(&small, alpha);
            assert!(
                (got_small - ref_small).abs() < 1e-12,
                "alpha={alpha}: got={got_small}, ref={ref_small}"
            );

            let got_large = compute_anti_flatness(&large, alpha).unwrap();
            let ref_large = reference_anti_flatness_quadratic(&large, alpha);
            assert!(
                (got_large - ref_large).abs() < 1e-12,
                "alpha={alpha}: got={got_large}, ref={ref_large}"
            );
        }
    }

    #[test]
    fn anti_flatness_flat_spectrum_is_zero() {
        let flat = vec![0.25; 4];
        assert!(compute_anti_flatness(&flat, 1.5).unwrap().abs() < 1e-15);
        let flat_with_zeros = vec![0.5, 0.5, 0.0, 0.0];
        assert!(compute_anti_flatness(&flat_with_zeros, 1.5).unwrap().abs() < 1e-15);
    }

    #[test]
    fn domain_validation_rejects_invalid_inputs() {
        assert_eq!(
            compute_anti_flatness(&[-0.1, 0.5, 0.6], 1.5),
            Err(CatedralV152Error::NegativeSpectrumValue {
                index: 0,
                value: -0.1
            })
        );
        assert!(matches!(
            compute_anti_flatness(&[0.5, f64::NAN], 1.5),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));
        assert!(matches!(
            compute_anti_flatness(&[0.5, f64::INFINITY], 1.5),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));
        assert_eq!(
            compute_anti_flatness(&[1e308, 1e308], 1.5),
            Err(CatedralV152Error::NonFiniteTotal)
        );
        for &bad_alpha in &[1.0, 0.5, 0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(matches!(
                compute_anti_flatness(&[0.2, 0.8], bad_alpha),
                Err(CatedralV152Error::InvalidAlpha { .. })
            ));
        }
    }

    #[test]
    fn bit_exact_diadic_levels_and_log2_ceil() {
        assert_eq!(handover_level(0), 0);
        assert_eq!(handover_level(1), 0);
        assert_eq!(handover_level(2), 1);
        assert_eq!(handover_level(3), 1);
        assert_eq!(handover_level(4), 2);
        assert_eq!(handover_level(8), 3);

        assert_eq!(log2_ceil(0), 0);
        assert_eq!(log2_ceil(1), 0);
        assert_eq!(log2_ceil(2), 1);
        assert_eq!(log2_ceil(3), 2);
        assert_eq!(log2_ceil(4), 2);
        assert_eq!(log2_ceil(5), 3);
        assert_eq!(log2_ceil(8), 3);
        assert_eq!(log2_ceil(9), 4);
    }

    #[test]
    fn spectral_and_constructive_entropy_invariants() {
        let s = spectral_entropy(&[0.25, 0.25, 0.25, 0.25], 16).unwrap();
        assert!((s - 6.0).abs() < 1e-12);
        let c = constructive_entropy(&[0.3, 0.3, 0.4], 8, 4, 1.5).unwrap();
        assert!(c.is_finite() && c > 0.0);
        let h = SpectralHandover::extract(&[0.4, 0.4, 0.2], "TCameraS3").unwrap();
        assert_eq!(h.source, "TCameraS3");
        assert!(h.phi_irr > 0.0 && h.phi_crit > 0.0);
        assert_eq!(h.shells.len(), 2);
    }
}
