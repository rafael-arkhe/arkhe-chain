//! Contrato de acoplamento ablatável GWT ↔ HOT (protocolo ACAL — PR 1/PR 2).
//!
//! Define o trait [`BroadcastToMetacognition`] como ponto explícito de acoplamento
//! entre a propagação global de eventos (Global Workspace Theory — GWT) e o
//! monitoramento metacognitivo de ordem superior (Higher-Order Thought — HOT),
//! além do contrato [`NoiseThresholdCalibrator`] para derivação empírica
//! multi-seed do baseline de ruído.
//!
//! # Disciplina epistemológica (τ)
//! - [`NOISE_THRESHOLD`] é classificado como **DERIVADO** a partir do modelo
//!   determinístico / simulação em memória do runtime cognitivo (`n = 32` seeds
//!   determinísticas comparando regime acoplado GWT+HOT vs. regime lesionado
//!   `lesion_metacognition()` sob perturbação controlada); **não** é
//!   **CONFIRMADO** em runtime neural/motor ou hardware real.
//! - Este módulo define apenas o contrato de interface, tipos de estado e
//!   estatística em memória, sem conceder autoridade de execução ou assinatura
//!   fora do `ContainmentGate`.

use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Número mínimo obrigatório de seeds determinísticas para derivação do
/// baseline empírico de [`NOISE_THRESHOLD`].
pub const MIN_BASELINE_SEEDS: usize = 20;

/// Número canônico de seeds determinísticas utilizado na derivação do baseline
/// empírico de [`NOISE_THRESHOLD`] (`n = 32 >= 20`).
pub const CANONICAL_BASELINE_SEEDS: usize = 32;

/// Classificação epistemológica (disciplina τ) associada a métricas, limiares
/// e rastros de telemetria ACAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TauEpistemicStatus {
    /// Valor provisório não derivado empiricamente (`HIPÓTESE`).
    Hipotese,
    /// Valor derivado empiricamente a partir do modelo determinístico /
    /// simulação em memória do runtime cognitivo (`DERIVADO`, não `CONFIRMADO`
    /// em runtime neural/motor ou hardware real).
    DerivadoSimulacaoEmMemoria,
    /// Valor verificado empiricamente via protocolo multi-seed (`n >= 20`,
    /// Welch `p < 0.05`) sobre sinais de telemetria vivos do runtime (`CONFIRMADO`).
    ConfirmadoRuntimeVerificado,
    /// Medição bruta observada em execução sem validação estatística multi-seed (`REPORTADO`).
    Reportado,
    /// Evidência ou medição ausente (`NÃO ENCONTRADO`).
    NaoEncontrado,
    /// Regime operacional fora do envelope calibrado (OOD / regime-shift):
    /// rebaixamento fail-closed que bloqueia promoção silenciosa (`HOLD`).
    Hold,
}

impl TauEpistemicStatus {
    /// Rótulo canônico da disciplina epistemológica τ.
    pub const fn as_tau_label(self) -> &'static str {
        match self {
            Self::Hipotese => "HIPÓTESE",
            Self::DerivadoSimulacaoEmMemoria => "DERIVADO",
            Self::ConfirmadoRuntimeVerificado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
            Self::Hold => "HOLD",
        }
    }

    /// Verifica se uma string corresponde a um rótulo τ válido.
    pub fn is_valid_tau_label(label: &str) -> bool {
        matches!(
            label,
            "CONFIRMADO" | "REPORTADO" | "DERIVADO" | "HIPÓTESE" | "NÃO ENCONTRADO" | "HOLD"
        )
    }
}

/// Configuração determinística do protocolo multi-seed de calibração do
/// baseline de ruído (regime acoplado GWT+HOT vs. lesionado `lesion_metacognition()`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineCalibrationConfig {
    /// Quantidade de seeds determinísticas (`>= MIN_BASELINE_SEEDS`).
    pub seed_count: usize,
    /// Seed inicial usada para gerar a sequência determinística de seeds.
    pub initial_seed: u64,
    /// Nível de ruído nominal central da perturbação controlada (`> 0.0`).
    pub nominal_noise: f64,
    /// Semilargura da perturbação controlada simétrica em torno de
    /// `nominal_noise` (`0.0 < perturbation_half_width < nominal_noise`).
    pub perturbation_half_width: f64,
    /// Saliência base em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Critérios de falsificação pré-registrados aplicados em modo fail-closed.
    pub criteria: FalsificationCriteria,
}

impl BaselineCalibrationConfig {
    /// Configuração canônica reproduzível (`n = 32` seeds, perturbação
    /// controlada em `[0.08, 0.12]` centrada em `0.10`, `α = 0.05`).
    pub fn canonical() -> Self {
        Self {
            seed_count: CANONICAL_BASELINE_SEEDS,
            initial_seed: 1,
            nominal_noise: 0.10,
            perturbation_half_width: 0.02,
            salience_bps: 8_500,
            criteria: FalsificationCriteria::default(),
        }
    }

    /// Valida os parâmetros da configuração em modo fail-closed.
    pub fn validate(&self) -> Result<(), BaselineCalibrationError> {
        let required = self.criteria.min_seeds.max(MIN_BASELINE_SEEDS);
        if self.seed_count < required {
            return Err(BaselineCalibrationError::InsufficientSeeds {
                observed: self.seed_count,
                required,
            });
        }
        if !self.nominal_noise.is_finite() || self.nominal_noise <= 0.0 {
            return Err(BaselineCalibrationError::InvalidConfig(
                "nominal_noise deve ser finito e > 0.0".into(),
            ));
        }
        if !self.perturbation_half_width.is_finite()
            || self.perturbation_half_width <= 0.0
            || self.perturbation_half_width >= self.nominal_noise
        {
            return Err(BaselineCalibrationError::InvalidConfig(
                "perturbation_half_width deve ser finito e satisfazer 0.0 < half_width < nominal_noise"
                    .into(),
            ));
        }
        if self.salience_bps > 10_000 {
            return Err(BaselineCalibrationError::InvalidConfig(
                "salience_bps deve estar em 0..=10_000".into(),
            ));
        }
        if !self.criteria.max_p_value.is_finite()
            || self.criteria.max_p_value <= 0.0
            || self.criteria.max_p_value >= 1.0
        {
            return Err(BaselineCalibrationError::InvalidConfig(
                "criteria.max_p_value deve estar no intervalo aberto (0.0, 1.0)".into(),
            ));
        }
        Ok(())
    }

    /// Gera de forma determinística `(seed, perturbed_noise, salience_bps)` para
    /// o índice `seed_index` via SplitMix64 (sem dependências externas).
    pub fn deterministic_perturbation(&self, seed_index: usize) -> (u64, f64, u16) {
        let seed = self.initial_seed.wrapping_add(seed_index as u64);
        let mixed = splitmix64(seed);
        // Mapeia 53 bits superiores para u em [0.0, 1.0)
        let u = ((mixed >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
        let delta = (2.0 * u - 1.0) * self.perturbation_half_width;
        let perturbed_noise = (self.nominal_noise + delta).max(f64::EPSILON);

        let mixed_sal = splitmix64(seed ^ 0xA5A5_5A5A_5A5A_5A5A);
        let sal_offset = (mixed_sal % 1_001) as i32 - 500;
        let salience_bps = (i32::from(self.salience_bps) + sal_offset).clamp(0, 10_000) as u16;

        (seed, perturbed_noise, salience_bps)
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Valor crítico conservador `t_{0.975, df}` para IC 95% bilateral (`df >= 19`).
fn t_critical_95_conservative(df: usize) -> f64 {
    match df {
        0..=19 => 2.0930,
        20..=24 => 2.0860,
        25..=29 => 2.0595,
        30..=39 => 2.0423,
        40..=59 => 2.0211,
        60..=119 => 2.0003,
        _ => 1.9800,
    }
}

/// Cota superior conservadora para o p-valor bilateral do teste `t` de Welch
/// válida para todo `welch_df >= 19` (baseada nos quantis exatos de `t_19`).
fn conservative_two_tailed_p_upper_bound(abs_t: f64, welch_df: f64) -> f64 {
    if !abs_t.is_finite() || !welch_df.is_finite() || welch_df < 19.0 {
        return 1.0;
    }
    if abs_t >= 6.0 {
        1e-5
    } else if abs_t >= 3.8834 {
        0.001
    } else if abs_t >= 2.8609 {
        0.01
    } else if abs_t >= 2.0930 {
        0.05 - 1e-6
    } else {
        1.0
    }
}

fn compute_regime_stats(
    samples: &[f64],
    label: &str,
) -> Result<RegimeNoiseStats, BaselineCalibrationError> {
    if samples.len() < 2 {
        return Err(BaselineCalibrationError::InvalidConfig(format!(
            "amostras insuficientes para o regime '{label}'"
        )));
    }
    let mut sum = 0.0_f64;
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    for &v in samples {
        if !v.is_finite() || v < 0.0 {
            return Err(BaselineCalibrationError::FalsificationTriggered(format!(
                "amostra não finita ou negativa detectada no regime '{label}'"
            )));
        }
        sum += v;
        if v < min {
            min = v;
        }
        if v > max {
            max = v;
        }
    }
    let n = samples.len() as f64;
    let mean = sum / n;
    let var = samples
        .iter()
        .map(|&v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    let std_dev = var.sqrt();
    let se = std_dev / n.sqrt();
    let t_crit = t_critical_95_conservative(samples.len() - 1);
    let half_ci = t_crit * se;

    Ok(RegimeNoiseStats {
        sample_count: samples.len(),
        mean,
        std_dev,
        ci95_low: (mean - half_ci).max(0.0),
        ci95_high: mean + half_ci,
        min,
        max,
    })
}

impl NoiseThresholdBaselineReport {
    /// Deriva e valida em modo fail-closed o relatório estatístico de
    /// [`NOISE_THRESHOLD`] a partir de amostras pareadas dos regimes acoplado e
    /// lesionado coletadas sob perturbação controlada.
    pub fn from_paired_samples(
        coupled_samples: &[f64],
        lesioned_samples: &[f64],
        criteria: &FalsificationCriteria,
    ) -> Result<Self, BaselineCalibrationError> {
        let required = criteria.min_seeds.max(MIN_BASELINE_SEEDS);
        if coupled_samples.len() != lesioned_samples.len() {
            return Err(BaselineCalibrationError::InvalidConfig(
                "amostras pareadas dos regimes acoplado e lesionado devem ter o mesmo tamanho"
                    .into(),
            ));
        }
        if coupled_samples.len() < required {
            return Err(BaselineCalibrationError::InsufficientSeeds {
                observed: coupled_samples.len(),
                required,
            });
        }
        if !criteria.max_p_value.is_finite()
            || criteria.max_p_value <= 0.0
            || criteria.max_p_value >= 1.0
        {
            return Err(BaselineCalibrationError::InvalidConfig(
                "criteria.max_p_value deve estar em (0.0, 1.0)".into(),
            ));
        }

        let coupled = compute_regime_stats(coupled_samples, "acoplado")?;
        let lesioned = compute_regime_stats(lesioned_samples, "lesionado")?;

        let n_c = coupled.sample_count as f64;
        let n_l = lesioned.sample_count as f64;
        let var_c_over_n = (coupled.std_dev * coupled.std_dev) / n_c;
        let var_l_over_n = (lesioned.std_dev * lesioned.std_dev) / n_l;
        let se_diff = (var_c_over_n + var_l_over_n).sqrt();

        if !se_diff.is_finite() || se_diff <= 0.0 {
            return Err(BaselineCalibrationError::FalsificationTriggered(
                "variância degenerada entre os regimes impede teste t de Welch".into(),
            ));
        }

        let welch_t_statistic = (lesioned.mean - coupled.mean) / se_diff;
        let df_num = (var_c_over_n + var_l_over_n).powi(2);
        let df_den = (var_c_over_n.powi(2) / (n_c - 1.0)) + (var_l_over_n.powi(2) / (n_l - 1.0));
        let welch_df = if df_den > 0.0 {
            df_num / df_den
        } else {
            (n_c - 1.0).min(n_l - 1.0)
        };
        let p_value_upper_bound = if welch_t_statistic > 0.0 {
            conservative_two_tailed_p_upper_bound(welch_t_statistic, welch_df)
        } else {
            1.0
        };

        let non_overlapping_margin = lesioned.min - coupled.max;
        let derived_threshold = (coupled.mean + lesioned.mean) * 0.5;

        // Avaliação fail-closed dos critérios de falsificação pré-registrados.
        if !lesioned.mean.is_finite() || !coupled.mean.is_finite() || lesioned.mean <= coupled.mean
        {
            return Err(BaselineCalibrationError::FalsificationTriggered(format!(
                "regime lesionado (média={:.6}) não amplificou ruído acima do regime acoplado (média={:.6})",
                lesioned.mean, coupled.mean
            )));
        }
        if !p_value_upper_bound.is_finite() || p_value_upper_bound >= criteria.max_p_value {
            return Err(BaselineCalibrationError::FalsificationTriggered(format!(
                "separação estatística insuficiente: p_upper={p_value_upper_bound:.6} >= alpha={:.6} (t={welch_t_statistic:.4}, df={welch_df:.2})",
                criteria.max_p_value
            )));
        }
        if criteria.require_non_overlapping_margin
            && !(non_overlapping_margin > 0.0
                && coupled.max < derived_threshold
                && derived_threshold < lesioned.min)
        {
            return Err(BaselineCalibrationError::FalsificationTriggered(format!(
                "margem não-sobreposta violada: coupled.max={:.6}, derived_threshold={:.6}, lesioned.min={:.6}",
                coupled.max, derived_threshold, lesioned.min
            )));
        }
        if !derived_threshold.is_finite() || derived_threshold <= 0.0 {
            return Err(BaselineCalibrationError::FalsificationTriggered(
                "limiar derivado não é finito e positivo".into(),
            ));
        }

        Ok(Self {
            seed_count: coupled_samples.len(),
            coupled,
            lesioned,
            welch_t_statistic,
            welch_df,
            p_value_upper_bound,
            non_overlapping_margin,
            derived_threshold,
            criteria: criteria.clone(),
            falsification_passed: true,
            derivation_rule:
                "ponto_medio_das_medias_empiricas: (coupled.mean + lesioned.mean) / 2.0".into(),
            tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        })
    }

    /// Deriva e valida em modo fail-closed o relatório estatístico a partir de
    /// amostras pareadas coletadas sobre entradas vivas de telemetria do runtime.
    ///
    /// Só promove `tau_status` para [`TauEpistemicStatus::ConfirmadoRuntimeVerificado`]
    /// após satisfazer todos os critérios pré-registrados (`n >= 20`, Welch `p < 0.05`
    /// e margem não-sobreposta).
    pub fn from_live_paired_samples(
        coupled_samples: &[f64],
        lesioned_samples: &[f64],
        criteria: &FalsificationCriteria,
    ) -> Result<Self, BaselineCalibrationError> {
        let mut report = Self::from_paired_samples(coupled_samples, lesioned_samples, criteria)?;
        report.derivation_rule =
            "runtime_live_multi_seed_midpoint: (coupled.mean + lesioned.mean) / 2.0".into();
        report.tau_status = TauEpistemicStatus::ConfirmadoRuntimeVerificado;
        Ok(report)
    }
}

impl Default for BaselineCalibrationConfig {
    fn default() -> Self {
        Self::canonical()
    }
}

/// Critérios de falsificação pré-registrados para validar a derivação empírica
/// de [`NOISE_THRESHOLD`] em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FalsificationCriteria {
    /// Número mínimo de seeds independentes exigido (`>= MIN_BASELINE_SEEDS`).
    pub min_seeds: usize,
    /// Limite superior de p-valor para separação estatística significativa
    /// entre os regimes acoplado e lesionado (padrão: `0.05`).
    pub max_p_value: f64,
    /// Exige margem estritamente positiva sem sobreposição entre os regimes
    /// (`coupled.max < derived_threshold < lesioned.min`).
    pub require_non_overlapping_margin: bool,
}

impl Default for FalsificationCriteria {
    fn default() -> Self {
        Self {
            min_seeds: MIN_BASELINE_SEEDS,
            max_p_value: 0.05,
            require_non_overlapping_margin: true,
        }
    }
}

/// Estatísticas descritivas observadas em um regime (acoplado ou lesionado)
/// ao longo das seeds determinísticas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegimeNoiseStats {
    /// Quantidade de amostras (seeds) avaliadas.
    pub sample_count: usize,
    /// Média amostral do ruído efetivo observado.
    pub mean: f64,
    /// Desvio padrão amostral (correção de Bessel, `n - 1`).
    pub std_dev: f64,
    /// Limite inferior do intervalo de confiança de 95% para a média.
    pub ci95_low: f64,
    /// Limite superior do intervalo de confiança de 95% para a média.
    pub ci95_high: f64,
    /// Menor ruído efetivo observado no regime.
    pub min: f64,
    /// Maior ruído efetivo observado no regime.
    pub max: f64,
}

/// Relatório auditável da derivação empírica multi-seed de [`NOISE_THRESHOLD`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoiseThresholdBaselineReport {
    /// Quantidade de seeds determinísticas executadas.
    pub seed_count: usize,
    /// Distribuição de ruído efetivo no regime acoplado (GWT + HOT ativo).
    pub coupled: RegimeNoiseStats,
    /// Distribuição de ruído efetivo no regime lesionado (`lesion_metacognition()`).
    pub lesioned: RegimeNoiseStats,
    /// Estatística `t` de Welch (`lesioned.mean - coupled.mean`).
    pub welch_t_statistic: f64,
    /// Graus de liberdade de Welch–Satterthwaite.
    pub welch_df: f64,
    /// Cota superior conservadora para o p-valor bilateral do teste `t` de Welch.
    pub p_value_upper_bound: f64,
    /// Margem não-sobreposta entre os regimes (`lesioned.min - coupled.max`).
    pub non_overlapping_margin: f64,
    /// Limiar derivado pela regra `(coupled.mean + lesioned.mean) / 2.0`.
    pub derived_threshold: f64,
    /// Critérios de falsificação pré-registrados aplicados na avaliação.
    pub criteria: FalsificationCriteria,
    /// Indica se todos os critérios pré-registrados foram satisfeitos.
    pub falsification_passed: bool,
    /// Descrição textual da regra de derivação aplicada.
    pub derivation_rule: String,
    /// Classificação τ explícita do resultado (`DERIVADO` em simulação em memória).
    pub tau_status: TauEpistemicStatus,
}

/// Erro fail-closed retornado quando a calibração/derivação de baseline viola
/// parâmetros válidos ou critérios de falsificação pré-registrados.
#[derive(Debug, Clone, PartialEq)]
pub enum BaselineCalibrationError {
    /// Número de seeds abaixo do mínimo obrigatório (`MIN_BASELINE_SEEDS`).
    InsufficientSeeds { observed: usize, required: usize },
    /// Parâmetro de configuração inválido ou não finito.
    InvalidConfig(String),
    /// Critério de falsificação pré-registrado violado.
    FalsificationTriggered(String),
    /// Falha ao aplicar o limiar derivado em modo fail-closed.
    ThresholdApplicationFailed(String),
}

impl fmt::Display for BaselineCalibrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BaselineCalibrationError::InsufficientSeeds { observed, required } => write!(
                f,
                "número insuficiente de seeds para derivação do baseline: observado={observed}, mínimo={required}"
            ),
            BaselineCalibrationError::InvalidConfig(msg) => {
                write!(f, "configuração inválida de calibração do baseline: {msg}")
            }
            BaselineCalibrationError::FalsificationTriggered(msg) => {
                write!(f, "critério de falsificação pré-registrado acionado: {msg}")
            }
            BaselineCalibrationError::ThresholdApplicationFailed(msg) => {
                write!(f, "falha ao aplicar limiar derivado em modo fail-closed: {msg}")
            }
        }
    }
}

impl std::error::Error for BaselineCalibrationError {}

/// Contrato para derivação empírica reproduzível (multi-seed) e aplicação
/// fail-closed do limiar de ruído no acoplamento GWT ↔ HOT.
pub trait NoiseThresholdCalibrator {
    /// Executa o protocolo multi-seed determinístico comparando regime acoplado
    /// e regime lesionado, retornando o relatório estatístico ou falhando em
    /// modo fail-closed caso o critério de falsificação seja acionado.
    fn derive_baseline(
        config: &BaselineCalibrationConfig,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError>;

    /// Deriva o baseline empírico e aplica o limiar resultante nesta instância
    /// em modo fail-closed (sem mutar o limiar em caso de erro).
    fn calibrate_from_baseline(
        &mut self,
        config: &BaselineCalibrationConfig,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError>;
}

/// Limiar de ruído para detecção de amplificação pós-ablação do monitor
/// metacognitivo no acoplamento GWT ↔ HOT.
///
/// # Disciplina epistemológica (τ): **DERIVADO**
/// Derivado empiricamente a partir da simulação determinística em memória do
/// runtime cognitivo (`BaselineCalibrationConfig::canonical()`), **não**
/// confirmado em runtime neural/motor ou hardware real:
/// - **Seeds determinísticas:** `n = 32` (`initial_seed = 1..=32`, mínimo
///   obrigatório `n >= 20`), perturbação controlada em `[0.08, 0.12]` centrada
///   em `0.10`.
/// - **Regime acoplado (GWT + HOT ativo):** média `0.050708`, desvio padrão
///   `0.004961`, IC 95% `[0.048917, 0.052500]`, intervalo `[0.040530, 0.058353]`.
/// - **Regime lesionado (`lesion_metacognition()`):** média `0.304250`, desvio
///   padrão `0.029769`, IC 95% `[0.293503, 0.314998]`, intervalo
///   `[0.243182, 0.350119]`.
/// - **Separação estatística:** teste `t` de Welch `t = 47.5238` (`df = 32.72`,
///   `p < 1e-5 < 0.05`), margem não-sobreposta `0.184829`.
/// - **Regra de derivação:** ponto médio das médias empíricas
///   `(coupled.mean + lesioned.mean) / 2.0 = 0.177479194022`.
/// - **Critério de falsificação pré-registrado (fail-closed):** rejeita a
///   derivação se `n < 20`, `lesioned.mean <= coupled.mean`, `p >= 0.05`, ou se
///   a margem não-sobreposta `coupled.max < derived_threshold < lesioned.min`
///   for violada.
pub const NOISE_THRESHOLD: f64 = 0.177_479_194_022;

/// Evento propagado pelo canal de broadcast (GWT) em direção ao monitor
/// metacognitivo (HOT).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BroadcastEvent {
    /// Identificador criptográfico do conteúdo propagado no workspace global.
    pub broadcast_id: Digest32,
    /// Módulo produtor do broadcast (ex.: `"arkhe-agent"`).
    pub source_module: String,
    /// Saliência declarada do evento em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Nível de ruído de entrada associado ao sinal propagado (`>= 0.0`).
    pub noise_level: f64,
    /// Referências de evidência vinculadas ao evento propagado.
    pub evidence_refs: Vec<Digest32>,
}

/// Marcador de acesso emitido quando um evento de broadcast alcança atenção
/// global e passa pelo ponto de acoplamento GWT ↔ HOT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessMarker {
    /// Identificador do broadcast atendido.
    pub broadcast_id: Digest32,
    /// Indica se o evento foi atendido no canal de broadcast.
    pub attended: bool,
    /// Confiança calibrada emitida pelo monitor metacognitivo (`None` quando o
    /// monitor metacognitivo está lesionado/ablado).
    pub calibrated_confidence_bps: Option<u16>,
    /// Ruído efetivo observado após o ponto de acoplamento.
    pub effective_noise: f64,
    /// Limiar de ruído ativo em runtime no momento da avaliação.
    pub noise_threshold: f64,
    /// Indica se `effective_noise` excedeu `noise_threshold`.
    pub exceeds_noise_threshold: bool,
}

/// Estado observável do acoplamento GWT ↔ HOT retornado por
/// [`BroadcastToMetacognition::attended_status`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttendedStatus {
    /// Indica se o canal de broadcast (GWT) está ativo.
    pub broadcast_active: bool,
    /// Indica se o monitor metacognitivo (HOT) está ativo.
    pub metacognition_active: bool,
    /// Indica se a calibração metacognitiva está ativa sobre os broadcasts.
    pub calibration_active: bool,
    /// Quantidade de eventos de broadcast efetivamente entregues ao monitor.
    pub monitored_events: u64,
    /// Quantidade de marcadores de acesso emitidos.
    pub access_markers_emitted: u64,
    /// Último `broadcast_id` recebido pelo canal ativo.
    pub last_broadcast_id: Option<Digest32>,
    /// Último valor de ruído efetivo registrado.
    pub last_effective_noise: f64,
    /// Limiar de ruído calibrado em runtime (padrão: [`NOISE_THRESHOLD`]).
    pub noise_threshold: f64,
    /// Indica se o ruído efetivo amplificou acima de `noise_threshold`.
    pub noise_amplified: bool,
}

/// Relatório determinístico retornado pelas chamadas de ablação
/// ([`BroadcastToMetacognition::lesion_metacognition`] e
/// [`BroadcastToMetacognition::lesion_broadcast`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[must_use = "ACAL ablation/broadcast results must be verified fail-closed"]
pub struct LesionReport {
    /// `true` se a chamada alterou o estado ativo do subsistema acoplado;
    /// `false` em caso de no-op ou subsistema já lesionado.
    pub applied: bool,
    /// Estado anterior do subsistema antes da chamada de lesão.
    pub previous_active: bool,
    /// Estado atual do subsistema após a chamada de lesão.
    pub active_now: bool,
    /// Ruído efetivo registrado imediatamente após a chamada.
    pub effective_noise_after: f64,
    /// Contagem de eventos monitorados no momento do relatório.
    pub monitored_events: u64,
}

/// Ponto de acoplamento ablatável entre broadcast global (GWT) e monitoramento
/// metacognitivo (HOT) no protocolo ACAL.
///
/// Cada hook é explícito e ablatável por chamada para permitir testes
/// diferenciais entre o sistema acoplado, ablação do monitor metacognitivo,
/// ablação do canal de broadcast e implementações no-op/desacopladas.
pub trait BroadcastToMetacognition {
    /// Propaga um [`BroadcastEvent`] do workspace global para o monitor
    /// metacognitivo. Retorna `None` quando o canal de broadcast está lesionado.
    fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker>;

    /// Retorna o estado atual de atenção global, monitoramento e ruído do
    /// acoplamento GWT ↔ HOT.
    fn attended_status(&self) -> AttendedStatus;

    /// Abla (lesiona) o monitor metacognitivo (HOT), interrompendo a calibração
    /// e a atenuação de ruído sobre broadcasts subsequentes.
    fn lesion_metacognition(&mut self) -> LesionReport;

    /// Abla (lesiona) o canal de broadcast (GWT), impedindo que novos eventos
    /// cheguem ao monitor metacognitivo.
    fn lesion_broadcast(&mut self) -> LesionReport;
}

/// Sinal vivo de telemetria encaminhado pelo runtime Rust (`arkhe-runtime`)
/// para o adaptador de monitoramento GWT ↔ HOT, sem multiplicadores sintéticos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveTelemetrySignal {
    /// Identificador criptográfico da proposta ou evento avaliado.
    pub signal_id: Digest32,
    /// Módulo produtor do sinal vivo (ex.: `"arkhe-runtime/cognition_bridge"`).
    pub source_module: String,
    /// Saliência derivada da proposta/telemetria em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Erro de predição reportado pela proposta cognitiva (`>= 0.0`).
    pub prediction_error: f64,
    /// Saturação reportada pela proposta cognitiva (`0.0..=1.0` nominal).
    pub saturation: f64,
    /// Uso de CPU observado na telemetria viva (`0.0..=100.0`).
    pub cpu_usage: f64,
    /// Latência de rede observada na telemetria viva em milissegundos (`>= 0.0`).
    pub network_latency: f64,
    /// Uso de memória observado na telemetria viva (`0.0..=100.0`).
    pub memory_usage: f64,
    /// Conexões ativas observadas na telemetria viva (`>= 0.0`).
    pub active_connections: f64,
    /// Referências de evidência vinculadas ao sinal vivo.
    pub evidence_refs: Vec<Digest32>,
}

/// Rastro estritamente observacional emitido pelo adaptador vivo GWT ↔ HOT.
///
/// Não carrega autoridade de execução ou assinatura fora do `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveBroadcastTelemetryTrace {
    /// Marcador de acesso emitido pelo acoplamento GWT ↔ HOT (`None` se broadcast lesionado).
    pub access_marker: Option<AccessMarker>,
    /// Estado observável do canal GWT ↔ HOT imediatamente após a ingestão.
    pub attended_status: AttendedStatus,
    /// Nível de ruído derivado diretamente dos campos de telemetria viva.
    pub derived_noise_level: f64,
    /// Classificação τ deste rastro (`DERIVADO` por padrão; `CONFIRMADO` apenas
    /// após verificação multi-seed sobre entradas vivas do runtime).
    pub tau_status: TauEpistemicStatus,
    /// Rótulo textual canônico τ (`CONFIRMADO`, `REPORTADO`, `DERIVADO`, `HIPÓTESE` ou `NÃO ENCONTRADO`).
    pub tau_label: String,
    /// Classificação τ da calibração ativa do limiar de ruído.
    pub calibration_tau_status: TauEpistemicStatus,
}

/// Adaptador de telemetria viva para o contrato ablatável GWT ↔ HOT.
///
/// Expõe ingestão de sinais reais do runtime, verificação estatística fail-closed
/// multi-seed e hooks explícitos de passagem (`lesion_metacognition` e
/// `lesion_broadcast`).
pub trait LiveGwtHotTelemetryAdapter {
    /// Ingere um [`LiveTelemetrySignal`] derivado da proposta e telemetria vivas
    /// do runtime e retorna um [`LiveBroadcastTelemetryTrace`] observacional.
    fn ingest_live_broadcast_signal(
        &mut self,
        signal: &LiveTelemetrySignal,
    ) -> LiveBroadcastTelemetryTrace;

    /// Consulta o estado atual de atenção e monitoramento GWT ↔ HOT.
    fn live_attended_status(&self) -> AttendedStatus;

    /// Valida em modo fail-closed a separação estatística multi-seed (`n >= 20`,
    /// Welch `p < 0.05`) sobre amostras vivas pareadas (acoplado vs. lesionado).
    /// Não muta `noise_threshold` ou estado interno em caso de erro.
    fn verify_live_noise_separation(
        &mut self,
        coupled_samples: &[f64],
        lesioned_samples: &[f64],
        criteria: &FalsificationCriteria,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError>;

    /// Hook explícito de passagem para ablação do monitor metacognitivo (HOT).
    fn lesion_metacognition(&mut self) -> LesionReport;

    /// Hook explícito de passagem para ablação do canal de broadcast (GWT).
    fn lesion_broadcast(&mut self) -> LesionReport;
}
