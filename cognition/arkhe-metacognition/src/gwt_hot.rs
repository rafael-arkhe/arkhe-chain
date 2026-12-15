//! Contrato de acoplamento ablatável GWT ↔ HOT (protocolo ACAL — PR 1).
//!
//! Define o trait [`BroadcastToMetacognition`] como ponto explícito de acoplamento
//! entre a propagação global de eventos (Global Workspace Theory — GWT) e o
//! monitoramento metacognitivo de ordem superior (Higher-Order Thought — HOT).
//!
//! # Disciplina epistemológica (τ)
//! - [`NOISE_THRESHOLD`] é uma **HIPÓTESE** provisória, calibrável em runtime e
//!   a ser derivada de baseline empírico; **não** representa uma constante
//!   consolidada de literatura.
//! - Este módulo define apenas o contrato de interface e tipos de estado em
//!   memória, sem conceder autoridade de execução ou assinatura fora do
//!   `ContainmentGate`.

use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Número mínimo obrigatório de seeds determinísticas para derivação do
/// baseline empírico de [`NOISE_THRESHOLD`].
pub const MIN_BASELINE_SEEDS: usize = 20;

/// Número canônico de seeds determinísticas utilizado na derivação do baseline
/// empírico de [`NOISE_THRESHOLD`] (`n = 32 >= 20`).
pub const CANONICAL_BASELINE_SEEDS: usize = 32;

/// Classificação epistemológica (disciplina τ) associada à derivação de
/// [`NOISE_THRESHOLD`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TauEpistemicStatus {
    /// Valor provisório não derivado empiricamente.
    Hipotese,
    /// Valor derivado empiricamente a partir do modelo determinístico /
    /// simulação em memória do runtime cognitivo (não `CONFIRMADO` em runtime
    /// neural/motor ou hardware real).
    DerivadoSimulacaoEmMemoria,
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

/// Limiar provisório de ruído para detecção de amplificação pós-ablação do
/// monitor metacognitivo.
///
/// **HIPÓTESE:** valor inicial provisório (`0.25`), calibrável em runtime pela
/// implementação concreta e sujeito à derivação por baseline empírico; não deve
/// ser interpretado como constante consolidada de literatura.
pub const NOISE_THRESHOLD: f64 = 0.25;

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
