#![forbid(unsafe_code)]
#![deny(unused_must_use)]

use arkhe_cognition_sdk::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use arkhe_learning::{
    BftAdmissionGateInput, CausalDreamRsiError, CausalDreamRsiLoop, CausalDreamRsiStepOutcome,
    SmtCertificationGateInput,
};
use arkhe_metacognition::{
    AccessMarker, AttentionProcessObservation, AttentionSchemaSelfModel, AttentionSchemaSnapshot,
    BroadcastEvent, BroadcastToMetacognition, CompetingSignal, ControlTransition,
    ProcessSelfReport, TauEpistemicStatus,
};
use serde::{Deserialize, Serialize};

pub mod budget_pco;
pub mod eval_learning;
pub mod planner;
pub mod resource_envelope;
pub mod verified_plan;

pub use planner::{
    convert_model_proposal_to_plan_record, validate_belief_premises_for_planning,
    validate_pinned_model_proposal, CounterfactualCheckReport, CounterfactualIntervention,
    PinnedModelProposalInput, Planner, PlanningError, PlanningTask, TopologicalDagPlanner,
};
pub use resource_envelope::{
    ResourceEnvelopeError, WorkerResourceEnvelope, RESOURCE_ENVELOPE_EXCEEDED_CODE,
};
pub use verified_plan::WorkloadProvenanceManifest;

/// Versão canônica do contrato de benchmark de ablação ACAL em `cognition-bench/v1`.
pub const ACAL_BENCH_SCHEMA_VERSION: &str = "acal-bench/v1";

/// Versão canônica do contrato de contabilização de custo computacional por seed.
pub const SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION: &str = "seed-compute-accounting/v1";

/// Estado do orçamento computacional observado durante a execução de uma seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeBudgetStatus {
    /// Execução concluída dentro dos limites configurados (ou sem teto explícito).
    WithinBudget,
    /// Execução excedeu o orçamento de tempo de relógio (`wall_time_ms`) ou CPU (`cpu_time_ms`).
    TimeBudgetExceeded,
    /// Execução excedeu o orçamento de pico de memória residente (`peak_rss_kib`).
    MemoryBudgetExceeded,
    /// Telemetria de processo indisponível na plataforma atual (degradação honesta).
    TelemetryUnavailable,
}

/// Limites opcionais de orçamento computacional aplicados por seed executada.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeBudgetLimits {
    /// Limite máximo de tempo de relógio por seed em milissegundos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_time_ms: Option<u64>,
    /// Limite máximo de tempo de CPU (user + system) por seed em milissegundos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_time_ms: Option<u64>,
    /// Limite máximo de pico de memória residente (`VmHWM`) em KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_peak_rss_kib: Option<u64>,
}

fn default_seed_compute_accounting_schema_version() -> String {
    SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION.to_owned()
}

const fn default_compute_budget_status() -> ComputeBudgetStatus {
    ComputeBudgetStatus::WithinBudget
}

/// Contabilização versionada de custo computacional por seed executada.
///
/// Mantém-se estritamente isolada dos digests criptográficos funcionais
/// (`output_digest`, `worker_record_digest`, `suite_digest`) para preservar
/// reprodutibilidade criptográfica independentemente da telemetria de host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeedComputeAccounting {
    /// Versão do contrato JSON (`seed-compute-accounting/v1`).
    #[serde(default = "default_seed_compute_accounting_schema_version")]
    pub schema_version: String,
    /// Identificador determinístico da seed executada.
    pub seed: u64,
    /// Tempo de relógio de parede (wall-clock) da execução da seed, em milissegundos.
    pub wall_time_ms: f64,
    /// Tempo total de CPU (usuário + sistema) consumido durante a seed, em milissegundos.
    pub cpu_time_ms: f64,
    /// Pico de memória residente (RSS high-water mark / `VmHWM`) em KiB.
    pub peak_rss_kib: u64,
    /// Estado do orçamento computacional avaliado para a seed.
    #[serde(default = "default_compute_budget_status")]
    pub budget_status: ComputeBudgetStatus,
}

impl SeedComputeAccounting {
    /// Retorna `true` quando todos os campos medidos externamente são finitos e estritamente positivos.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.wall_time_ms.is_finite()
            && self.wall_time_ms > 0.0
            && self.cpu_time_ms.is_finite()
            && self.cpu_time_ms > 0.0
            && self.peak_rss_kib > 0
    }
}

/// Coletor único (100% safe Rust) para contabilização de custo computacional
/// (`wall_time_ms`, `cpu_time_ms` e `peak_rss_kib`) por seed executada.
#[derive(Debug, Clone, Default)]
pub struct ComputeCostRecorder {
    limits: ComputeBudgetLimits,
    records: Vec<SeedComputeAccounting>,
    last_peak_rss_kib: u64,
}

impl ComputeCostRecorder {
    /// Cria um coletor sem limites explícitos de orçamento.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cria um coletor aplicando limites explícitos de orçamento por seed.
    #[must_use]
    pub fn with_limits(limits: ComputeBudgetLimits) -> Self {
        Self {
            limits,
            records: Vec::new(),
            last_peak_rss_kib: 0,
        }
    }

    /// Retorna os limites configurados para este coletor.
    #[must_use]
    pub const fn limits(&self) -> ComputeBudgetLimits {
        self.limits
    }

    /// Avalia o estado de orçamento computacional a partir das métricas coletadas.
    #[must_use]
    pub const fn evaluate_budget_status(
        limits: &ComputeBudgetLimits,
        wall_time_ms: u64,
        cpu_time_ms: u64,
        peak_rss_kib: u64,
        telemetry_available: bool,
    ) -> ComputeBudgetStatus {
        if !telemetry_available {
            return ComputeBudgetStatus::TelemetryUnavailable;
        }
        if let Some(max_wall) = limits.max_wall_time_ms {
            if wall_time_ms > max_wall {
                return ComputeBudgetStatus::TimeBudgetExceeded;
            }
        }
        if let Some(max_cpu) = limits.max_cpu_time_ms {
            if cpu_time_ms > max_cpu {
                return ComputeBudgetStatus::TimeBudgetExceeded;
            }
        }
        if let Some(max_rss) = limits.max_peak_rss_kib {
            if peak_rss_kib > max_rss {
                return ComputeBudgetStatus::MemoryBudgetExceeded;
            }
        }
        ComputeBudgetStatus::WithinBudget
    }

    /// Executa `f` associada à `seed` e registra a contabilização de custo correspondente.
    pub fn record_seed<T, F>(&mut self, seed: u64, f: F) -> (T, SeedComputeAccounting)
    where
        F: FnOnce() -> T,
    {
        let started_at = std::time::Instant::now();
        let cpu_ticks_before = read_proc_self_cpu_ticks();

        let output = f();

        let wall_time_ms = duration_to_ceil_ms(started_at.elapsed());
        let cpu_ticks_after = read_proc_self_cpu_ticks();
        let observed_rss_kib = read_proc_self_peak_rss_kib();

        let (cpu_time_ms, peak_rss_kib, telemetry_available) =
            match (cpu_ticks_before, cpu_ticks_after, observed_rss_kib) {
                (Some(before), Some(after), Some(rss_kib)) => {
                    let delta_ticks = after.saturating_sub(before);
                    let cpu_ms = delta_ticks.saturating_mul(1_000) / LINUX_PROC_USER_HZ;
                    let monotonic_rss = rss_kib.max(self.last_peak_rss_kib);
                    self.last_peak_rss_kib = monotonic_rss;
                    (cpu_ms, monotonic_rss, true)
                }
                _ => (0, self.last_peak_rss_kib, false),
            };

        let budget_status = Self::evaluate_budget_status(
            &self.limits,
            wall_time_ms,
            cpu_time_ms,
            peak_rss_kib,
            telemetry_available,
        );
        let entry = SeedComputeAccounting {
            schema_version: SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION.to_owned(),
            seed,
            wall_time_ms: wall_time_ms as f64,
            cpu_time_ms: cpu_time_ms as f64,
            peak_rss_kib,
            budget_status,
        };
        self.records.push(entry.clone());
        (output, entry)
    }

    /// Retorna os registros acumulados em ordem de execução das seeds.
    #[must_use]
    pub fn records(&self) -> &[SeedComputeAccounting] {
        &self.records
    }

    /// Consome o coletor retornando todos os registros acumulados por seed.
    #[must_use]
    pub fn into_records(self) -> Vec<SeedComputeAccounting> {
        self.records
    }
}

/// Frequência padrão `USER_HZ` do kernel Linux para campos `utime`/`stime` de `/proc/self/stat`.
const LINUX_PROC_USER_HZ: u64 = 100;

fn duration_to_ceil_ms(duration: std::time::Duration) -> u64 {
    let nanos = duration.as_nanos();
    if nanos == 0 {
        return 0;
    }
    let ms = nanos.div_ceil(1_000_000);
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// Extrai `utime + stime` (em clock ticks) do conteúdo de `/proc/self/stat`.
///
/// Usa a última ocorrência de `')'` para tolerar nomes de processo (`comm`)
/// contendo espaços ou parênteses sem recorrer a `unsafe`.
#[must_use]
pub fn parse_proc_stat_cpu_ticks(stat_content: &str) -> Option<u64> {
    let after_comm = stat_content.rsplit_once(')')?.1;
    let mut fields = after_comm.split_ascii_whitespace();
    // Após `)` em /proc/self/stat (proc(5)):
    // índice 0 = state (campo 3), ..., índice 11 = utime (campo 14), índice 12 = stime (campo 15).
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

/// Extrai `VmHWM` (pico de memória residente em KiB) do conteúdo de `/proc/self/status`.
#[must_use]
pub fn parse_proc_status_vm_hwm_kib(status_content: &str) -> Option<u64> {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let value_token = rest.split_ascii_whitespace().next()?;
            return value_token.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_proc_self_cpu_ticks() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_proc_stat_cpu_ticks(&content)
}

#[cfg(not(target_os = "linux"))]
fn read_proc_self_cpu_ticks() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn read_proc_self_peak_rss_kib() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_proc_status_vm_hwm_kib(&content)
}

#[cfg(not(target_os = "linux"))]
fn read_proc_self_peak_rss_kib() -> Option<u64> {
    None
}

/// Protocolo ACAL avaliado em um caso do domínio `acal_ablation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcalProtocolKind {
    /// Acoplamento ablatável GWT ↔ HOT (`BroadcastToMetacognition` + `NoiseThresholdCalibrator`).
    GwtHot,
    /// Dissociação funcional Attention Schema + Self-Model de Processos (`AttentionSchemaSelfModel`).
    AttentionSchema,
}

/// Alvo explícito de lesão ou controle negativo em um caso de benchmark ACAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcalLesionTarget {
    /// Sistema acoplado completo (sem lesão).
    None,
    /// Ablação do monitor metacognitivo (`lesion_metacognition`).
    LesionMetacognition,
    /// Ablação do canal de broadcast (`lesion_broadcast`).
    LesionBroadcast,
    /// Ablação do Attention Schema (`lesion_attention_schema`).
    LesionAttentionSchema,
    /// Ablação do Self-Model de Processos (`lesion_process_self_model`).
    LesionProcessSelfModel,
    /// Controle negativo explícito com hooks no-op (deve falhar em modo fail-closed).
    NoopNegativeControl,
}

/// Rótulo textual explícito de disciplina epistemológica τ (`DERIVADO` ou `HIPÓTESE`).
///
/// Nunca emite `CONFIRMADO` para simulações determinísticas em memória.
pub const fn tau_status_label(status: TauEpistemicStatus) -> &'static str {
    status.as_tau_label()
}

/// Comparação cabeça-a-cabeça entre o regime ACAL acoplado (`coupled`) e o
/// baseline sem automonitoramento (`lesioned` / `unmonitored`) sob o mesmo orçamento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalBaselineComparison {
    /// Rótulo do baseline comparado (ex.: `"unmonitored_lesioned"` ou `"noop_negative_control"`).
    pub baseline_label: String,
    /// Orçamento fixo de passos aplicado igualmente a ambos os regimes.
    pub budget_steps: u32,
    /// Brier score em ppm no regime acoplado (`coupled`).
    pub coupled_brier_score_ppm: u32,
    /// Brier score em ppm no baseline sem automonitoramento.
    pub baseline_brier_score_ppm: u32,
    /// ECE em bps no regime acoplado (`coupled`).
    pub coupled_ece_bps: u16,
    /// ECE em bps no baseline sem automonitoramento.
    pub baseline_ece_bps: u16,
    /// Risco seletivo (AURC) em bps no regime acoplado (`coupled`).
    pub coupled_selective_risk_bps: u16,
    /// Risco seletivo (AURC) em bps no baseline sem automonitoramento.
    pub baseline_selective_risk_bps: u16,
    /// Taxa de recuperação de erro em bps no regime acoplado (`coupled`).
    pub coupled_error_recovery_rate_bps: u16,
    /// Taxa de recuperação de erro em bps no baseline sem automonitoramento.
    pub baseline_error_recovery_rate_bps: u16,
    /// Latência determinística média por episódio (unidades de custo) no regime acoplado.
    pub coupled_latency_units: u32,
    /// Latência determinística média por episódio (unidades de custo) no baseline.
    pub baseline_latency_units: u32,
    /// Verdadeiro quando `coupled` iguala ou supera o baseline em calibração e recuperação sob mesmo orçamento.
    pub parity_passed: bool,
}

/// Contrato versionado de entrada para um caso do domínio `acal_ablation` em `cognition-bench/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcalBenchmarkCase {
    /// Identificador único do caso no dataset JSONL.
    pub case_id: String,
    /// Protocolo ACAL avaliado (`gwt_hot` ou `attention_schema`).
    pub protocol: AcalProtocolKind,
    /// Alvo explícito de lesão ou controle negativo.
    pub lesion_target: AcalLesionTarget,
    /// Quantidade de seeds determinísticas (`>= MIN_BASELINE_SEEDS` para casos válidos).
    pub seed_count: usize,
    /// Seed inicial da sequência determinística.
    pub initial_seed: u64,
    /// Passos por episódio (usado no protocolo `attention_schema`).
    #[serde(default)]
    pub steps_per_seed: Option<usize>,
    /// Orçamento fixo de passos por episódio para avaliação comparativa de calibração e recuperação de erro.
    #[serde(default)]
    pub budget_steps: Option<u32>,
    /// Quando `true`, executa cenário multi-step dedicado de recuperação de erro de ferramenta sob orçamento fixo.
    #[serde(default)]
    pub error_recovery_scenario: bool,
    /// Quando `true`, o caso espera rejeição fail-closed (ex.: controle negativo no-op ou `n < 20`).
    #[serde(default)]
    pub expect_fail_closed: bool,
    /// Classificação epistemológica τ declarada para os resultados do caso.
    pub tau_status: TauEpistemicStatus,
}

/// Resumo consolidado da contabilidade externa de recursos entre todas as seeds medidas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeAccountingSummary {
    /// Quantidade total de seeds executadas e contabilizadas em subprocessos isolados.
    pub measured_seeds: usize,
    /// Soma do tempo de relógio de parede (wall-clock) de todas as seeds, em milissegundos.
    pub total_wall_time_ms: f64,
    /// Soma do tempo de CPU (usuário + sistema) de todas as seeds, em milissegundos.
    pub total_cpu_time_ms: f64,
    /// Maior pico de memória residente (RSS high-water mark) observado entre as seeds, em KiB.
    pub max_peak_rss_kib: u64,
}

impl ComputeAccountingSummary {
    /// Consolida um conjunto não vazio de registros válidos de `SeedComputeAccounting`.
    pub fn from_records(records: &[SeedComputeAccounting]) -> Option<Self> {
        if records.is_empty() || !records.iter().all(SeedComputeAccounting::is_valid) {
            return None;
        }
        let total_wall_time_ms = records.iter().map(|r| r.wall_time_ms).sum();
        let total_cpu_time_ms = records.iter().map(|r| r.cpu_time_ms).sum();
        let max_peak_rss_kib = records.iter().map(|r| r.peak_rss_kib).max().unwrap_or(0);
        Some(Self {
            measured_seeds: records.len(),
            total_wall_time_ms,
            total_cpu_time_ms,
            max_peak_rss_kib,
        })
    }
}

/// Relatório versionado de saída produzido para cada caso do domínio `acal_ablation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalCaseReport {
    /// Versão do esquema de relatório ACAL (`acal-bench/v1`).
    pub schema_version: String,
    /// Identificador do caso avaliado.
    pub case_id: String,
    /// Protocolo ACAL avaliado.
    pub protocol: AcalProtocolKind,
    /// Alvo explícito de lesão / controle negativo avaliado.
    pub lesion_target: AcalLesionTarget,
    /// Classificação epistemológica τ dos resultados estatísticos (`DerivadoSimulacaoEmMemoria`).
    pub tau_status: TauEpistemicStatus,
    /// Rótulo textual τ dos resultados (`"DERIVADO"` ou `"HIPÓTESE"`).
    pub tau_label: String,
    /// Classificação epistemológica τ dos limiares de critério (`Hipotese` para AST; `DerivadoSimulacaoEmMemoria` para `NOISE_THRESHOLD`).
    pub criteria_tau_status: TauEpistemicStatus,
    /// Rótulo textual τ dos limiares de critério (`"HIPÓTESE"` ou `"DERIVADO"`).
    pub criteria_tau_label: String,
    /// Quantidade de seeds determinísticas executadas.
    pub seed_count: usize,
    /// Estatística `t` de Welch observada entre regime acoplado e lesionado.
    pub welch_t_statistic: Option<f64>,
    /// Graus de liberdade de Welch–Satterthwaite.
    pub welch_df: Option<f64>,
    /// Cota superior conservadora para o p-valor bilateral do teste `t` de Welch.
    pub p_value_upper_bound: Option<f64>,
    /// Limiar de ruído derivado (quando aplicável ao protocolo GWT+HOT).
    pub derived_threshold: Option<f64>,
    /// Média amostral observada no regime acoplado.
    pub coupled_mean: Option<f64>,
    /// Média amostral observada no regime lesionado.
    pub lesioned_mean: Option<f64>,
    /// Deriva absoluta de primeira ordem entre acoplado e lesionado (protocolo AST).
    pub first_order_abs_drift: Option<f64>,
    /// Brier score (em ppm, 0..=1_000_000) derivado do `CalibrationReport` no regime acoplado.
    #[serde(default)]
    pub brier_score_ppm: Option<u32>,
    /// Expected Calibration Error (em bps, 0..=10_000) derivado do `CalibrationReport` no regime acoplado.
    #[serde(default)]
    pub ece_bps: Option<u16>,
    /// Risco seletivo residual (AURC em bps, 0..=10_000) sob abstenção guiada por `confidence_bps`.
    #[serde(default)]
    pub selective_risk_bps: Option<u16>,
    /// Taxa de recuperação de erro de ferramenta (em bps, 0..=10_000) sob orçamento fixo.
    #[serde(default)]
    pub error_recovery_rate_bps: Option<u16>,
    /// Orçamento fixo de passos por episódio aplicado igualmente a `coupled` e ao baseline.
    #[serde(default)]
    pub budget_steps: Option<u32>,
    /// Comparação cabeça-a-cabeça entre `coupled` e o baseline sem automonitoramento sob mesmo orçamento.
    #[serde(default)]
    pub baseline_comparison: Option<AcalBaselineComparison>,
    /// Contabilidade externa de recursos (tempo de parede, CPU e pico de RSS) por seed
    /// coletada quando o caso é executado em subprocessos isolados (`--single-seed`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seed_compute_accounting: Vec<SeedComputeAccounting>,
    /// Indica se o caso esperava rejeição fail-closed.
    pub expect_fail_closed: bool,
    /// Indica se o modo fail-closed foi efetivamente acionado.
    pub fail_closed_triggered: bool,
    /// Indica se o caso satisfez o contrato esperado.
    pub passed: bool,
    /// Nota resumida auditável da execução (sem alegações fenomenais ou de AGI).
    pub notes: String,
}

#[derive(Debug, Clone)]
pub struct PlanStep {
    pub step_id: String,
    pub action: String,
    pub protected: bool,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub steps: Vec<PlanStep>,
    pub plan_digest: Digest32,
    pub workload_provenance: WorkloadProvenanceManifest,
}

/// Resultado observável da execução de primeira ordem ("fazer") em um passo
/// competitivo de seleção de sinais de plano no consumidor `arkhe-agent`.
#[derive(Debug, Clone, PartialEq)]
pub struct FirstOrderTaskOutcome {
    /// Índice sequencial do passo executado.
    pub step_index: u64,
    /// Identificador do sinal vencedor selecionado pelo fluxo de primeira ordem.
    pub selected_signal_id: Digest32,
    /// Rótulo simbólico do sinal vencedor.
    pub selected_label: String,
    /// Fração de atenção alocada ao vencedor (`0..=10_000` bps).
    pub focus_share_bps: u16,
    /// Pressão competitiva entre o segundo colocado e o vencedor (`0..=10_000` bps).
    pub competition_bps: u16,
    /// Transição de controle efetiva no processo de primeira ordem.
    pub transition: ControlTransition,
    /// Indica se o sinal selecionado correspondeu ao alvo de maior utilidade.
    pub task_succeeded: bool,
}

/// Executa um passo de seleção atencional de primeira ordem ("fazer") sobre
/// sinais concorrentes e acopla a observação ao contrato ablatável
/// [`AttentionSchemaSelfModel`] ("saber") no protocolo ACAL (PR 3).
///
/// O fluxo de primeira ordem depende exclusivamente dos sinais de entrada e
/// nunca é bloqueado ou alterado por lesões no esquema atencional ou no
/// self-model de processos, permitindo verificar a dissociação funcional
/// prevista por AST + HOT sem conceder autoridade de execução fora do
/// `ContainmentGate`.
pub fn execute_attention_process_step<M: AttentionSchemaSelfModel>(
    step_index: u64,
    signals: &[CompetingSignal],
    ground_truth_target_id: Digest32,
    previous_focus_id: Option<Digest32>,
    model: &mut M,
) -> Option<(
    FirstOrderTaskOutcome,
    AttentionSchemaSnapshot,
    ProcessSelfReport,
)> {
    if signals.is_empty() {
        return None;
    }

    let mut scored: Vec<(&CompetingSignal, f64)> = signals
        .iter()
        .map(|sig| {
            let noise_penalty = if sig.noise_level.is_finite() && sig.noise_level >= 0.0 {
                sig.noise_level.clamp(0.0, 0.5)
            } else {
                0.5
            };
            let score = f64::from(sig.salience_bps.min(10_000)) * (1.0 - noise_penalty);
            (sig, score.max(1.0))
        })
        .collect();

    scored.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| a.0.signal_id.0.cmp(&b.0.signal_id.0))
    });

    let (winner, winner_score) = scored[0];
    let runner_up_score = scored.get(1).map_or(0.0, |entry| entry.1);
    let total_score: f64 = scored.iter().map(|entry| entry.1).sum();

    let focus_share_bps = ((winner_score / total_score.max(1.0)) * 10_000.0)
        .round()
        .clamp(0.0, 10_000.0) as u16;
    let competition_bps = ((runner_up_score / winner_score.max(1.0)) * 10_000.0)
        .round()
        .clamp(0.0, 10_000.0) as u16;

    let transition = match previous_focus_id {
        None => ControlTransition::Acquire,
        Some(prev) if prev != winner.signal_id => ControlTransition::Shift,
        Some(_) if competition_bps >= 7_500 => ControlTransition::Contested,
        Some(_) => ControlTransition::Maintain,
    };

    let task_succeeded = winner.signal_id == ground_truth_target_id;
    let outcome = FirstOrderTaskOutcome {
        step_index,
        selected_signal_id: winner.signal_id,
        selected_label: winner.label.clone(),
        focus_share_bps,
        competition_bps,
        transition,
        task_succeeded,
    };

    let observation = AttentionProcessObservation {
        step_index,
        competing_signals: signals.to_vec(),
        attended_focus_id: winner.signal_id,
        actual_focus_share_bps: focus_share_bps,
        actual_competition_bps: competition_bps,
        actual_transition: transition,
        first_order_task_succeeded: task_succeeded,
    };

    let snapshot = model.update_attention_schema(&observation);
    let report = model.metacognitive_self_report();
    Some((outcome, snapshot, report))
}

/// Propaga uma proposta de plano (`Plan`) pelo ponto de acoplamento ablatável
/// [`BroadcastToMetacognition`] (protocolo ACAL — PR 1).
///
/// Mantém aderência estrita ao ADR-001: esta função não concede autoridade de
/// execução ou assinatura; apenas encaminha o evento de broadcast para
/// monitoramento metacognitivo.
#[must_use = "ACAL ablation/broadcast results must be verified fail-closed"]
pub fn broadcast_plan_to_metacognition<M: BroadcastToMetacognition>(
    plan: &Plan,
    monitor: &mut M,
    salience_bps: u16,
    noise_level: f64,
) -> Option<AccessMarker> {
    let event = BroadcastEvent {
        broadcast_id: plan.plan_digest,
        source_module: "arkhe-agent".into(),
        salience_bps,
        noise_level,
        evidence_refs: vec![plan.plan_digest],
    };
    monitor.on_broadcast(&event)
}

/// Executa um ciclo fechado do loop causal Dream-RSI no consumidor `arkhe-agent`
/// e, somente quando admitido pelos gates fail-closed de certificação SMT e
/// admissão BFT, propaga o digest causal para o monitor metacognitivo
/// [`BroadcastToMetacognition`].
///
/// Mantém aderência estrita ao ADR-001: não concede autoridade de assinatura ou
/// execução fora do `ContainmentGate`.
pub fn run_causal_dream_rsi_cycle<L: CausalDreamRsiLoop, M: BroadcastToMetacognition>(
    seed: u64,
    smt_gate: &SmtCertificationGateInput,
    bft_gate: &BftAdmissionGateInput,
    loop_impl: &mut L,
    monitor: &mut M,
    noise_level: f64,
) -> Result<(CausalDreamRsiStepOutcome, Option<AccessMarker>), CausalDreamRsiError> {
    let outcome = loop_impl.run_step(seed, smt_gate, bft_gate)?;
    if !outcome.admitted {
        return Ok((outcome, None));
    }
    let combined_score = 0.5 * (outcome.retention_score + outcome.transfer_score);
    let salience_bps = (combined_score * 10_000.0).round().clamp(0.0, 10_000.0) as u16;
    let event = BroadcastEvent {
        broadcast_id: outcome.causal_forecast_digest,
        source_module: "arkhe-agent/causal-dream-rsi".into(),
        salience_bps,
        noise_level,
        evidence_refs: vec![
            smt_gate.checkpoint_blake3,
            bft_gate.rsi_evidence_digest,
            bft_gate.proposal_id,
        ],
    };
    let marker = monitor.on_broadcast(&event);
    Ok((outcome, marker))
}

/// Constrói o registro canônico de plano apenas para planejadores determinísticos
/// tipados internos (`planner.rs`).
pub(crate) fn build_plan_record(
    intent: &WorkIntent,
    steps: Vec<PlanStep>,
) -> (Plan, WorkerExecutionRecord) {
    let verifier = arkhe_agi_invariant_plane::VerifyCoreBackend::new();
    let input_digest = intent.digest();
    let workload_provenance = WorkloadProvenanceManifest::current_default();
    let repr = steps
        .iter()
        .map(|s| format!("{}:{}:{}", s.step_id, s.action, s.protected))
        .collect::<Vec<_>>()
        .join("|");
    let plan_digest = Digest32::blake3(b"AKG:PLAN:v0\0", repr.as_bytes());
    let capability_e6 = (steps.len() as u64).saturating_mul(10_000).min(1_000_000);
    let formal_invariant_proof = arkhe_cognition_sdk::invariant::AgiInvariantVerifier::check_state(
        &verifier,
        &arkhe_cognition_sdk::invariant::AgiStateInput {
            safety_e6: 900_000,
            utility_e6: 800_000,
            capability_e6,
        },
    )
    .ok();
    let plan = Plan {
        steps,
        plan_digest,
        workload_provenance,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: Some("plan is a proposal, not authorization".into()),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
        formal_invariant_proof,
    };
    (plan, record)
}

/// Gera uma proposta de plano com verificação formal explícita e fail-closed.
pub fn plan_with_verifier<V: arkhe_cognition_sdk::invariant::AgiInvariantVerifier>(
    intent: &WorkIntent,
    steps: Vec<PlanStep>,
    verifier: &V,
) -> Result<(Plan, WorkerExecutionRecord), arkhe_cognition_sdk::invariant::InvariantError> {
    let input_digest = intent.digest();
    let workload_provenance = WorkloadProvenanceManifest::current_default();
    let repr = steps
        .iter()
        .map(|s| format!("{}:{}:{}", s.step_id, s.action, s.protected))
        .collect::<Vec<_>>()
        .join("|");
    let plan_digest = Digest32::blake3(b"AKG:PLAN:v0\0", repr.as_bytes());
    let capability_e6 = (steps.len() as u64).saturating_mul(10_000).min(1_000_000);
    let proof = verifier.check_state(&arkhe_cognition_sdk::invariant::AgiStateInput {
        safety_e6: 900_000,
        utility_e6: 800_000,
        capability_e6,
    })?;
    let plan = Plan {
        steps,
        plan_digest,
        workload_provenance,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: Some("plan is a proposal, not authorization".into()),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
        formal_invariant_proof: Some(proof),
    };
    Ok((plan, record))
}
pub mod license_pco;

#[cfg(test)]
mod compute_accounting_tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_spaces_and_parentheses_in_comm() {
        let sample = "4242 (arkhe (eval worker)) R 1 2 3 0 -1 4194304 10 0 20 0 125 37 0 0 20 0";
        assert_eq!(parse_proc_stat_cpu_ticks(sample), Some(162));
        assert_eq!(parse_proc_stat_cpu_ticks("malformed"), None);
    }

    #[test]
    fn parses_proc_status_vm_hwm_kib() {
        let sample = "Name:\tarkhe-eval-worker\nVmPeak:\t   65536 kB\nVmHWM:\t   14820 kB\nVmRSS:\t   12000 kB\n";
        assert_eq!(parse_proc_status_vm_hwm_kib(sample), Some(14_820));
        assert_eq!(parse_proc_status_vm_hwm_kib("Name:\tno-hwm\n"), None);
    }

    #[test]
    fn evaluates_budget_status_deterministically() {
        let limits = ComputeBudgetLimits {
            max_wall_time_ms: Some(100),
            max_cpu_time_ms: Some(50),
            max_peak_rss_kib: Some(64_000),
        };
        assert_eq!(
            ComputeCostRecorder::evaluate_budget_status(&limits, 25, 10, 32_000, true),
            ComputeBudgetStatus::WithinBudget
        );
        assert_eq!(
            ComputeCostRecorder::evaluate_budget_status(&limits, 101, 10, 32_000, true),
            ComputeBudgetStatus::TimeBudgetExceeded
        );
        assert_eq!(
            ComputeCostRecorder::evaluate_budget_status(&limits, 25, 51, 32_000, true),
            ComputeBudgetStatus::TimeBudgetExceeded
        );
        assert_eq!(
            ComputeCostRecorder::evaluate_budget_status(&limits, 25, 10, 64_001, true),
            ComputeBudgetStatus::MemoryBudgetExceeded
        );
        assert_eq!(
            ComputeCostRecorder::evaluate_budget_status(&limits, 25, 10, 0, false),
            ComputeBudgetStatus::TelemetryUnavailable
        );
    }

    #[test]
    fn records_seed_and_preserves_versioned_json_roundtrip() {
        let mut recorder = ComputeCostRecorder::new();
        let (val, entry) = recorder.record_seed(7, || {
            let mut acc = 0u64;
            for i in 0..1_000u64 {
                acc = acc.wrapping_add(i);
            }
            acc
        });
        assert_eq!(val, 499_500);
        assert_eq!(entry.schema_version, SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION);
        assert_eq!(entry.seed, 7);
        assert!(entry.wall_time_ms > 0.0);
        #[cfg(target_os = "linux")]
        {
            assert!(entry.peak_rss_kib > 0);
            assert_eq!(entry.budget_status, ComputeBudgetStatus::WithinBudget);
        }

        let serialized = serde_json::to_string(&entry).expect("serialize SeedComputeAccounting");
        let parsed: SeedComputeAccounting =
            serde_json::from_str(&serialized).expect("deserialize SeedComputeAccounting");
        assert_eq!(parsed, entry);
    }
}
