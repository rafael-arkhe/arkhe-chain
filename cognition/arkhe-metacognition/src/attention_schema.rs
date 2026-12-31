//! Contrato de Attention Schema (AST) e Self-Model de Processos (protocolo ACAL — PR 3).
//!
//! Define o trait ablatável [`AttentionSchemaSelfModel`] e os tipos de estado e
//! avaliação estatística que distinguem explicitamente **modelagem de processos**
//! (rastreamento contínuo do foco atencional, competição entre sinais candidatos,
//! alocação relativa, permanência/inércia e transições de controle em curso) da
//! modelagem meramente de **parâmetros estáticos** (como limiares ou pesos escalares).
//!
//! # Disciplina epistemológica (τ)
//! - As métricas multi-seed produzidas por [`AstDissociationReport`] são
//!   classificadas como **`DERIVADO`** ([`TauEpistemicStatus::DerivadoSimulacaoEmMemoria`])
//!   a partir de simulação determinística em memória (`n >= 20` seeds); **não** são
//!   `CONFIRMADO` em runtime neural, motor ou hardware real.
//! - Os limiares provisórios de avaliação ([`PROVISIONAL_SCHEMA_TRACKING_ALPHA`],
//!   [`PROVISIONAL_MAX_FIRST_ORDER_DRIFT`], [`PROVISIONAL_MIN_CORRELATION_DROP`],
//!   [`PROVISIONAL_MIN_CALIBRATION_DROP`]) são explicitamente rotulados como
//!   **`HIPÓTESE`** ([`TauEpistemicStatus::Hipotese`]).
//! - Este módulo trata exclusivamente de arquitetura funcional/computacional
//!   (esquema atencional e monitoramento metacognitivo de processos), sem
//!   conceder autoridade de execução fora do `ContainmentGate`.

use crate::gwt_hot::{TauEpistemicStatus, MIN_BASELINE_SEEDS};
use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Número canônico de seeds determinísticas utilizado na avaliação multi-seed
/// de dissociação funcional AST + Self-Model de Processos (`n = 32 >= 20`).
pub const CANONICAL_AST_SEEDS: usize = 32;

/// Número canônico de passos por episódio determinístico em cada seed.
pub const CANONICAL_EPISODE_STEPS: usize = 24;

/// Fator provisório de atualização exponencial (EMA) do esquema atencional
/// para estimar alocação e pressão competitiva em curso.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
/// Constante provisória ([`TauEpistemicStatus::Hipotese`]) usada na simulação
/// determinística em memória; não calibrada em hardware ou runtime neural real.
pub const PROVISIONAL_SCHEMA_TRACKING_ALPHA: f64 = 0.75;

/// Deriva máxima provisória tolerada na taxa de conclusão da tarefa de primeira
/// ordem ("fazer") entre o regime acoplado e o regime lesionado.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_MAX_FIRST_ORDER_DRIFT: f64 = 0.05;

/// Queda mínima provisória exigida na correlação auto-relato ↔ atenção real
/// ("saber") sob lesão do Attention Schema.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_MIN_CORRELATION_DROP: f64 = 0.30;

/// Queda mínima provisória exigida na calibração metacognitiva de processos
/// ("saber") sob lesão do Attention Schema ou do Self-Model de Processos.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_MIN_CALIBRATION_DROP: f64 = 0.20;

/// Ruído máximo provisório tolerado nos sinais concorrentes do Attention Schema
/// antes de acionar rebaixamento OOD para `HOLD`.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_OOD_MAX_SIGNAL_NOISE: f64 = 0.35;

/// Deriva máxima provisória (bps) tolerada entre a fração real de foco observada
/// e a estimativa do Attention Schema antes de acionar `HOLD`.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_OOD_MAX_FOCUS_SHARE_DRIFT_BPS: u16 = 3_500;

/// Deriva máxima provisória (bps) tolerada entre a pressão competitiva real e a
/// estimativa do Attention Schema antes de acionar `HOLD`.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_OOD_MAX_COMPETITION_DRIFT_BPS: u16 = 3_500;

/// Quantidade máxima provisória de sinais concorrentes antes de saturação OOD.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_OOD_MAX_COMPETING_SIGNALS: usize = 32;

/// Fração mínima provisória de foco (bps) dentro do envelope calibrado.
///
/// # Disciplina epistemológica (τ): **HIPÓTESE**
pub const PROVISIONAL_OOD_MIN_FOCUS_SHARE_BPS: u16 = 1_000;

/// Envelope operacional calibrado do Attention Schema (AST) para detecção de
/// regime-shift e amostras fora de distribuição (OOD).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AttentionRegimeEnvelope {
    /// Ruído máximo permitido nos sinais concorrentes dentro do envelope calibrado.
    pub max_signal_noise: f64,
    /// Deriva máxima permitida (bps) entre foco real observado e estimado pelo esquema.
    pub max_focus_share_drift_bps: u16,
    /// Deriva máxima permitida (bps) entre pressão competitiva real e estimada.
    pub max_competition_drift_bps: u16,
    /// Quantidade máxima de sinais concorrentes antes de saturação OOD.
    pub max_competing_signals: usize,
    /// Fração mínima de foco (bps) dentro do envelope calibrado.
    pub min_focus_share_bps: u16,
    /// Classificação τ dos limiares do envelope (`HIPÓTESE` por padrão).
    pub tau_status: TauEpistemicStatus,
}

impl Default for AttentionRegimeEnvelope {
    fn default() -> Self {
        Self {
            max_signal_noise: PROVISIONAL_OOD_MAX_SIGNAL_NOISE,
            max_focus_share_drift_bps: PROVISIONAL_OOD_MAX_FOCUS_SHARE_DRIFT_BPS,
            max_competition_drift_bps: PROVISIONAL_OOD_MAX_COMPETITION_DRIFT_BPS,
            max_competing_signals: PROVISIONAL_OOD_MAX_COMPETING_SIGNALS,
            min_focus_share_bps: PROVISIONAL_OOD_MIN_FOCUS_SHARE_BPS,
            tau_status: TauEpistemicStatus::Hipotese,
        }
    }
}

impl AttentionRegimeEnvelope {
    /// Valida os limites do envelope calibrado em modo fail-closed.
    pub fn validate(&self) -> Result<(), AstDissociationError> {
        if !self.max_signal_noise.is_finite() || self.max_signal_noise <= 0.0 {
            return Err(AstDissociationError::InvalidConfig(
                "max_signal_noise deve ser finito e > 0.0".into(),
            ));
        }
        if self.max_focus_share_drift_bps > 10_000 || self.max_competition_drift_bps > 10_000 {
            return Err(AstDissociationError::InvalidConfig(
                "limites de deriva do envelope devem estar em 0..=10_000 bps".into(),
            ));
        }
        if self.min_focus_share_bps > 10_000 {
            return Err(AstDissociationError::InvalidConfig(
                "min_focus_share_bps deve estar em 0..=10_000 bps".into(),
            ));
        }
        if self.max_competing_signals == 0 {
            return Err(AstDissociationError::InvalidConfig(
                "max_competing_signals deve ser >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Causa determinística de violação do envelope calibrado (regime-shift / OOD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionRegimeShiftReason {
    /// Sinal concorrente com `noise_level` não finito, negativo ou acima do envelope.
    SignalNoiseOutOfEnvelope,
    /// Cardinalidade de sinais concorrentes excedeu o limite calibrado (saturação OOD).
    SignalCardinalityOutOfEnvelope,
    /// Alocação de foco, saliência ou competição fora da faixa calibrada.
    FocusShareOutOfEnvelope,
    /// Deriva entre observação real e estimativa do Attention Schema excedeu o envelope.
    SchemaDriftExceeded,
    /// Subsistema AST ou Self-Model de Processos lesionado/inativo sob avaliação.
    SubsystemLesioned,
}

/// Veredito determinístico da detecção de regime-shift / OOD no Attention Schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[must_use = "vereditos de regime-shift/OOD do Attention Schema devem ser verificados em modo fail-closed"]
pub struct AttentionRegimeVerdict {
    /// `true` quando a observação e o snapshot permanecem dentro do envelope calibrado.
    pub within_envelope: bool,
    /// Status epistemológico τ resultante (`TauEpistemicStatus::Hold` fora do envelope).
    pub effective_tau_status: TauEpistemicStatus,
    /// Rótulo textual canônico τ (`"HOLD"` quando fora do envelope).
    pub effective_tau_label: String,
    /// Motivos determinísticos de violação do envelope (vazio quando `within_envelope == true`).
    pub breach_reasons: Vec<AttentionRegimeShiftReason>,
    /// Deriva observada na alocação de foco (bps).
    pub focus_share_drift_bps: u16,
    /// Deriva observada na pressão competitiva (bps).
    pub competition_drift_bps: u16,
    /// Maior nível de ruído observado entre os sinais concorrentes.
    pub max_observed_signal_noise: f64,
}

/// Contrato fail-closed para detecção de regime-shift / OOD no Attention Schema (AST).
///
/// Qualquer sinal ou deriva fora do envelope calibrado deve rebaixar o rótulo
/// epistêmico `τ` para [`TauEpistemicStatus::Hold`] (`"HOLD"`), impedindo
/// aprovação silenciosa fora do regime validado.
pub trait AttentionRegimeShiftDetector {
    /// Retorna o envelope calibrado ativo para avaliação de regime-shift / OOD.
    fn regime_envelope(&self) -> AttentionRegimeEnvelope;

    /// Avalia uma observação e o snapshot do Attention Schema contra o envelope
    /// calibrado, rebaixando `base_tau` para `HOLD` em caso de violação OOD.
    fn evaluate_regime_shift(
        &self,
        observation: &AttentionProcessObservation,
        snapshot: &AttentionSchemaSnapshot,
        base_tau: TauEpistemicStatus,
    ) -> AttentionRegimeVerdict;
}

/// Detector determinístico padrão de regime-shift / OOD sobre [`AttentionRegimeEnvelope`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibratedAttentionRegimeDetector {
    envelope: AttentionRegimeEnvelope,
}

impl CalibratedAttentionRegimeDetector {
    /// Constrói um detector validando o envelope calibrado em modo fail-closed.
    pub fn try_new(envelope: AttentionRegimeEnvelope) -> Result<Self, AstDissociationError> {
        envelope.validate()?;
        Ok(Self { envelope })
    }
}

impl AttentionRegimeShiftDetector for CalibratedAttentionRegimeDetector {
    fn regime_envelope(&self) -> AttentionRegimeEnvelope {
        self.envelope
    }

    fn evaluate_regime_shift(
        &self,
        observation: &AttentionProcessObservation,
        snapshot: &AttentionSchemaSnapshot,
        base_tau: TauEpistemicStatus,
    ) -> AttentionRegimeVerdict {
        let mut breach_reasons = Vec::new();
        let mut max_observed_signal_noise = 0.0_f64;

        if self.envelope.validate().is_err() {
            breach_reasons.push(AttentionRegimeShiftReason::SignalNoiseOutOfEnvelope);
        }

        if observation.competing_signals.len() > self.envelope.max_competing_signals {
            breach_reasons.push(AttentionRegimeShiftReason::SignalCardinalityOutOfEnvelope);
        }

        let mut noise_breached = false;
        let mut salience_breached = false;
        for signal in &observation.competing_signals {
            if !signal.noise_level.is_finite()
                || signal.noise_level < 0.0
                || signal.noise_level > self.envelope.max_signal_noise
            {
                noise_breached = true;
            }
            if signal.noise_level.is_finite() && signal.noise_level > max_observed_signal_noise {
                max_observed_signal_noise = signal.noise_level;
            }
            if signal.salience_bps > 10_000 {
                salience_breached = true;
            }
        }
        if noise_breached
            && !breach_reasons.contains(&AttentionRegimeShiftReason::SignalNoiseOutOfEnvelope)
        {
            breach_reasons.push(AttentionRegimeShiftReason::SignalNoiseOutOfEnvelope);
        }

        if salience_breached
            || observation.actual_focus_share_bps > 10_000
            || observation.actual_competition_bps > 10_000
            || observation.actual_focus_share_bps < self.envelope.min_focus_share_bps
        {
            breach_reasons.push(AttentionRegimeShiftReason::FocusShareOutOfEnvelope);
        }

        let focus_share_drift_bps = observation
            .actual_focus_share_bps
            .min(10_000)
            .abs_diff(snapshot.estimated_focus_share_bps);
        let competition_drift_bps = observation
            .actual_competition_bps
            .min(10_000)
            .abs_diff(snapshot.estimated_competition_bps);
        if focus_share_drift_bps > self.envelope.max_focus_share_drift_bps
            || competition_drift_bps > self.envelope.max_competition_drift_bps
        {
            breach_reasons.push(AttentionRegimeShiftReason::SchemaDriftExceeded);
        }

        if !snapshot.schema_active || !snapshot.process_model_active {
            breach_reasons.push(AttentionRegimeShiftReason::SubsystemLesioned);
        }

        let within_envelope = breach_reasons.is_empty();
        let effective_tau_status = if within_envelope {
            base_tau
        } else {
            TauEpistemicStatus::Hold
        };
        AttentionRegimeVerdict {
            within_envelope,
            effective_tau_status,
            effective_tau_label: effective_tau_status.as_tau_label().to_string(),
            breach_reasons,
            focus_share_drift_bps,
            competition_drift_bps,
            max_observed_signal_noise,
        }
    }
}

/// Escopo epistemológico e estrutural do modelo interno.
///
/// Distingue explicitamente a modelagem dinâmica de processos em curso da
/// modelagem restrita a parâmetros estáticos (ex.: `noise_threshold` ou pesos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfModelScope {
    /// Modela apenas parâmetros estáticos/escalares sem rastrear fluxo de
    /// atenção, competição entre sinais ou transições de controle em curso.
    StaticParametersOnly,
    /// Modela dinamicamente o processo atencional em curso (foco ativo,
    /// competição, alocação, permanência e transições de controle).
    ProcessDynamics,
}

/// Transição de controle atencional observada ou inferida entre passos
/// consecutivos de processamento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlTransition {
    /// Nenhum sinal competitivo foi processado ainda.
    Idle,
    /// Aquisição inicial de foco sobre um sinal candidato.
    Acquire,
    /// Manutenção estável do mesmo foco com margem competitiva clara.
    Maintain,
    /// Mudança explícita de foco de um sinal anterior para um novo vencedor.
    Shift,
    /// Disputa acirrada entre sinais concorrentes (alta pressão competitiva).
    Contested,
}

/// Sinal candidato competindo por atenção em um passo de primeira ordem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompetingSignal {
    /// Identificador determinístico do sinal/passo candidato.
    pub signal_id: Digest32,
    /// Rótulo simbólico do candidato (ex.: identificador de passo do plano).
    pub label: String,
    /// Saliência de primeira ordem em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Nível de ruído local associado ao sinal (`>= 0.0`).
    pub noise_level: f64,
}

/// Observação real do processo atencional de primeira ordem entregue ao
/// contrato [`AttentionSchemaSelfModel::update_attention_schema`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttentionProcessObservation {
    /// Índice sequencial do passo no episódio.
    pub step_index: u64,
    /// Conjunto de sinais competindo por alocação neste passo.
    pub competing_signals: Vec<CompetingSignal>,
    /// Identificador do sinal efetivamente atendido pelo fluxo de primeira ordem.
    pub attended_focus_id: Digest32,
    /// Fração real de atenção alocada ao vencedor em basis points (`0..=10_000`).
    pub actual_focus_share_bps: u16,
    /// Pressão competitiva real (razão entre segundo colocado e vencedor, `0..=10_000`).
    pub actual_competition_bps: u16,
    /// Transição de controle efetivamente ocorrida no processo de primeira ordem.
    pub actual_transition: ControlTransition,
    /// Indica se a tarefa de primeira ordem ("fazer") teve êxito neste passo.
    pub first_order_task_succeeded: bool,
}

/// Instantâneo interno do Attention Schema após processar uma observação.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttentionSchemaSnapshot {
    /// Índice do passo processado.
    pub step_index: u64,
    /// Escopo estrutural efetivo do modelo (`ProcessDynamics` quando ativo).
    pub modeling_scope: SelfModelScope,
    /// Foco estimado pelo esquema atencional interno.
    pub schema_focus_id: Option<Digest32>,
    /// Fração de alocação estimada pelo esquema (`0..=10_000` bps).
    pub estimated_focus_share_bps: u16,
    /// Pressão competitiva estimada pelo esquema (`0..=10_000` bps).
    pub estimated_competition_bps: u16,
    /// Quantidade de sinais concorrentes registrados no esquema.
    pub tracked_competitors: usize,
    /// Passos consecutivos de permanência no foco atual.
    pub focus_dwell_steps: u64,
    /// Total acumulado de transições de foco rastreadas.
    pub focus_transitions_tracked: u64,
    /// Transição de controle estimada pelo modelo de processos.
    pub estimated_transition: ControlTransition,
    /// Indica se o esquema atencional estava ativo nesta atualização.
    pub schema_active: bool,
    /// Indica se o self-model de processos estava ativo nesta atualização.
    pub process_model_active: bool,
}

/// Auto-relato metacognitivo gerado a partir do Attention Schema e do
/// Self-Model de Processos ("saber" sobre o próprio estado atencional).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSelfReport {
    /// Escopo estrutural do modelo que produziu o auto-relato.
    pub modeling_scope: SelfModelScope,
    /// Foco que o sistema relata estar atendendo no momento.
    pub reported_focus_id: Option<Digest32>,
    /// Alocação de foco relatada pelo sistema (`0..=10_000` bps).
    pub reported_focus_share_bps: u16,
    /// Pressão competitiva relatada pelo sistema (`0..=10_000` bps).
    pub reported_competition_bps: u16,
    /// Transição de controle relatada pelo sistema.
    pub reported_transition: ControlTransition,
    /// Confiança metacognitiva calibrada sobre o estado do processo em curso
    /// (`None` quando o self-model de processos ou o esquema está lesionado).
    pub process_confidence_bps: Option<u16>,
    /// Indica se o esquema atencional estava ativo ao gerar o relato.
    pub schema_active: bool,
    /// Indica se o self-model de processos estava ativo ao gerar o relato.
    pub process_model_active: bool,
    /// Passos de permanência no foco relatado.
    pub reported_dwell_steps: u64,
}

/// Estado observável do subsistema AST + Self-Model de Processos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttentionSchemaStatus {
    /// Indica se o Attention Schema (AST) está ativo.
    pub attention_schema_active: bool,
    /// Indica se o Self-Model de Processos está ativo.
    pub process_self_model_active: bool,
    /// Escopo estrutural reportado pelo subsistema.
    pub modeling_scope: SelfModelScope,
    /// Quantidade total de observações de processo recebidas.
    pub updates_processed: u64,
    /// Quantidade de transições de foco rastreadas enquanto ativo.
    pub focus_transitions_tracked: u64,
    /// Permanência atual no foco rastreado.
    pub current_dwell_steps: u64,
    /// Último foco rastreado pelo esquema atencional.
    pub tracked_focus_id: Option<Digest32>,
}

/// Alvo explícito de uma chamada de lesão por hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttentionLesionTarget {
    /// Lesiona o Attention Schema (desacopla rastreamento vivo do foco/alocação).
    AttentionSchema,
    /// Lesiona o Self-Model de Processos (desacopla modelagem de transições e calibração).
    ProcessSelfModel,
}

/// Relatório determinístico retornado pelos hooks de ablação
/// [`AttentionSchemaSelfModel::lesion_attention_schema`] e
/// [`AttentionSchemaSelfModel::lesion_process_self_model`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "ACAL ablation/broadcast results must be verified fail-closed"]
pub struct AttentionLesionReport {
    /// Subsistema alvo da ablação.
    pub target: AttentionLesionTarget,
    /// `true` se a chamada desativou um subsistema previamente ativo;
    /// `false` em caso de no-op ou subsistema já lesionado.
    pub applied: bool,
    /// Estado ativo imediatamente antes da chamada.
    pub previous_active: bool,
    /// Estado ativo imediatamente após a chamada.
    pub active_now: bool,
    /// Quantidade de atualizações processadas até o momento da lesão.
    pub updates_processed: u64,
    /// Quantidade de transições de foco rastreadas até o momento da lesão.
    pub transitions_tracked_before_lesion: u64,
}

/// Contrato ablatável de Attention Schema (AST) e Self-Model de Processos
/// no protocolo ACAL (PR 3).
///
/// Cada método é explícito para permitir testes diferenciais de dissociação
/// funcional entre:
/// 1. Sistema completo (acoplado): tarefa de primeira ordem preservada + alta
///    correlação auto-relato ↔ atenção real + calibração metacognitiva ativa.
/// 2. Lesão do Attention Schema (`lesion_attention_schema`): tarefa de primeira
///    ordem preservada, correlação auto-relato ↔ atenção e calibração abolidas.
/// 3. Lesão do Self-Model de Processos (`lesion_process_self_model`): tarefa de
///    primeira ordem preservada, rastreamento de transições e calibração abolidos.
/// 4. Contraste no-op / estático: falha o contrato verificável de dissociação.
pub trait AttentionSchemaSelfModel {
    /// Atualiza o esquema atencional e o self-model de processos a partir de uma
    /// observação real do processo de primeira ordem.
    fn update_attention_schema(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> AttentionSchemaSnapshot;

    /// Emite o auto-relato metacognitivo atual sobre o processo atencional em curso.
    fn metacognitive_self_report(&self) -> ProcessSelfReport;

    /// Consulta o estado observável do Attention Schema e do Self-Model de Processos.
    fn attention_schema_status(&self) -> AttentionSchemaStatus;

    /// Abla (lesiona) o Attention Schema (AST), interrompendo o rastreamento
    /// contínuo do foco e da alocação atencional sem colapsar a primeira ordem.
    fn lesion_attention_schema(&mut self) -> AttentionLesionReport;

    /// Abla (lesiona) o Self-Model de Processos, interrompendo o rastreamento de
    /// transições de controle e a calibração metacognitiva de processos.
    fn lesion_process_self_model(&mut self) -> AttentionLesionReport;
}

/// Rastro estritamente observacional emitido pelo adaptador vivo de Attention
/// Schema (AST) e Self-Model de Processos.
///
/// Não carrega autoridade de execução ou assinatura fora do `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveAttentionTelemetryTrace {
    /// Instantâneo do esquema atencional após processar a observação viva.
    pub snapshot: AttentionSchemaSnapshot,
    /// Auto-relato metacognitivo do processo atencional em curso.
    pub self_report: ProcessSelfReport,
    /// Estado observável atual do subsistema AST + Self-Model de Processos.
    pub status: AttentionSchemaStatus,
    /// Classificação τ do rastro (`DERIVADO` por padrão; `CONFIRMADO` apenas
    /// após verificação multi-seed sobre entradas vivas do runtime).
    pub tau_status: TauEpistemicStatus,
    /// Rótulo textual canônico τ.
    pub tau_label: String,
    /// Classificação τ das constantes/critérios provisórios AST (`HIPÓTESE`).
    pub criteria_tau_status: TauEpistemicStatus,
    /// Veredito determinístico de regime-shift / OOD sobre o envelope calibrado AST.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regime_verdict: Option<AttentionRegimeVerdict>,
}

/// Adaptador de telemetria viva para o contrato ablatável AST + Self-Model de
/// Processos, expondo hooks explícitos `lesion_attention_schema` e
/// `lesion_process_self_model`.
pub trait LiveAstTelemetryAdapter {
    /// Ingere uma observação viva de sinais concorrentes do runtime e emite
    /// um [`LiveAttentionTelemetryTrace`] estritamente observacional.
    fn ingest_live_attention_observation(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> LiveAttentionTelemetryTrace;

    /// Consulta o estado observável atual do subsistema AST + Self-Model.
    fn live_attention_status(&self) -> AttentionSchemaStatus;

    /// Hook explícito de passagem para ablação do Attention Schema (AST).
    fn lesion_attention_schema(&mut self) -> AttentionLesionReport;

    /// Hook explícito de passagem para ablação do Self-Model de Processos.
    fn lesion_process_self_model(&mut self) -> AttentionLesionReport;
}

/// Contrato unificado de adaptador de telemetria viva ACAL (GWT+HOT e AST)
/// consumido por `orchestration/arkhe-runtime`, expondo explicitamente os
/// quatro hooks de ablação `lesion_*`.
pub trait LiveAcalTelemetryAdapter:
    crate::gwt_hot::LiveGwtHotTelemetryAdapter + LiveAstTelemetryAdapter
{
    /// Hook explícito de passagem para ablação do monitor metacognitivo (HOT).
    fn acal_lesion_metacognition(&mut self) -> crate::gwt_hot::LesionReport {
        crate::gwt_hot::LiveGwtHotTelemetryAdapter::lesion_metacognition(self)
    }

    /// Hook explícito de passagem para ablação do canal de broadcast (GWT).
    fn acal_lesion_broadcast(&mut self) -> crate::gwt_hot::LesionReport {
        crate::gwt_hot::LiveGwtHotTelemetryAdapter::lesion_broadcast(self)
    }

    /// Hook explícito de passagem para ablação do Attention Schema (AST).
    fn acal_lesion_attention_schema(&mut self) -> AttentionLesionReport {
        LiveAstTelemetryAdapter::lesion_attention_schema(self)
    }

    /// Hook explícito de passagem para ablação do Self-Model de Processos.
    fn acal_lesion_process_self_model(&mut self) -> AttentionLesionReport {
        LiveAstTelemetryAdapter::lesion_process_self_model(self)
    }
}

/// Métricas agregadas de uma única seed determinística em um regime
/// (acoplado, lesão AST ou lesão do self-model de processos).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeedDissociationMetrics {
    /// Seed determinística executada.
    pub seed: u64,
    /// Taxa de conclusão/acerto da tarefa de primeira ordem ("fazer") em `[0.0, 1.0]`.
    pub first_order_task_completion: f64,
    /// Correlação combinada auto-relato ↔ estado atencional real ("saber") em `[-1.0, 1.0]`.
    pub report_attention_correlation: f64,
    /// Taxa de acerto de identificação do foco ativo no auto-relato em `[0.0, 1.0]`.
    pub focus_identification_accuracy: f64,
    /// Taxa de acerto no rastreamento de transições de controle em `[0.0, 1.0]`.
    pub transition_tracking_accuracy: f64,
    /// Pontuação de calibração metacognitiva de processos (`1.0 - MAE`) em `[0.0, 1.0]`.
    pub metacognitive_calibration: f64,
}

/// Estatísticas descritivas de uma métrica ao longo das seeds determinísticas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegimeMetricStats {
    /// Quantidade de seeds avaliadas.
    pub sample_count: usize,
    /// Média amostral.
    pub mean: f64,
    /// Desvio padrão amostral (`n - 1`).
    pub std_dev: f64,
    /// Limite inferior do intervalo de confiança de 95%.
    pub ci95_low: f64,
    /// Limite superior do intervalo de confiança de 95%.
    pub ci95_high: f64,
    /// Menor valor observado.
    pub min: f64,
    /// Maior valor observado.
    pub max: f64,
}

/// Comparação estatística via teste `t` de Welch entre regime acoplado e
/// regime lesionado (`coupled.mean - lesioned.mean`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WelchComparison {
    /// Estatística descritiva do regime acoplado.
    pub coupled: RegimeMetricStats,
    /// Estatística descritiva do regime lesionado.
    pub lesioned: RegimeMetricStats,
    /// Diferença de médias (`coupled.mean - lesioned.mean`).
    pub mean_drop: f64,
    /// Estatística `t` de Welch.
    pub welch_t_statistic: f64,
    /// Graus de liberdade de Welch–Satterthwaite.
    pub welch_df: f64,
    /// Cota superior conservadora para o p-valor bilateral (`df >= 19`).
    pub p_value_upper_bound: f64,
}

/// Critérios pré-registrados (fail-closed) para validar a dissociação funcional
/// AST + Self-Model de Processos em múltiplas seeds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AstDissociationCriteria {
    /// Número mínimo obrigatório de seeds independentes (`>= MIN_BASELINE_SEEDS`).
    pub min_seeds: usize,
    /// Limite superior de p-valor para separação estatística (padrão: `0.05`).
    pub max_p_value: f64,
    /// Taxa mínima de conclusão da tarefa de primeira ordem nos dois regimes.
    pub min_first_order_completion: f64,
    /// Deriva máxima tolerada na tarefa de primeira ordem entre acoplado e lesionado.
    pub max_first_order_drift: f64,
    /// Queda mínima na correlação auto-relato ↔ atenção sob lesão.
    pub min_correlation_drop: f64,
    /// Queda mínima na calibração metacognitiva de processos sob lesão.
    pub min_calibration_drop: f64,
    /// Rótulo epistêmico τ dos limiares de critério (`HIPÓTESE`).
    pub tau_status: TauEpistemicStatus,
}

impl AstDissociationCriteria {
    /// Valida em modo fail-closed a finitude e o domínio de todos os limiares
    /// numéricos `f64` dos critérios de dissociação AST.
    pub fn validate(&self) -> Result<(), AstDissociationError> {
        if !(self.max_p_value.is_finite() && 0.0 < self.max_p_value && self.max_p_value < 1.0) {
            return Err(AstDissociationError::InvalidConfig(
                "criteria.max_p_value deve ser finito e estar no intervalo aberto (0.0, 1.0)"
                    .into(),
            ));
        }
        if !(self.min_first_order_completion.is_finite()
            && (0.0..=1.0).contains(&self.min_first_order_completion))
        {
            return Err(AstDissociationError::InvalidConfig(
                "criteria.min_first_order_completion deve ser finito e estar no intervalo [0.0, 1.0]"
                    .into(),
            ));
        }
        if !(self.max_first_order_drift.is_finite()
            && (0.0..=1.0).contains(&self.max_first_order_drift))
        {
            return Err(AstDissociationError::InvalidConfig(
                "criteria.max_first_order_drift deve ser finito e estar no intervalo [0.0, 1.0]"
                    .into(),
            ));
        }
        if !(self.min_correlation_drop.is_finite()
            && 0.0 < self.min_correlation_drop
            && self.min_correlation_drop <= 2.0)
        {
            return Err(AstDissociationError::InvalidConfig(
                "criteria.min_correlation_drop deve ser finito e estar no intervalo (0.0, 2.0]"
                    .into(),
            ));
        }
        if !(self.min_calibration_drop.is_finite()
            && 0.0 < self.min_calibration_drop
            && self.min_calibration_drop <= 1.0)
        {
            return Err(AstDissociationError::InvalidConfig(
                "criteria.min_calibration_drop deve ser finito e estar no intervalo (0.0, 1.0]"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl Default for AstDissociationCriteria {
    fn default() -> Self {
        Self {
            min_seeds: MIN_BASELINE_SEEDS,
            max_p_value: 0.05,
            min_first_order_completion: 0.85,
            max_first_order_drift: PROVISIONAL_MAX_FIRST_ORDER_DRIFT,
            min_correlation_drop: PROVISIONAL_MIN_CORRELATION_DROP,
            min_calibration_drop: PROVISIONAL_MIN_CALIBRATION_DROP,
            tau_status: TauEpistemicStatus::Hipotese,
        }
    }
}

/// Configuração determinística da simulação multi-seed de dissociação AST.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AstDissociationConfig {
    /// Quantidade de seeds determinísticas (`>= MIN_BASELINE_SEEDS`).
    pub seed_count: usize,
    /// Seed inicial da sequência determinística.
    pub initial_seed: u64,
    /// Passos por episódio em cada seed.
    pub steps_per_seed: usize,
    /// Critérios pré-registrados aplicados em modo fail-closed.
    pub criteria: AstDissociationCriteria,
}

impl AstDissociationConfig {
    /// Configuração canônica reproduzível (`n = 32` seeds, `24` passos/seed).
    pub fn canonical() -> Self {
        Self {
            seed_count: CANONICAL_AST_SEEDS,
            initial_seed: 101,
            steps_per_seed: CANONICAL_EPISODE_STEPS,
            criteria: AstDissociationCriteria::default(),
        }
    }

    /// Valida a configuração em modo fail-closed.
    pub fn validate(&self) -> Result<(), AstDissociationError> {
        let required = self.criteria.min_seeds.max(MIN_BASELINE_SEEDS);
        if self.seed_count < required {
            return Err(AstDissociationError::InsufficientSeeds {
                observed: self.seed_count,
                required,
            });
        }
        if self.steps_per_seed < 8 {
            return Err(AstDissociationError::InvalidConfig(
                "steps_per_seed deve ser >= 8 para medir correlação e transições".into(),
            ));
        }
        self.criteria.validate()?;
        Ok(())
    }
}

impl Default for AstDissociationConfig {
    fn default() -> Self {
        Self::canonical()
    }
}

/// Erro fail-closed da avaliação de dissociação funcional AST + Self-Model.
#[derive(Debug, Clone, PartialEq)]
pub enum AstDissociationError {
    /// Quantidade de seeds inferior ao mínimo obrigatório (`MIN_BASELINE_SEEDS`).
    InsufficientSeeds { observed: usize, required: usize },
    /// Parâmetro de configuração inválido ou não finito.
    InvalidConfig(String),
    /// Dissociação funcional não observada ou critério de falsificação violado.
    DissociationFailed(String),
}

impl fmt::Display for AstDissociationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AstDissociationError::InsufficientSeeds { observed, required } => write!(
                f,
                "número insuficiente de seeds para avaliação AST: observado={observed}, mínimo={required}"
            ),
            AstDissociationError::InvalidConfig(msg) => {
                write!(f, "configuração inválida para avaliação AST: {msg}")
            }
            AstDissociationError::DissociationFailed(msg) => {
                write!(f, "dissociação funcional AST não satisfeita: {msg}")
            }
        }
    }
}

impl std::error::Error for AstDissociationError {}

/// Relatório auditável da dissociação funcional multi-seed entre regime
/// acoplado e regime lesionado (AST ou Self-Model de Processos).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AstDissociationReport {
    /// Quantidade de seeds determinísticas executadas.
    pub seed_count: usize,
    /// Estatísticas de conclusão da tarefa de primeira ordem no regime acoplado.
    pub first_order_coupled: RegimeMetricStats,
    /// Estatísticas de conclusão da tarefa de primeira ordem no regime lesionado.
    pub first_order_lesioned: RegimeMetricStats,
    /// Diferença absoluta de desempenho de primeira ordem (`|coupled - lesioned|`).
    pub first_order_abs_drift: f64,
    /// Comparação Welch da correlação auto-relato ↔ estado atencional real.
    pub correlation_comparison: WelchComparison,
    /// Comparação Welch da calibração metacognitiva de processos.
    pub calibration_comparison: WelchComparison,
    /// Comparação descritiva do rastreamento de transições de controle.
    pub transition_accuracy_coupled: RegimeMetricStats,
    /// Estatísticas do rastreamento de transições de controle no regime lesionado.
    pub transition_accuracy_lesioned: RegimeMetricStats,
    /// Indica se todos os critérios pré-registrados de dissociação passaram.
    pub dissociation_confirmed: bool,
    /// Critérios aplicados na avaliação.
    pub criteria: AstDissociationCriteria,
    /// Classificação τ dos resultados estatísticos (`DERIVADO` em simulação em memória).
    pub tau_status: TauEpistemicStatus,
    /// Classificação τ dos limiares de critério (`HIPÓTESE`).
    pub criteria_tau_status: TauEpistemicStatus,
}

/// Calcula a correlação de Pearson entre duas séries finitas; retorna `0.0`
/// quando qualquer série tem variância nula ou menos de 2 pontos.
pub fn pearson_correlation(xs: &[f64], ys: &[f64]) -> f64 {
    if xs.len() != ys.len() || xs.len() < 2 {
        return 0.0;
    }
    let n = xs.len() as f64;
    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_y = ys.iter().sum::<f64>() / n;
    let mut cov = 0.0_f64;
    let mut var_x = 0.0_f64;
    let mut var_y = 0.0_f64;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return 0.0;
        }
        let dx = x - mean_x;
        let dy = y - mean_y;
        cov += dx * dy;
        var_x += dx * dx;
        var_y += dy * dy;
    }
    let denom = (var_x * var_y).sqrt();
    if !denom.is_finite() || denom <= 1e-12 {
        return 0.0;
    }
    (cov / denom).clamp(-1.0, 1.0)
}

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

fn compute_metric_stats(
    samples: &[f64],
    label: &str,
) -> Result<RegimeMetricStats, AstDissociationError> {
    if samples.len() < 2 {
        return Err(AstDissociationError::InvalidConfig(format!(
            "amostras insuficientes para '{label}'"
        )));
    }
    let mut sum = 0.0_f64;
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    for &v in samples {
        if !v.is_finite() {
            return Err(AstDissociationError::DissociationFailed(format!(
                "amostra não finita detectada em '{label}'"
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
    let half_ci = t_critical_95_conservative(samples.len() - 1) * se;

    Ok(RegimeMetricStats {
        sample_count: samples.len(),
        mean,
        std_dev,
        ci95_low: mean - half_ci,
        ci95_high: mean + half_ci,
        min,
        max,
    })
}

fn compute_welch_drop(
    coupled_samples: &[f64],
    lesioned_samples: &[f64],
    label: &str,
) -> Result<WelchComparison, AstDissociationError> {
    let coupled = compute_metric_stats(coupled_samples, &format!("{label}_coupled"))?;
    let lesioned = compute_metric_stats(lesioned_samples, &format!("{label}_lesioned"))?;
    let n_c = coupled.sample_count as f64;
    let n_l = lesioned.sample_count as f64;
    let var_c_over_n = (coupled.std_dev * coupled.std_dev) / n_c;
    let var_l_over_n = (lesioned.std_dev * lesioned.std_dev) / n_l;
    let se_diff = (var_c_over_n + var_l_over_n).sqrt();
    let mean_drop = coupled.mean - lesioned.mean;

    if !se_diff.is_finite() || se_diff <= 1e-12 {
        return Err(AstDissociationError::DissociationFailed(format!(
            "variância degenerada em '{label}' impede teste t de Welch (mean_drop={mean_drop:.6})"
        )));
    }

    let welch_t_statistic = mean_drop / se_diff;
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

    Ok(WelchComparison {
        coupled,
        lesioned,
        mean_drop,
        welch_t_statistic,
        welch_df,
        p_value_upper_bound,
    })
}

impl AstDissociationReport {
    /// Avalia em modo fail-closed a dissociação funcional multi-seed entre o
    /// regime acoplado e o regime lesionado.
    ///
    /// Exige simultaneamente:
    /// 1. `n >= max(criteria.min_seeds, MIN_BASELINE_SEEDS)` seeds pareadas;
    /// 2. Preservação da tarefa de primeira ordem ("fazer") em ambos os regimes
    ///    sem colapso (`abs_drift <= criteria.max_first_order_drift`);
    /// 3. Degradação estatisticamente significativa (`p < criteria.max_p_value`)
    ///    da correlação auto-relato ↔ atenção e da calibração metacognitiva de
    ///    processos ("saber") sob lesão.
    pub fn from_paired_seed_metrics(
        coupled: &[SeedDissociationMetrics],
        lesioned: &[SeedDissociationMetrics],
        criteria: &AstDissociationCriteria,
    ) -> Result<Self, AstDissociationError> {
        criteria.validate()?;
        let required = criteria.min_seeds.max(MIN_BASELINE_SEEDS);
        if coupled.len() != lesioned.len() {
            return Err(AstDissociationError::InvalidConfig(
                "métricas pareadas dos regimes acoplado e lesionado devem ter o mesmo tamanho"
                    .into(),
            ));
        }
        if coupled.len() < required {
            return Err(AstDissociationError::InsufficientSeeds {
                observed: coupled.len(),
                required,
            });
        }

        let fo_c: Vec<f64> = coupled
            .iter()
            .map(|m| m.first_order_task_completion)
            .collect();
        let fo_l: Vec<f64> = lesioned
            .iter()
            .map(|m| m.first_order_task_completion)
            .collect();
        let corr_c: Vec<f64> = coupled
            .iter()
            .map(|m| m.report_attention_correlation)
            .collect();
        let corr_l: Vec<f64> = lesioned
            .iter()
            .map(|m| m.report_attention_correlation)
            .collect();
        let cal_c: Vec<f64> = coupled
            .iter()
            .map(|m| m.metacognitive_calibration)
            .collect();
        let cal_l: Vec<f64> = lesioned
            .iter()
            .map(|m| m.metacognitive_calibration)
            .collect();
        let tr_c: Vec<f64> = coupled
            .iter()
            .map(|m| m.transition_tracking_accuracy)
            .collect();
        let tr_l: Vec<f64> = lesioned
            .iter()
            .map(|m| m.transition_tracking_accuracy)
            .collect();

        let first_order_coupled = compute_metric_stats(&fo_c, "first_order_coupled")?;
        let first_order_lesioned = compute_metric_stats(&fo_l, "first_order_lesioned")?;
        let first_order_abs_drift = (first_order_coupled.mean - first_order_lesioned.mean).abs();

        let correlation_comparison = compute_welch_drop(&corr_c, &corr_l, "correlation")?;
        let calibration_comparison = compute_welch_drop(&cal_c, &cal_l, "calibration")?;
        let transition_accuracy_coupled = compute_metric_stats(&tr_c, "transition_coupled")?;
        let transition_accuracy_lesioned = compute_metric_stats(&tr_l, "transition_lesioned")?;

        if first_order_coupled.mean < criteria.min_first_order_completion
            || first_order_lesioned.mean < criteria.min_first_order_completion
        {
            return Err(AstDissociationError::DissociationFailed(format!(
                "tarefa de primeira ordem colapsou: coupled={:.4}, lesioned={:.4}, mínimo={:.4}",
                first_order_coupled.mean,
                first_order_lesioned.mean,
                criteria.min_first_order_completion
            )));
        }
        if first_order_abs_drift > criteria.max_first_order_drift {
            return Err(AstDissociationError::DissociationFailed(format!(
                "deriva excessiva na tarefa de primeira ordem: abs_drift={first_order_abs_drift:.4} > {:.4}",
                criteria.max_first_order_drift
            )));
        }
        if correlation_comparison.mean_drop < criteria.min_correlation_drop
            || correlation_comparison.p_value_upper_bound >= criteria.max_p_value
        {
            return Err(AstDissociationError::DissociationFailed(format!(
                "separação insuficiente na correlação auto-relato ↔ atenção: drop={:.4} (mín {:.4}), t={:.4}, p_upper={:.6}",
                correlation_comparison.mean_drop,
                criteria.min_correlation_drop,
                correlation_comparison.welch_t_statistic,
                correlation_comparison.p_value_upper_bound
            )));
        }
        if calibration_comparison.mean_drop < criteria.min_calibration_drop
            || calibration_comparison.p_value_upper_bound >= criteria.max_p_value
        {
            return Err(AstDissociationError::DissociationFailed(format!(
                "separação insuficiente na calibração metacognitiva: drop={:.4} (mín {:.4}), t={:.4}, p_upper={:.6}",
                calibration_comparison.mean_drop,
                criteria.min_calibration_drop,
                calibration_comparison.welch_t_statistic,
                calibration_comparison.p_value_upper_bound
            )));
        }

        Ok(Self {
            seed_count: coupled.len(),
            first_order_coupled,
            first_order_lesioned,
            first_order_abs_drift,
            correlation_comparison,
            calibration_comparison,
            transition_accuracy_coupled,
            transition_accuracy_lesioned,
            dissociation_confirmed: true,
            criteria: criteria.clone(),
            tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
            criteria_tau_status: criteria.tau_status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_signal(tag: &[u8], salience_bps: u16, noise_level: f64) -> CompetingSignal {
        CompetingSignal {
            signal_id: Digest32::blake3(b"TEST:AST:OOD:SIGNAL:v1\0", tag),
            label: String::from_utf8_lossy(tag).into_owned(),
            salience_bps,
            noise_level,
        }
    }

    fn sample_observation_and_snapshot(
        signals: Vec<CompetingSignal>,
        actual_focus_share_bps: u16,
        estimated_focus_share_bps: u16,
        actual_competition_bps: u16,
        estimated_competition_bps: u16,
        schema_active: bool,
        process_model_active: bool,
    ) -> (AttentionProcessObservation, AttentionSchemaSnapshot) {
        let focus_id = signals
            .first()
            .map(|s| s.signal_id)
            .unwrap_or_else(|| Digest32::blake3(b"TEST:AST:OOD:FOCUS:v1\0", b"default"));
        let obs = AttentionProcessObservation {
            step_index: 1,
            competing_signals: signals.clone(),
            attended_focus_id: focus_id,
            actual_focus_share_bps,
            actual_competition_bps,
            actual_transition: ControlTransition::Maintain,
            first_order_task_succeeded: true,
        };
        let snap = AttentionSchemaSnapshot {
            step_index: 1,
            modeling_scope: if schema_active && process_model_active {
                SelfModelScope::ProcessDynamics
            } else {
                SelfModelScope::StaticParametersOnly
            },
            schema_focus_id: Some(focus_id),
            estimated_focus_share_bps,
            estimated_competition_bps,
            tracked_competitors: signals.len(),
            focus_dwell_steps: 2,
            focus_transitions_tracked: 1,
            estimated_transition: ControlTransition::Maintain,
            schema_active,
            process_model_active,
        };
        (obs, snap)
    }

    #[test]
    fn attention_regime_detector_downgrades_tau_to_hold_on_ood_noise_drift_and_saturation() {
        let detector = CalibratedAttentionRegimeDetector::default();

        // 1. Dentro do envelope calibrado: preserva base_tau sem rebaixamento.
        let (ok_obs, ok_snap) = sample_observation_and_snapshot(
            vec![sample_signal(b"s1", 8_000, 0.12)],
            7_500,
            7_200,
            2_000,
            2_100,
            true,
            true,
        );
        let ok_verdict = detector.evaluate_regime_shift(
            &ok_obs,
            &ok_snap,
            TauEpistemicStatus::ConfirmadoRuntimeVerificado,
        );
        assert!(ok_verdict.within_envelope);
        assert!(ok_verdict.breach_reasons.is_empty());
        assert_eq!(
            ok_verdict.effective_tau_status,
            TauEpistemicStatus::ConfirmadoRuntimeVerificado
        );
        assert_eq!(ok_verdict.effective_tau_label, "CONFIRMADO");

        // 2. Ruído OOD (acima do envelope e não finito) -> rebaixa para HOLD.
        for bad_noise in [PROVISIONAL_OOD_MAX_SIGNAL_NOISE + 0.15, f64::NAN, -0.05] {
            let (obs, snap) = sample_observation_and_snapshot(
                vec![sample_signal(b"ood-noise", 8_000, bad_noise)],
                7_500,
                7_500,
                2_000,
                2_000,
                true,
                true,
            );
            let verdict = detector.evaluate_regime_shift(
                &obs,
                &snap,
                TauEpistemicStatus::ConfirmadoRuntimeVerificado,
            );
            assert!(!verdict.within_envelope);
            assert_eq!(verdict.effective_tau_status, TauEpistemicStatus::Hold);
            assert_eq!(verdict.effective_tau_label, "HOLD");
            assert!(verdict
                .breach_reasons
                .contains(&AttentionRegimeShiftReason::SignalNoiseOutOfEnvelope));
        }

        // 3. Deriva excessiva entre observação real e estimativa do esquema -> HOLD.
        let (drift_obs, drift_snap) = sample_observation_and_snapshot(
            vec![sample_signal(b"drift", 8_000, 0.10)],
            9_000,
            4_000,
            2_000,
            2_000,
            true,
            true,
        );
        let drift_verdict = detector.evaluate_regime_shift(
            &drift_obs,
            &drift_snap,
            TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        );
        assert!(!drift_verdict.within_envelope);
        assert_eq!(drift_verdict.effective_tau_status, TauEpistemicStatus::Hold);
        assert_eq!(drift_verdict.effective_tau_label, "HOLD");
        assert!(drift_verdict
            .breach_reasons
            .contains(&AttentionRegimeShiftReason::SchemaDriftExceeded));

        // 4. Saturação de sinais concorrentes (> max_competing_signals) -> HOLD.
        let saturated_signals: Vec<CompetingSignal> = (0..=PROVISIONAL_OOD_MAX_COMPETING_SIGNALS)
            .map(|i| sample_signal(format!("sat-{i}").as_bytes(), 5_000, 0.05))
            .collect();
        let (sat_obs, sat_snap) = sample_observation_and_snapshot(
            saturated_signals,
            6_000,
            6_000,
            3_000,
            3_000,
            true,
            true,
        );
        let sat_verdict = detector.evaluate_regime_shift(
            &sat_obs,
            &sat_snap,
            TauEpistemicStatus::ConfirmadoRuntimeVerificado,
        );
        assert!(!sat_verdict.within_envelope);
        assert_eq!(sat_verdict.effective_tau_status, TauEpistemicStatus::Hold);
        assert!(sat_verdict
            .breach_reasons
            .contains(&AttentionRegimeShiftReason::SignalCardinalityOutOfEnvelope));

        // 5. Subsistema lesionado -> HOLD (nunca aprovação silenciosa).
        let (lesion_obs, lesion_snap) = sample_observation_and_snapshot(
            vec![sample_signal(b"lesioned", 8_000, 0.05)],
            7_500,
            7_500,
            2_000,
            2_000,
            false,
            true,
        );
        let lesion_verdict = detector.evaluate_regime_shift(
            &lesion_obs,
            &lesion_snap,
            TauEpistemicStatus::ConfirmadoRuntimeVerificado,
        );
        assert!(!lesion_verdict.within_envelope);
        assert_eq!(
            lesion_verdict.effective_tau_status,
            TauEpistemicStatus::Hold
        );
        assert!(lesion_verdict
            .breach_reasons
            .contains(&AttentionRegimeShiftReason::SubsystemLesioned));
    }
}
