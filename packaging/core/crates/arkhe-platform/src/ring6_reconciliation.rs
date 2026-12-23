//! Conciliação financeira Ring 6 e máquina de estados de dunning (`M-S22` a `M-S25`).
//!
//! Define os contratos canônicos e invariantes fail-closed para:
//! - Janela de idempotência de 24h do Stripe com chave `SINGLE_USE` e decisão `Candidate Act` (`M-S23`);
//! - Conciliação automática de Pix Automático somente após 21h BRT e roteamento de eventos MED 2.0 para `G0` (`M-S22`, `M-S24`);
//! - Bloqueio de dunning enquanto houver pendência não reconciliada no Ring 6 e separação explícita entre churn voluntário e involuntário (`M-S24`);
//! - Política de validação de soma líquida em split multi-sink antes da finalização (`M-S25`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Janela máxima de reutilização da chave `SINGLE_USE` no Stripe (24 horas em segundos, `M-S23`).
pub const STRIPE_IDEMPOTENCY_WINDOW_SECS: i64 = 24 * 60 * 60;

/// Hora de corte obrigatória (21h00 BRT / `UTC-3`) para conciliação automática de Pix Automático (`M-S22`).
pub const PIX_AUTOMATICO_CUTOFF_HOUR_BRT: u32 = 21;

/// Deslocamento fixo de Brasília (`UTC-3`, em segundos) utilizado nas janelas de liquidação do BCB.
pub const BRT_UTC_OFFSET_SECS: i32 = -3 * 60 * 60;

/// Destino de reentrada no gate de governança quando ocorre evento MED 2.0 sem chargeback (`M-S24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateReentryTarget {
    /// Gate inicial `G0` para reavaliação completa de risco e liquidação.
    G0,
}

/// Classificação explícita de churn (`M-S24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChurnReason {
    /// Cancelamento iniciado explicitamente pelo cliente ou tenant.
    Voluntary,
    /// Encerramento decorrente de falha de cobrança após conciliação Ring 6 e esgotamento do dunning.
    Involuntary,
}

/// Estado da máquina de dunning de um tenant (`M-S24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DunningState {
    /// Assinatura adimplente, sem ciclo de dunning ativo.
    Active,
    /// Dunning bloqueado enquanto existir pendência não reconciliada no Ring 6.
    BlockedPendingRing6 {
        pending_reconciliation_ids: Vec<String>,
    },
    /// Ciclo de dunning em andamento após liberação da conciliação Ring 6.
    InProgress {
        attempt: u32,
        last_failure_at: DateTime<Utc>,
    },
    /// Período de carência antes da finalização de churn involuntário.
    GracePeriod { expires_at: DateTime<Utc> },
    /// Assinatura encerrada com separação explícita entre churn voluntário e involuntário.
    Churned {
        reason: ChurnReason,
        churned_at: DateTime<Utc>,
    },
}

/// Resumo agregado da separação de churn voluntário e involuntário (`M-S24`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChurnSplitSummary {
    pub voluntary: usize,
    pub involuntary: usize,
}

/// Decisão de gate (`Candidate Act`) que autoriza uma tentativa de cobrança Stripe com chave `SINGLE_USE` (`M-S23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateActDecision {
    pub act_id: String,
    pub gate_approved: bool,
    pub single_use_key: String,
    pub issued_at: DateTime<Utc>,
}

/// Registro ativo de tentativa Stripe vinculado a uma fatura e à sua janela de 24h (`M-S23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StripeAttemptRecord {
    pub invoice_id: String,
    pub tenant_id: String,
    pub act_id: String,
    pub single_use_key: String,
    pub first_attempted_at: DateTime<Utc>,
    pub attempt_count: u32,
}

/// Resultado da avaliação de retry Stripe frente à janela de 24h (`M-S23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StripeRetryDecision {
    /// Retry dentro da janela de 24h: reutiliza a mesma chave `SINGLE_USE` e o `Candidate Act` original.
    ReuseExistingKey {
        single_use_key: String,
        act_id: String,
        attempt_number: u32,
    },
    /// Retry após 24h autorizado mediante nova chave `SINGLE_USE` e nova decisão de gate (`Candidate Act`).
    AuthorizedWithNewKey {
        single_use_key: String,
        act_id: String,
        superseded_key: String,
        attempt_number: u32,
    },
}

/// Evento de conciliação do trilho Pix Automático ou devolução MED 2.0 (`M-S22`, `M-S24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixReconciliationEvent {
    /// Liquidação ou não liquidação de cobrança do Pix Automático sujeita à janela obrigatória pós-21h BRT.
    AutomaticoSettlement {
        reconciliation_id: String,
        tenant_id: String,
        end_to_end_id: String,
        amount_minor: i64,
        settled: bool,
    },
    /// Evento de Mecanismo Especial de Devolução (MED 2.0), sem chargeback, exigindo reentrada em `G0`.
    Med2Return {
        reconciliation_id: String,
        tenant_id: String,
        end_to_end_id: String,
        med_protocol_id: String,
        amount_minor: i64,
        reason: String,
    },
}

/// Resultado da avaliação de um evento Pix no Ring 6 (`M-S22`, `M-S24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixReconciliationOutcome {
    /// Conciliação automática adiada porque o horário atual ainda não ultrapassou 21h00 BRT.
    DeferredUntilAfter21h {
        reconciliation_id: String,
        evaluated_at: DateTime<Utc>,
    },
    /// Liquidação Pix Automático conciliada com sucesso após 21h BRT.
    Reconciled {
        reconciliation_id: String,
        end_to_end_id: String,
        amount_minor: i64,
        reconciled_at: DateTime<Utc>,
    },
    /// Janela pós-21h encerrada sem liquidação: pendência encerrada como não liquidada para liberar dunning.
    UnsettledAfterCutoff {
        reconciliation_id: String,
        end_to_end_id: String,
        reconciled_at: DateTime<Utc>,
    },
    /// Evento MED 2.0 roteado para reentrada no gate `G0` sem tratamento como chargeback.
    RoutedToG0 {
        reconciliation_id: String,
        med_protocol_id: String,
        end_to_end_id: String,
        target_gate: GateReentryTarget,
        is_chargeback: bool,
        routed_at: DateTime<Utc>,
    },
}

/// Alocação individual de destino (sink) em um split financeiro multi-sink (`M-S25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkAllocation {
    pub sink_id: String,
    pub amount_minor: i64,
}

/// Política de validação de soma líquida para split multi-sink antes da finalização (`M-S25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSinkSplitPolicy {
    /// Exige ao menos um sink de destino na distribuição líquida.
    pub require_non_empty_sinks: bool,
    /// Rejeita sinks duplicados na mesma instrução de split.
    pub reject_duplicate_sinks: bool,
    /// Permite ou proíbe alocações zeradas (`amount_minor == 0`).
    pub allow_zero_allocation: bool,
}

impl Default for MultiSinkSplitPolicy {
    fn default() -> Self {
        Self {
            require_non_empty_sinks: true,
            reject_duplicate_sinks: true,
            allow_zero_allocation: false,
        }
    }
}

/// Recibo de split multi-sink validado e finalizado (`M-S25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedMultiSinkSplit {
    pub settlement_id: String,
    pub tenant_id: String,
    pub gross_amount_minor: i64,
    pub fees_minor: i64,
    pub net_amount_minor: i64,
    pub allocations: Vec<SinkAllocation>,
}

/// Erros fail-closed da conciliação Ring 6, dunning e split multi-sink (`M-S22` a `M-S25`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ring6Error {
    /// Campo obrigatório vazio ou inválido.
    InvalidInput(String),
    /// Relógio retrocedeu em relação ao carimbo de tempo registrado.
    ClockSkew {
        recorded_at: DateTime<Utc>,
        attempted_at: DateTime<Utc>,
    },
    /// Tentativa de fatura não encontrada no registrador Stripe.
    StripeAttemptNotFound { invoice_id: String },
    /// Chave `SINGLE_USE` diferente da chave ativa dentro da janela de 24h.
    SingleUseKeyMismatch {
        expected_key: String,
        provided_key: String,
    },
    /// Replay bloqueado com chave `SINGLE_USE` expirada após a janela de 24h.
    ExpiredSingleUseKeyReplayBlocked {
        expired_key: String,
        elapsed_secs: i64,
    },
    /// Retry após 24h exige nova decisão de gate (`Candidate Act`) e nova chave `SINGLE_USE`.
    NewGateDecisionRequired {
        expired_key: String,
        elapsed_secs: i64,
    },
    /// Decisão de gate (`Candidate Act`) não foi aprovada.
    GateDecisionNotApproved { act_id: String },
    /// Decisão de gate (`Candidate Act`) já foi utilizada anteriormente.
    GateDecisionReused { act_id: String },
    /// Dunning bloqueado enquanto houver pendência não reconciliada no Ring 6.
    DunningBlockedByPendingReconciliation {
        tenant_id: String,
        pending_ids: Vec<String>,
    },
    /// Transição inválida da máquina de estados de dunning.
    InvalidDunningTransition { tenant_id: String, reason: String },
    /// Divergência na invariante de soma líquida do split multi-sink antes da finalização.
    MultiSinkNetSumMismatch {
        gross_amount_minor: i64,
        fees_minor: i64,
        expected_net_minor: i64,
        allocated_sum_minor: i64,
    },
    /// Erro de validação estrutural na política de split multi-sink.
    InvalidMultiSinkSplit(String),
    /// Tentativa de finalizar novamente um split multi-sink já liquidado.
    DuplicateSettlementFinalization { settlement_id: String },
}

impl fmt::Display for Ring6Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "entrada inválida no Ring 6: {msg}"),
            Self::ClockSkew {
                recorded_at,
                attempted_at,
            } => write!(
                f,
                "desvio de relógio detectado: tentativa em {attempted_at} anterior ao registro {recorded_at}"
            ),
            Self::StripeAttemptNotFound { invoice_id } => {
                write!(f, "tentativa Stripe não encontrada para fatura '{invoice_id}'")
            }
            Self::SingleUseKeyMismatch {
                expected_key,
                provided_key,
            } => write!(
                f,
                "chave SINGLE_USE divergente dentro da janela de 24h: esperada '{expected_key}', recebida '{provided_key}'"
            ),
            Self::ExpiredSingleUseKeyReplayBlocked {
                expired_key,
                elapsed_secs,
            } => write!(
                f,
                "replay bloqueado com chave SINGLE_USE expirada '{expired_key}' após {elapsed_secs}s (> 24h)"
            ),
            Self::NewGateDecisionRequired {
                expired_key,
                elapsed_secs,
            } => write!(
                f,
                "retry após {elapsed_secs}s (> 24h) exige nova chave SINGLE_USE e nova decisão de gate (Candidate Act); chave '{expired_key}' expirou"
            ),
            Self::GateDecisionNotApproved { act_id } => {
                write!(f, "decisão de gate (Candidate Act) '{act_id}' não aprovada")
            }
            Self::GateDecisionReused { act_id } => write!(
                f,
                "decisão de gate (Candidate Act) '{act_id}' já foi consumida"
            ),
            Self::DunningBlockedByPendingReconciliation {
                tenant_id,
                pending_ids,
            } => write!(
                f,
                "dunning bloqueado para tenant '{tenant_id}' devido a pendências não reconciliadas no Ring 6: {}",
                pending_ids.join(", ")
            ),
            Self::InvalidDunningTransition { tenant_id, reason } => write!(
                f,
                "transição inválida de dunning para tenant '{tenant_id}': {reason}"
            ),
            Self::MultiSinkNetSumMismatch {
                gross_amount_minor,
                fees_minor,
                expected_net_minor,
                allocated_sum_minor,
            } => write!(
                f,
                "violação de soma líquida no split multi-sink: bruto={gross_amount_minor}, taxas={fees_minor}, líquido esperado={expected_net_minor}, soma alocada={allocated_sum_minor}"
            ),
            Self::InvalidMultiSinkSplit(msg) => write!(f, "split multi-sink inválido: {msg}"),
            Self::DuplicateSettlementFinalization { settlement_id } => write!(
                f,
                "liquidação multi-sink '{settlement_id}' já foi finalizada"
            ),
        }
    }
}

impl std::error::Error for Ring6Error {}

impl MultiSinkSplitPolicy {
    /// Valida de forma fail-closed a invariante de soma líquida antes da finalização (`M-S25`).
    pub fn validate_net_sum(
        &self,
        _gross_amount_minor: i64,
        _fees_minor: i64,
        _allocations: &[SinkAllocation],
    ) -> Result<i64, Ring6Error> {
        unimplemented!(
            "implementação de MultiSinkSplitPolicy::validate_net_sum será entregue no Commit 2"
        )
    }
}

/// Conciliador financeiro Ring 6 e máquina de estados de dunning (`M-S22` a `M-S25`).
#[derive(Debug, Clone, Default)]
pub struct Ring6Reconciler {
    #[allow(dead_code)]
    split_policy: MultiSinkSplitPolicy,
    #[allow(dead_code)]
    stripe_attempts: BTreeMap<String, StripeAttemptRecord>,
    #[allow(dead_code)]
    expired_single_use_keys: BTreeSet<String>,
    #[allow(dead_code)]
    consumed_act_ids: BTreeSet<String>,
    #[allow(dead_code)]
    pending_reconciliations: BTreeMap<String, BTreeSet<String>>,
    #[allow(dead_code)]
    dunning_states: BTreeMap<String, DunningState>,
    #[allow(dead_code)]
    finalized_splits: BTreeMap<String, FinalizedMultiSinkSplit>,
}

impl Ring6Reconciler {
    /// Cria um conciliador Ring 6 com a política de split multi-sink informada.
    pub fn new(split_policy: MultiSinkSplitPolicy) -> Self {
        Self {
            split_policy,
            ..Self::default()
        }
    }

    /// Retorna a política de split multi-sink configurada.
    pub fn split_policy(&self) -> &MultiSinkSplitPolicy {
        &self.split_policy
    }

    /// Registra uma pendência financeira não reconciliada no Ring 6 para o tenant.
    pub fn register_pending_reconciliation(
        &mut self,
        _tenant_id: &str,
        _reconciliation_id: &str,
    ) -> Result<(), Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Marca uma pendência Ring 6 como reconciliada e desbloqueia o dunning caso não restem pendências.
    pub fn resolve_pending_reconciliation(
        &mut self,
        _tenant_id: &str,
        _reconciliation_id: &str,
    ) -> Result<bool, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Indica se o tenant possui pendências não reconciliadas no Ring 6.
    pub fn has_pending_reconciliation(&self, _tenant_id: &str) -> bool {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Retorna os identificadores das pendências Ring 6 abertas para o tenant.
    pub fn pending_reconciliations(&self, _tenant_id: &str) -> Vec<String> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Registra a tentativa inicial de cobrança Stripe vinculada a uma decisão `Candidate Act` e chave `SINGLE_USE` (`M-S23`).
    pub fn register_stripe_attempt(
        &mut self,
        _tenant_id: &str,
        _invoice_id: &str,
        _decision: CandidateActDecision,
        _attempted_at: DateTime<Utc>,
    ) -> Result<StripeAttemptRecord, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Avalia um retry Stripe respeitando estritamente a janela de 24h e o bloqueio de replay (`M-S23`).
    pub fn evaluate_stripe_retry(
        &mut self,
        _invoice_id: &str,
        _attempted_key: &str,
        _now: DateTime<Utc>,
        _new_gate_decision: Option<CandidateActDecision>,
    ) -> Result<StripeRetryDecision, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Verifica se o instante informado ultrapassou a janela de corte obrigatória das 21h00 BRT (`M-S22`).
    pub fn is_after_pix_21h_cutoff(_at: DateTime<Utc>) -> bool {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Processa conciliação de Pix Automático (somente pós-21h BRT) e roteamento MED 2.0 para `G0` (`M-S22`, `M-S24`).
    pub fn process_pix_event(
        &mut self,
        _event: PixReconciliationEvent,
        _evaluated_at: DateTime<Utc>,
    ) -> Result<PixReconciliationOutcome, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Retorna o estado atual de dunning do tenant (`M-S24`).
    pub fn dunning_state(&self, _tenant_id: &str) -> DunningState {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Avança a máquina de dunning após falha de pagamento; bloqueia se houver pendência no Ring 6 (`M-S24`).
    pub fn advance_dunning(
        &mut self,
        _tenant_id: &str,
        _failed_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Move o tenant em dunning para período de carência (`GracePeriod`) antes do churn involuntário (`M-S24`).
    pub fn enter_grace_period(
        &mut self,
        _tenant_id: &str,
        _expires_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Recupera o tenant para `DunningState::Active` após pagamento confirmado e reconciliado (`M-S24`).
    pub fn recover_dunning(&mut self, _tenant_id: &str) -> Result<DunningState, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Registra cancelamento voluntário explícito pelo cliente (`ChurnReason::Voluntary`, `M-S24`).
    pub fn record_voluntary_churn(
        &mut self,
        _tenant_id: &str,
        _churned_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Finaliza churn involuntário após reconciliação Ring 6 e progressão do dunning (`ChurnReason::Involuntary`, `M-S24`).
    pub fn finalize_involuntary_churn(
        &mut self,
        _tenant_id: &str,
        _churned_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Retorna o resumo agregado de separação entre churn voluntário e involuntário (`M-S24`).
    pub fn churn_split_summary(&self) -> ChurnSplitSummary {
        unimplemented!("implementação será entregue no Commit 2")
    }

    /// Valida a soma líquida multi-sink e finaliza a liquidação de forma idempotente (`M-S25`).
    pub fn finalize_multi_sink_split(
        &mut self,
        _tenant_id: &str,
        _settlement_id: &str,
        _gross_amount_minor: i64,
        _fees_minor: i64,
        _allocations: Vec<SinkAllocation>,
    ) -> Result<FinalizedMultiSinkSplit, Ring6Error> {
        unimplemented!("implementação será entregue no Commit 2")
    }
}
