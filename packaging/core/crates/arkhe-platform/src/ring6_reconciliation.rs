//! Conciliação financeira Ring 6 e máquina de estados de dunning (`M-S22` a `M-S25`).
//!
//! Define os contratos canônicos e invariantes fail-closed para:
//! - Janela de idempotência de 24h do Stripe com chave `SINGLE_USE` e decisão `Candidate Act` (`M-S23`);
//! - Conciliação automática de Pix Automático somente após 21h BRT e roteamento de eventos MED 2.0 para `G0` (`M-S22`, `M-S24`);
//! - Bloqueio de dunning enquanto houver pendência não reconciliada no Ring 6 e separação explícita entre churn voluntário e involuntário (`M-S24`);
//! - Política de validação de soma líquida em split multi-sink antes da finalização (`M-S25`).

use chrono::{DateTime, FixedOffset, NaiveTime, Utc};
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ChurnSplitSummary {
    pub voluntary: usize,
    pub involuntary: usize,
}

/// Decisão de gate (`Candidate Act`) que autoriza uma tentativa de cobrança Stripe com chave `SINGLE_USE` (`M-S23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateActDecision {
    pub act_id: String,
    pub gate_approved: bool,
    pub single_use_key: String,
    pub issued_at: DateTime<Utc>,
}

/// Registro ativo de tentativa Stripe vinculado a uma fatura e à sua janela de 24h (`M-S23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct SinkAllocation {
    pub sink_id: String,
    pub amount_minor: i64,
}

/// Política de validação de soma líquida para split multi-sink antes da finalização (`M-S25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
        gross_amount_minor: i64,
        fees_minor: i64,
        allocations: &[SinkAllocation],
    ) -> Result<i64, Ring6Error> {
        if gross_amount_minor <= 0 {
            return Err(Ring6Error::InvalidMultiSinkSplit(
                "valor bruto deve ser estritamente positivo".to_string(),
            ));
        }
        if fees_minor < 0 {
            return Err(Ring6Error::InvalidMultiSinkSplit(
                "taxas não podem ser negativas".to_string(),
            ));
        }
        if fees_minor > gross_amount_minor {
            return Err(Ring6Error::InvalidMultiSinkSplit(
                "taxas não podem exceder o valor bruto".to_string(),
            ));
        }
        let expected_net_minor = gross_amount_minor.checked_sub(fees_minor).ok_or_else(|| {
            Ring6Error::InvalidMultiSinkSplit("underflow ao calcular valor líquido".to_string())
        })?;

        if self.require_non_empty_sinks && allocations.is_empty() {
            return Err(Ring6Error::InvalidMultiSinkSplit(
                "split multi-sink exige ao menos um sink de destino".to_string(),
            ));
        }

        let mut seen_sinks = BTreeSet::new();
        let mut allocated_sum_minor: i64 = 0;

        for alloc in allocations {
            let sink_id = alloc.sink_id.trim();
            if sink_id.is_empty() {
                return Err(Ring6Error::InvalidMultiSinkSplit(
                    "sink_id não pode ser vazio".to_string(),
                ));
            }
            if self.reject_duplicate_sinks && !seen_sinks.insert(sink_id) {
                return Err(Ring6Error::InvalidMultiSinkSplit(format!(
                    "sink duplicado no split multi-sink: '{sink_id}'"
                )));
            }
            if alloc.amount_minor < 0 {
                return Err(Ring6Error::InvalidMultiSinkSplit(format!(
                    "alocação negativa ({}) proibida para sink '{sink_id}'",
                    alloc.amount_minor
                )));
            }
            if !self.allow_zero_allocation && alloc.amount_minor == 0 {
                return Err(Ring6Error::InvalidMultiSinkSplit(format!(
                    "alocação zerada proibida para sink '{sink_id}'"
                )));
            }
            allocated_sum_minor = allocated_sum_minor
                .checked_add(alloc.amount_minor)
                .ok_or_else(|| {
                    Ring6Error::InvalidMultiSinkSplit(
                        "overflow aritmético ao somar alocações multi-sink".to_string(),
                    )
                })?;
        }

        if allocated_sum_minor != expected_net_minor {
            return Err(Ring6Error::MultiSinkNetSumMismatch {
                gross_amount_minor,
                fees_minor,
                expected_net_minor,
                allocated_sum_minor,
            });
        }

        Ok(expected_net_minor)
    }
}

fn require_non_empty(field: &str, value: &str) -> Result<(), Ring6Error> {
    if value.trim().is_empty() {
        return Err(Ring6Error::InvalidInput(format!(
            "campo '{field}' deve ser não vazio"
        )));
    }
    Ok(())
}

/// Conciliador financeiro Ring 6 e máquina de estados de dunning (`M-S22` a `M-S25`).
#[derive(Debug, Clone, Default)]
pub struct Ring6Reconciler {
    split_policy: MultiSinkSplitPolicy,
    stripe_attempts: BTreeMap<String, StripeAttemptRecord>,
    expired_single_use_keys: BTreeSet<String>,
    consumed_act_ids: BTreeSet<String>,
    pending_reconciliations: BTreeMap<String, BTreeSet<String>>,
    dunning_states: BTreeMap<String, DunningState>,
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
        tenant_id: &str,
        reconciliation_id: &str,
    ) -> Result<(), Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;
        require_non_empty("reconciliation_id", reconciliation_id)?;

        let pending = self
            .pending_reconciliations
            .entry(tenant_id.to_string())
            .or_default();
        pending.insert(reconciliation_id.to_string());
        let pending_ids: Vec<String> = pending.iter().cloned().collect();

        if !matches!(
            self.dunning_states.get(tenant_id),
            Some(DunningState::Churned { .. })
        ) {
            self.dunning_states.insert(
                tenant_id.to_string(),
                DunningState::BlockedPendingRing6 {
                    pending_reconciliation_ids: pending_ids,
                },
            );
        }
        Ok(())
    }

    /// Marca uma pendência Ring 6 como reconciliada e desbloqueia o dunning caso não restem pendências.
    pub fn resolve_pending_reconciliation(
        &mut self,
        tenant_id: &str,
        reconciliation_id: &str,
    ) -> Result<bool, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;
        require_non_empty("reconciliation_id", reconciliation_id)?;

        let removed = if let Some(pending) = self.pending_reconciliations.get_mut(tenant_id) {
            let was_present = pending.remove(reconciliation_id);
            if pending.is_empty() {
                self.pending_reconciliations.remove(tenant_id);
            }
            was_present
        } else {
            false
        };

        let remaining = self.pending_reconciliations(tenant_id);
        if remaining.is_empty() {
            if matches!(
                self.dunning_states.get(tenant_id),
                Some(DunningState::BlockedPendingRing6 { .. })
            ) {
                self.dunning_states
                    .insert(tenant_id.to_string(), DunningState::Active);
            }
        } else if matches!(
            self.dunning_states.get(tenant_id),
            Some(DunningState::BlockedPendingRing6 { .. })
        ) {
            self.dunning_states.insert(
                tenant_id.to_string(),
                DunningState::BlockedPendingRing6 {
                    pending_reconciliation_ids: remaining,
                },
            );
        }

        Ok(removed)
    }

    /// Indica se o tenant possui pendências não reconciliadas no Ring 6.
    pub fn has_pending_reconciliation(&self, tenant_id: &str) -> bool {
        self.pending_reconciliations
            .get(tenant_id)
            .is_some_and(|set| !set.is_empty())
    }

    /// Retorna os identificadores das pendências Ring 6 abertas para o tenant.
    pub fn pending_reconciliations(&self, tenant_id: &str) -> Vec<String> {
        self.pending_reconciliations
            .get(tenant_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Registra a tentativa inicial de cobrança Stripe vinculada a uma decisão `Candidate Act` e chave `SINGLE_USE` (`M-S23`).
    pub fn register_stripe_attempt(
        &mut self,
        tenant_id: &str,
        invoice_id: &str,
        decision: CandidateActDecision,
        attempted_at: DateTime<Utc>,
    ) -> Result<StripeAttemptRecord, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;
        require_non_empty("invoice_id", invoice_id)?;
        require_non_empty("act_id", &decision.act_id)?;
        require_non_empty("single_use_key", &decision.single_use_key)?;

        if !decision.gate_approved {
            return Err(Ring6Error::GateDecisionNotApproved {
                act_id: decision.act_id,
            });
        }
        if self.consumed_act_ids.contains(&decision.act_id) {
            return Err(Ring6Error::GateDecisionReused {
                act_id: decision.act_id,
            });
        }
        if self
            .expired_single_use_keys
            .contains(&decision.single_use_key)
        {
            return Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked {
                expired_key: decision.single_use_key,
                elapsed_secs: STRIPE_IDEMPOTENCY_WINDOW_SECS,
            });
        }
        if attempted_at < decision.issued_at {
            return Err(Ring6Error::ClockSkew {
                recorded_at: decision.issued_at,
                attempted_at,
            });
        }
        let elapsed_from_issue = (attempted_at - decision.issued_at).num_seconds();
        if elapsed_from_issue > STRIPE_IDEMPOTENCY_WINDOW_SECS {
            self.expired_single_use_keys
                .insert(decision.single_use_key.clone());
            return Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked {
                expired_key: decision.single_use_key,
                elapsed_secs: elapsed_from_issue,
            });
        }

        let record = StripeAttemptRecord {
            invoice_id: invoice_id.to_string(),
            tenant_id: tenant_id.to_string(),
            act_id: decision.act_id.clone(),
            single_use_key: decision.single_use_key,
            first_attempted_at: attempted_at,
            attempt_count: 1,
        };
        self.consumed_act_ids.insert(decision.act_id);
        self.stripe_attempts
            .insert(invoice_id.to_string(), record.clone());
        Ok(record)
    }

    /// Avalia um retry Stripe respeitando estritamente a janela de 24h e o bloqueio de replay (`M-S23`).
    pub fn evaluate_stripe_retry(
        &mut self,
        invoice_id: &str,
        attempted_key: &str,
        now: DateTime<Utc>,
        new_gate_decision: Option<CandidateActDecision>,
    ) -> Result<StripeRetryDecision, Ring6Error> {
        require_non_empty("invoice_id", invoice_id)?;
        require_non_empty("attempted_key", attempted_key)?;

        let snapshot = self
            .stripe_attempts
            .get(invoice_id)
            .cloned()
            .ok_or_else(|| Ring6Error::StripeAttemptNotFound {
                invoice_id: invoice_id.to_string(),
            })?;

        if self.has_pending_reconciliation(&snapshot.tenant_id) {
            let pending_ids = self.pending_reconciliations(&snapshot.tenant_id);
            self.dunning_states.insert(
                snapshot.tenant_id.clone(),
                DunningState::BlockedPendingRing6 {
                    pending_reconciliation_ids: pending_ids.clone(),
                },
            );
            return Err(Ring6Error::DunningBlockedByPendingReconciliation {
                tenant_id: snapshot.tenant_id,
                pending_ids,
            });
        }

        let elapsed_secs = (now - snapshot.first_attempted_at).num_seconds();
        if elapsed_secs < 0 {
            return Err(Ring6Error::ClockSkew {
                recorded_at: snapshot.first_attempted_at,
                attempted_at: now,
            });
        }

        if elapsed_secs <= STRIPE_IDEMPOTENCY_WINDOW_SECS {
            if attempted_key != snapshot.single_use_key {
                return Err(Ring6Error::SingleUseKeyMismatch {
                    expected_key: snapshot.single_use_key,
                    provided_key: attempted_key.to_string(),
                });
            }
            let record = self
                .stripe_attempts
                .get_mut(invoice_id)
                .expect("registro verificado acima");
            record.attempt_count = record.attempt_count.saturating_add(1);
            return Ok(StripeRetryDecision::ReuseExistingKey {
                single_use_key: record.single_use_key.clone(),
                act_id: record.act_id.clone(),
                attempt_number: record.attempt_count,
            });
        }

        // Janela de 24h expirada: aposenta definitivamente a chave anterior.
        let expired_key = snapshot.single_use_key.clone();
        self.expired_single_use_keys.insert(expired_key.clone());

        if attempted_key == expired_key || self.expired_single_use_keys.contains(attempted_key) {
            return Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked {
                expired_key: attempted_key.to_string(),
                elapsed_secs,
            });
        }

        let Some(new_decision) = new_gate_decision else {
            return Err(Ring6Error::NewGateDecisionRequired {
                expired_key,
                elapsed_secs,
            });
        };

        require_non_empty("act_id", &new_decision.act_id)?;
        require_non_empty("single_use_key", &new_decision.single_use_key)?;

        if !new_decision.gate_approved {
            return Err(Ring6Error::GateDecisionNotApproved {
                act_id: new_decision.act_id,
            });
        }
        if self.consumed_act_ids.contains(&new_decision.act_id) {
            return Err(Ring6Error::GateDecisionReused {
                act_id: new_decision.act_id,
            });
        }
        if self
            .expired_single_use_keys
            .contains(&new_decision.single_use_key)
        {
            return Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked {
                expired_key: new_decision.single_use_key,
                elapsed_secs,
            });
        }
        if attempted_key != new_decision.single_use_key {
            return Err(Ring6Error::SingleUseKeyMismatch {
                expected_key: new_decision.single_use_key,
                provided_key: attempted_key.to_string(),
            });
        }
        if now < new_decision.issued_at {
            return Err(Ring6Error::ClockSkew {
                recorded_at: new_decision.issued_at,
                attempted_at: now,
            });
        }
        let new_elapsed = (now - new_decision.issued_at).num_seconds();
        if new_elapsed > STRIPE_IDEMPOTENCY_WINDOW_SECS {
            self.expired_single_use_keys
                .insert(new_decision.single_use_key.clone());
            return Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked {
                expired_key: new_decision.single_use_key,
                elapsed_secs: new_elapsed,
            });
        }

        self.consumed_act_ids.insert(new_decision.act_id.clone());
        let record = self
            .stripe_attempts
            .get_mut(invoice_id)
            .expect("registro verificado acima");
        record.act_id = new_decision.act_id.clone();
        record.single_use_key = new_decision.single_use_key.clone();
        record.first_attempted_at = now;
        record.attempt_count = record.attempt_count.saturating_add(1);

        Ok(StripeRetryDecision::AuthorizedWithNewKey {
            single_use_key: record.single_use_key.clone(),
            act_id: record.act_id.clone(),
            superseded_key: expired_key,
            attempt_number: record.attempt_count,
        })
    }

    /// Verifica se o instante informado ultrapassou a janela de corte obrigatória das 21h00 BRT (`M-S22`).
    pub fn is_after_pix_21h_cutoff(at: DateTime<Utc>) -> bool {
        let brt = FixedOffset::east_opt(BRT_UTC_OFFSET_SECS)
            .expect("offset BRT (-03:00) deve ser sempre válido");
        let local_time = at.with_timezone(&brt).time();
        let cutoff = NaiveTime::from_hms_opt(PIX_AUTOMATICO_CUTOFF_HOUR_BRT, 0, 0)
            .expect("21:00:00 deve ser horário válido");
        local_time > cutoff
    }

    /// Processa conciliação de Pix Automático (somente pós-21h BRT) e roteamento MED 2.0 para `G0` (`M-S22`, `M-S24`).
    pub fn process_pix_event(
        &mut self,
        event: PixReconciliationEvent,
        evaluated_at: DateTime<Utc>,
    ) -> Result<PixReconciliationOutcome, Ring6Error> {
        match event {
            PixReconciliationEvent::AutomaticoSettlement {
                reconciliation_id,
                tenant_id,
                end_to_end_id,
                amount_minor,
                settled,
            } => {
                require_non_empty("reconciliation_id", &reconciliation_id)?;
                require_non_empty("tenant_id", &tenant_id)?;
                require_non_empty("end_to_end_id", &end_to_end_id)?;
                if amount_minor <= 0 {
                    return Err(Ring6Error::InvalidInput(
                        "amount_minor do Pix Automático deve ser positivo".to_string(),
                    ));
                }

                if !Self::is_after_pix_21h_cutoff(evaluated_at) {
                    self.register_pending_reconciliation(&tenant_id, &reconciliation_id)?;
                    return Ok(PixReconciliationOutcome::DeferredUntilAfter21h {
                        reconciliation_id,
                        evaluated_at,
                    });
                }

                self.resolve_pending_reconciliation(&tenant_id, &reconciliation_id)?;
                if settled {
                    Ok(PixReconciliationOutcome::Reconciled {
                        reconciliation_id,
                        end_to_end_id,
                        amount_minor,
                        reconciled_at: evaluated_at,
                    })
                } else {
                    Ok(PixReconciliationOutcome::UnsettledAfterCutoff {
                        reconciliation_id,
                        end_to_end_id,
                        reconciled_at: evaluated_at,
                    })
                }
            }
            PixReconciliationEvent::Med2Return {
                reconciliation_id,
                tenant_id,
                end_to_end_id,
                med_protocol_id,
                amount_minor,
                reason,
            } => {
                require_non_empty("reconciliation_id", &reconciliation_id)?;
                require_non_empty("tenant_id", &tenant_id)?;
                require_non_empty("end_to_end_id", &end_to_end_id)?;
                require_non_empty("med_protocol_id", &med_protocol_id)?;
                require_non_empty("reason", &reason)?;
                if amount_minor <= 0 {
                    return Err(Ring6Error::InvalidInput(
                        "amount_minor do evento MED 2.0 deve ser positivo".to_string(),
                    ));
                }

                // MED 2.0 (sem chargeback) reentra em G0 e bloqueia dunning até conciliação.
                self.register_pending_reconciliation(&tenant_id, &reconciliation_id)?;
                Ok(PixReconciliationOutcome::RoutedToG0 {
                    reconciliation_id,
                    med_protocol_id,
                    end_to_end_id,
                    target_gate: GateReentryTarget::G0,
                    is_chargeback: false,
                    routed_at: evaluated_at,
                })
            }
        }
    }

    /// Retorna o estado atual de dunning do tenant (`M-S24`).
    pub fn dunning_state(&self, tenant_id: &str) -> DunningState {
        if let Some(state @ DunningState::Churned { .. }) = self.dunning_states.get(tenant_id) {
            return state.clone();
        }
        if self.has_pending_reconciliation(tenant_id) {
            return DunningState::BlockedPendingRing6 {
                pending_reconciliation_ids: self.pending_reconciliations(tenant_id),
            };
        }
        self.dunning_states
            .get(tenant_id)
            .cloned()
            .unwrap_or(DunningState::Active)
    }

    /// Avança a máquina de dunning após falha de pagamento; bloqueia se houver pendência no Ring 6 (`M-S24`).
    pub fn advance_dunning(
        &mut self,
        tenant_id: &str,
        failed_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;

        if self.has_pending_reconciliation(tenant_id) {
            let pending_ids = self.pending_reconciliations(tenant_id);
            self.dunning_states.insert(
                tenant_id.to_string(),
                DunningState::BlockedPendingRing6 {
                    pending_reconciliation_ids: pending_ids.clone(),
                },
            );
            return Err(Ring6Error::DunningBlockedByPendingReconciliation {
                tenant_id: tenant_id.to_string(),
                pending_ids,
            });
        }

        let current = self.dunning_state(tenant_id);
        let next = match current {
            DunningState::Active | DunningState::BlockedPendingRing6 { .. } => {
                DunningState::InProgress {
                    attempt: 1,
                    last_failure_at: failed_at,
                }
            }
            DunningState::InProgress {
                attempt,
                last_failure_at,
            } => {
                if failed_at < last_failure_at {
                    return Err(Ring6Error::ClockSkew {
                        recorded_at: last_failure_at,
                        attempted_at: failed_at,
                    });
                }
                DunningState::InProgress {
                    attempt: attempt.saturating_add(1),
                    last_failure_at: failed_at,
                }
            }
            DunningState::GracePeriod { .. } => {
                return Err(Ring6Error::InvalidDunningTransition {
                    tenant_id: tenant_id.to_string(),
                    reason: "tenant já se encontra em período de carência".to_string(),
                });
            }
            DunningState::Churned { .. } => {
                return Err(Ring6Error::InvalidDunningTransition {
                    tenant_id: tenant_id.to_string(),
                    reason: "não é possível avançar dunning de tenant já encerrado".to_string(),
                });
            }
        };

        self.dunning_states
            .insert(tenant_id.to_string(), next.clone());
        Ok(next)
    }

    /// Move o tenant em dunning para período de carência (`GracePeriod`) antes do churn involuntário (`M-S24`).
    pub fn enter_grace_period(
        &mut self,
        tenant_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;

        if self.has_pending_reconciliation(tenant_id) {
            let pending_ids = self.pending_reconciliations(tenant_id);
            return Err(Ring6Error::DunningBlockedByPendingReconciliation {
                tenant_id: tenant_id.to_string(),
                pending_ids,
            });
        }

        match self.dunning_state(tenant_id) {
            DunningState::InProgress {
                last_failure_at, ..
            } => {
                if expires_at <= last_failure_at {
                    return Err(Ring6Error::InvalidDunningTransition {
                        tenant_id: tenant_id.to_string(),
                        reason:
                            "expiração do período de carência deve ser posterior à última falha"
                                .to_string(),
                    });
                }
                let next = DunningState::GracePeriod { expires_at };
                self.dunning_states
                    .insert(tenant_id.to_string(), next.clone());
                Ok(next)
            }
            _ => Err(Ring6Error::InvalidDunningTransition {
                tenant_id: tenant_id.to_string(),
                reason:
                    "período de carência só pode ser iniciado a partir de DunningState::InProgress"
                        .to_string(),
            }),
        }
    }

    /// Recupera o tenant para `DunningState::Active` após pagamento confirmado e reconciliado (`M-S24`).
    pub fn recover_dunning(&mut self, tenant_id: &str) -> Result<DunningState, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;

        if self.has_pending_reconciliation(tenant_id) {
            let pending_ids = self.pending_reconciliations(tenant_id);
            return Err(Ring6Error::DunningBlockedByPendingReconciliation {
                tenant_id: tenant_id.to_string(),
                pending_ids,
            });
        }

        if matches!(
            self.dunning_states.get(tenant_id),
            Some(DunningState::Churned { .. })
        ) {
            return Err(Ring6Error::InvalidDunningTransition {
                tenant_id: tenant_id.to_string(),
                reason: "tenant já encerrado não pode ser recuperado diretamente via dunning"
                    .to_string(),
            });
        }

        self.dunning_states
            .insert(tenant_id.to_string(), DunningState::Active);
        Ok(DunningState::Active)
    }

    /// Registra cancelamento voluntário explícito pelo cliente (`ChurnReason::Voluntary`, `M-S24`).
    pub fn record_voluntary_churn(
        &mut self,
        tenant_id: &str,
        churned_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;

        if matches!(
            self.dunning_states.get(tenant_id),
            Some(DunningState::Churned { .. })
        ) {
            return Err(Ring6Error::InvalidDunningTransition {
                tenant_id: tenant_id.to_string(),
                reason: "tenant já possui churn registrado".to_string(),
            });
        }

        let state = DunningState::Churned {
            reason: ChurnReason::Voluntary,
            churned_at,
        };
        self.dunning_states
            .insert(tenant_id.to_string(), state.clone());
        Ok(state)
    }

    /// Finaliza churn involuntário após reconciliação Ring 6 e progressão do dunning (`ChurnReason::Involuntary`, `M-S24`).
    pub fn finalize_involuntary_churn(
        &mut self,
        tenant_id: &str,
        churned_at: DateTime<Utc>,
    ) -> Result<DunningState, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;

        if self.has_pending_reconciliation(tenant_id) {
            let pending_ids = self.pending_reconciliations(tenant_id);
            self.dunning_states.insert(
                tenant_id.to_string(),
                DunningState::BlockedPendingRing6 {
                    pending_reconciliation_ids: pending_ids.clone(),
                },
            );
            return Err(Ring6Error::DunningBlockedByPendingReconciliation {
                tenant_id: tenant_id.to_string(),
                pending_ids,
            });
        }

        match self.dunning_state(tenant_id) {
            DunningState::InProgress { .. } | DunningState::GracePeriod { .. } => {
                let state = DunningState::Churned {
                    reason: ChurnReason::Involuntary,
                    churned_at,
                };
                self.dunning_states
                    .insert(tenant_id.to_string(), state.clone());
                Ok(state)
            }
            _ => Err(Ring6Error::InvalidDunningTransition {
                tenant_id: tenant_id.to_string(),
                reason: "churn involuntário exige ciclo de dunning ativo ou período de carência após reconciliação Ring 6".to_string(),
            }),
        }
    }

    /// Retorna o resumo agregado de separação entre churn voluntário e involuntário (`M-S24`).
    pub fn churn_split_summary(&self) -> ChurnSplitSummary {
        let mut summary = ChurnSplitSummary::default();
        for state in self.dunning_states.values() {
            if let DunningState::Churned { reason, .. } = state {
                match reason {
                    ChurnReason::Voluntary => summary.voluntary += 1,
                    ChurnReason::Involuntary => summary.involuntary += 1,
                }
            }
        }
        summary
    }

    /// Valida a soma líquida multi-sink e finaliza a liquidação de forma idempotente (`M-S25`).
    pub fn finalize_multi_sink_split(
        &mut self,
        tenant_id: &str,
        settlement_id: &str,
        gross_amount_minor: i64,
        fees_minor: i64,
        allocations: Vec<SinkAllocation>,
    ) -> Result<FinalizedMultiSinkSplit, Ring6Error> {
        require_non_empty("tenant_id", tenant_id)?;
        require_non_empty("settlement_id", settlement_id)?;

        if self.finalized_splits.contains_key(settlement_id) {
            return Err(Ring6Error::DuplicateSettlementFinalization {
                settlement_id: settlement_id.to_string(),
            });
        }

        let net_amount_minor =
            self.split_policy
                .validate_net_sum(gross_amount_minor, fees_minor, &allocations)?;

        let finalized = FinalizedMultiSinkSplit {
            settlement_id: settlement_id.to_string(),
            tenant_id: tenant_id.to_string(),
            gross_amount_minor,
            fees_minor,
            net_amount_minor,
            allocations,
        };
        self.finalized_splits
            .insert(settlement_id.to_string(), finalized.clone());
        Ok(finalized)
    }
}
