//! Contratos e interfaces de cobrança governada (Walking Skeleton "Cobrar R$ 1,00",
//! invariante `M-S22`) integrados ao [`crate::effect_ledger`] (`arkhe.effect-ledger.v1`).
//!
//! Cada cobrança é tratada como efeito externo governado em modo estritamente fail-closed:
//! 1. [`CandidateActCharge`] avaliado por [`ChargeActionGate`] antes de tocar o PSP;
//! 2. [`SingleUseChargeHandle`] (`SINGLE_USE`) vinculado ao `intent_digest_hex` com janela
//!    máxima de 24h do Stripe (`86_400` segundos);
//! 3. Execução no `Finality Sink` ([`PspFinalitySink`]) com emissão obrigatória de recibo
//!    [`ChargeFinalityReceiptV1H5`] ancorado no `EffectLedger`;
//! 4. Proibição de receita fantasma: MRR e assinatura ativa só persistem após recibo V1/H5
//!    confirmado e estado [`EffectLedgerState::Commit`];
//! 5. Contingência diferenciada ([`RailContingencyEvent::CardChargeback`] para Cartão e
//!    [`RailContingencyEvent::PixMed20`] para Pix Automático, sem chargeback e com
//!    conciliação após 21h BRT) reentrando em `G0` via Ring 6.

use crate::effect_ledger::{EffectLedgerError, EffectLedgerState, EffectLedgerTransitionRecord};
use serde::{Deserialize, Serialize};

/// Identificador canônico da invariante de cobrança governada.
pub const INVARIANT_M_S22: &str = "M-S22";

/// Versão canônica do schema do recibo de finalidade V1/H5 de cobrança.
pub const CHARGE_RECEIPT_V1_H5_SCHEMA: &str = "arkhe.charge-receipt.v1-h5";

/// Valor canônico do Walking Skeleton "Cobrar R$ 1,00" em centavos (`BRL`).
pub const WALKING_SKELETON_AMOUNT_MINOR_BRL: u64 = 100;

/// Janela máxima de idempotência do Stripe (24 horas em segundos).
pub const STRIPE_IDEMPOTENCY_WINDOW_SECS: i64 = 24 * 60 * 60;

/// Horário mínimo de corte (21h BRT, UTC-3) para conciliação de Pix Automático / MED 2.0.
pub const PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT: u8 = 21;

/// Caminho canônico de reconciliação Ring 6 até o gate `G0`.
pub const CANONICAL_RING6_REENTRY_PATH: &str =
    "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]";

/// Gate canônico de reentrada após reconciliação de contingência no Ring 6.
pub const CANONICAL_REENTRY_GATE: &str = "G0";

/// Trilho de pagamento suportado pelo pipeline de cobrança governada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PaymentRail {
    /// Cartão de crédito/débito processado via Stripe (suporta chargeback).
    #[serde(rename = "card")]
    Card,
    /// Pix Automático (sem chargeback; contingência via MED 2.0 com conciliação após 21h BRT).
    #[serde(rename = "pix_automatico")]
    PixAutomatico,
}

impl PaymentRail {
    /// Retorna o identificador canônico do trilho de pagamento.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::PixAutomatico => "pix_automatico",
        }
    }
}

/// Ato candidato (`Candidate Act`) de cobrança submetido ao `ActionGate` antes de tocar o PSP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateActCharge {
    pub act_id: String,
    pub tenant_id: String,
    pub subscription_id: String,
    pub plan_tier: String,
    /// Valor da cobrança em unidades menores (ex.: `100` para R$ 1,00 em `BRL`).
    pub amount_minor: u64,
    /// Código ISO-4217 maiúsculo de 3 letras (ex.: `"BRL"`).
    pub currency: String,
    pub rail: PaymentRail,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub requested_at_unix: i64,
    /// Digest `SHA-256` (64 hex minúsculos) vinculando de forma imutável os parâmetros do intento.
    pub intent_digest_hex: String,
}

/// Decisão determinística do `ActionGate` sobre um [`CandidateActCharge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionGateDecision {
    Approved {
        gate_approval_id: String,
        gate_digest_hex: String,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        approved_at_unix: i64,
    },
    Rejected {
        reason: String,
    },
}

/// Modo de uso do handle de execução (estritamente uso único).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HandleUsageMode {
    #[serde(rename = "SINGLE_USE")]
    SingleUse,
}

/// Ciclo de vida do [`SingleUseChargeHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SingleUseHandleState {
    Issued,
    Consumed,
    Expired,
    Revoked,
}

/// Handle de execução `SINGLE_USE` vinculado ao intento e à aprovação do `ActionGate`,
/// respeitando a janela máxima de 24h do Stripe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleUseChargeHandle {
    pub handle_id: String,
    /// Identificador da operação no `EffectLedger` (64 hex minúsculos).
    pub operation_id: String,
    pub usage_mode: HandleUsageMode,
    pub intent_digest_hex: String,
    pub gate_approval_id: String,
    pub gate_digest_hex: String,
    pub idempotency_key: String,
    pub rail: PaymentRail,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub state: SingleUseHandleState,
}

/// Estado do recibo emitido pelo `Finality Sink` (PSP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinalitySinkReceiptStatus {
    Confirmed,
    PendingReconciliation,
    Failed,
}

/// Recibo obrigatório **V1/H5** emitido pelo `Finality Sink` (PSP) após execução governada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChargeFinalityReceiptV1H5 {
    pub schema_version: String,
    pub invariant_id: String,
    pub receipt_id: String,
    pub operation_id: String,
    pub handle_id: String,
    pub intent_digest_hex: String,
    pub psp_provider: String,
    pub psp_transaction_id: String,
    pub rail: PaymentRail,
    pub amount_minor: u64,
    pub currency: String,
    /// Compromisso no log imutável `V1` (64 hex minúsculos).
    pub v1_log_digest_hex: String,
    /// Âncora do `Finality Sink` `H5` (64 hex minúsculos).
    pub h5_finality_digest_hex: String,
    /// Digest `SHA-256` canônico do recibo V1/H5 gravado na transição `Execute -> Commit`.
    pub receipt_digest_hex: String,
    pub status: FinalitySinkReceiptStatus,
    pub settled_at_unix: i64,
    /// Horário de corte de conciliação em BRT (obrigatório `Some(21)` para Pix Automático).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_cutoff_hour_brt: Option<u8>,
}

/// Evento de contingência pós-execução diferenciado por trilho de pagamento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RailContingencyEvent {
    /// Chargeback de cartão de crédito/débito (`PaymentRail::Card`).
    CardChargeback {
        chargeback_id: String,
        operation_id: String,
        psp_transaction_id: String,
        reason_code: String,
        disputed_amount_minor: u64,
        reported_at_unix: i64,
    },
    /// Mecanismo Especial de Devolução (**MED 2.0**) para Pix Automático — sem chargeback,
    /// com conciliação obrigatória apenas após 21h BRT.
    PixMed20 {
        med_protocol_id: String,
        operation_id: String,
        end_to_end_id: String,
        infraction_reason: String,
        disputed_amount_minor: u64,
        reported_at_unix: i64,
        /// Hora local de Brasília (`0..=23`) em que a conciliação está sendo executada.
        reconciliation_hour_brt: u8,
    },
}

/// Estado persistido de assinatura ativa e MRR comprovado por recibo V1/H5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionMrrState {
    pub tenant_id: String,
    pub subscription_id: String,
    pub plan_tier: String,
    pub active: bool,
    pub mrr_minor_brl: u64,
    pub confirmed_receipt_id: String,
    pub confirmed_receipt_digest_hex: String,
    pub activated_at_unix: i64,
}

/// Bilhete determinístico de reentrada em `G0` via Ring 6 após contingência de trilho.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ring6G0ReentryTicket {
    pub ticket_id: String,
    pub operation_id: String,
    pub rail: PaymentRail,
    pub contingency_kind: String,
    pub canonical_ring6_path: String,
    pub reentry_gate: String,
    pub mrr_reversed_minor_brl: u64,
    pub subscription_suspended: bool,
    pub reconciliation_after_21h_brt: bool,
    pub reentered_at_unix: i64,
}

/// Resultado ponta a ponta de uma execução governada de cobrança (`M-S22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernedChargeOutcome {
    pub operation_id: String,
    pub handle: SingleUseChargeHandle,
    pub receipt: ChargeFinalityReceiptV1H5,
    pub effect_ledger_state: EffectLedgerState,
    pub ledger_transitions: Vec<EffectLedgerTransitionRecord>,
    pub subscription_state: Option<SubscriptionMrrState>,
}

/// Erros determinísticos fail-closed do pipeline de cobrança governada (`M-S22`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GovernedChargeError {
    #[error("FAIL_CLOSED: ato candidato de cobrança inválido: {0}")]
    InvalidCandidateAct(String),
    #[error("FAIL_CLOSED: ActionGate rejeitou a cobrança antes de tocar o PSP: {0}")]
    ActionGateRejected(String),
    #[error("FAIL_CLOSED: handle SINGLE_USE inválido ou fora da janela de 24h do Stripe: {0}")]
    InvalidOrExpiredHandle(String),
    #[error("FAIL_CLOSED: handle SINGLE_USE '{0}' já foi consumido (replay bloqueado)")]
    SingleUseHandleAlreadyConsumed(String),
    #[error("FAIL_CLOSED: divergência de vínculo entre handle/recibo e intento: {0}")]
    BindingMismatch(String),
    #[error("FAIL_CLOSED: erro no Finality Sink (PSP): {0}")]
    FinalitySinkError(String),
    #[error("FAIL_CLOSED: recibo V1/H5 inválido ou adulterado: {0}")]
    InvalidV1H5Receipt(String),
    #[error("FAIL_CLOSED: receita fantasma bloqueada — MRR/assinatura ativa exige recibo V1/H5 confirmado e estado Commit: {0}")]
    PhantomRevenueBlocked(String),
    #[error("FAIL_CLOSED: contingência incompatível com o trilho da cobrança: {0}")]
    UnsupportedRailContingency(String),
    #[error("FAIL_CLOSED: conciliação do Pix Automático (MED 2.0) bloqueada antes das 21h BRT (hora atual: {hour_brt}h, corte obrigatório: {required_cutoff_hour_brt}h)")]
    PixReconciliationWindowNotOpen {
        hour_brt: u8,
        required_cutoff_hour_brt: u8,
    },
    #[error("FAIL_CLOSED: operação de cobrança '{0}' não encontrada para contingência")]
    UnknownOperation(String),
    #[error("FAIL_CLOSED: erro de transição do Effect Ledger: {0}")]
    EffectLedger(#[from] EffectLedgerError),
}

/// Contrato do `ActionGate` responsável por aprovar ou rejeitar [`CandidateActCharge`]
/// antes de qualquer contato com o PSP.
pub trait ChargeActionGate: Send + Sync {
    fn evaluate(&self, candidate: &CandidateActCharge, now_unix: i64) -> ActionGateDecision;
}

/// Contrato do `Finality Sink` (PSP) responsável por executar a cobrança mediante
/// [`SingleUseChargeHandle`] válido e emitir obrigatoriamente um [`ChargeFinalityReceiptV1H5`].
pub trait PspFinalitySink: Send + Sync {
    fn execute_charge(
        &self,
        candidate: &CandidateActCharge,
        handle: &SingleUseChargeHandle,
        now_unix: i64,
    ) -> Result<ChargeFinalityReceiptV1H5, GovernedChargeError>;
}
