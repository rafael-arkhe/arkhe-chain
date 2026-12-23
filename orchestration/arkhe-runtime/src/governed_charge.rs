#![deprecated(
    since = "0.1.0",
    note = "Motor paralelo legado com esquema incompatível \"arkhe.charge-receipt.v1-h5\"; utilize arkhe_platform::charge_skeleton (\"arkhe-charge-receipt-v1-h5/v1\") até a remoção completa."
)]

//! Contratos e pipeline de cobrança governada (Walking Skeleton "Cobrar R$ 1,00",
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
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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

const INTENT_DIGEST_DOMAIN: &[u8] = b"ARKHE:M_S22:CANDIDATE_ACT_CHARGE:v1\0";
const ACTION_GATE_DOMAIN: &[u8] = b"ARKHE:M_S22:ACTION_GATE_APPROVAL:v1\0";
const OPERATION_ID_DOMAIN: &[u8] = b"ARKHE:M_S22:CHARGE_OPERATION_ID:v1\0";
const RECEIPT_V1_H5_DOMAIN: &[u8] = b"ARKHE:M_S22:RECEIPT_V1_H5:v1\0";
const RING6_REENTRY_DOMAIN: &[u8] = b"ARKHE:M_S22:RING6_G0_REENTRY:v1\0";

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_domain_hex(domain: &[u8], parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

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

impl CandidateActCharge {
    /// Calcula o digest determinístico `SHA-256` que vincula os parâmetros do ato candidato.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn compute_intent_digest_hex(
        act_id: &str,
        tenant_id: &str,
        subscription_id: &str,
        plan_tier: &str,
        amount_minor: u64,
        currency: &str,
        rail: PaymentRail,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        requested_at_unix: i64,
    ) -> String {
        let amount_s = amount_minor.to_string();
        let policy_s = policy_epoch.to_string();
        let safety_s = safety_plane_epoch.to_string();
        let ts_s = requested_at_unix.to_string();
        sha256_domain_hex(
            INTENT_DIGEST_DOMAIN,
            &[
                INVARIANT_M_S22,
                act_id,
                tenant_id,
                subscription_id,
                plan_tier,
                &amount_s,
                currency,
                rail.as_str(),
                &policy_s,
                &safety_s,
                &ts_s,
            ],
        )
    }

    /// Constrói e valida um [`CandidateActCharge`] com `intent_digest_hex` calculado.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        act_id: impl Into<String>,
        tenant_id: impl Into<String>,
        subscription_id: impl Into<String>,
        plan_tier: impl Into<String>,
        amount_minor: u64,
        currency: impl Into<String>,
        rail: PaymentRail,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        requested_at_unix: i64,
    ) -> Result<Self, GovernedChargeError> {
        let act_id = act_id.into();
        let tenant_id = tenant_id.into();
        let subscription_id = subscription_id.into();
        let plan_tier = plan_tier.into();
        let currency = currency.into();
        let intent_digest_hex = Self::compute_intent_digest_hex(
            &act_id,
            &tenant_id,
            &subscription_id,
            &plan_tier,
            amount_minor,
            &currency,
            rail,
            policy_epoch,
            safety_plane_epoch,
            requested_at_unix,
        );
        let candidate = Self {
            act_id,
            tenant_id,
            subscription_id,
            plan_tier,
            amount_minor,
            currency,
            rail,
            policy_epoch,
            safety_plane_epoch,
            requested_at_unix,
            intent_digest_hex,
        };
        candidate.validate()?;
        Ok(candidate)
    }

    /// Valida em modo fail-closed todos os invariantes estruturais e o digest do ato candidato.
    pub fn validate(&self) -> Result<(), GovernedChargeError> {
        if self.act_id.trim().is_empty() {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "act_id não pode ser vazio".into(),
            ));
        }
        if self.tenant_id.trim().is_empty() {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "tenant_id não pode ser vazio".into(),
            ));
        }
        if self.subscription_id.trim().is_empty() {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "subscription_id não pode ser vazio".into(),
            ));
        }
        if self.plan_tier.trim().is_empty() {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "plan_tier não pode ser vazio".into(),
            ));
        }
        if self.amount_minor == 0 {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "amount_minor deve ser estritamente positivo (> 0)".into(),
            ));
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "currency deve ser código ISO-4217 maiúsculo de 3 letras (ex.: BRL)".into(),
            ));
        }
        if self.policy_epoch == 0 || self.safety_plane_epoch == 0 {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "policy_epoch e safety_plane_epoch devem ser >= 1".into(),
            ));
        }
        if !is_lower_hex_64(&self.intent_digest_hex) {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "intent_digest_hex deve conter 64 caracteres hexadecimais minúsculos".into(),
            ));
        }
        let expected = Self::compute_intent_digest_hex(
            &self.act_id,
            &self.tenant_id,
            &self.subscription_id,
            &self.plan_tier,
            self.amount_minor,
            &self.currency,
            self.rail,
            self.policy_epoch,
            self.safety_plane_epoch,
            self.requested_at_unix,
        );
        if self.intent_digest_hex != expected {
            return Err(GovernedChargeError::InvalidCandidateAct(
                "intent_digest_hex diverge dos parâmetros do ato candidato".into(),
            ));
        }
        Ok(())
    }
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

impl SingleUseChargeHandle {
    /// Verifica se o handle está dentro da janela máxima de 24h do Stripe em `now_unix`.
    #[must_use]
    pub fn is_within_stripe_24h_window(&self, now_unix: i64) -> bool {
        let Some(ttl) = self.expires_at_unix.checked_sub(self.issued_at_unix) else {
            return false;
        };
        ttl > 0
            && ttl <= STRIPE_IDEMPOTENCY_WINDOW_SECS
            && now_unix >= self.issued_at_unix
            && now_unix < self.expires_at_unix
    }

    /// Valida em modo fail-closed o vínculo criptográfico, modo `SINGLE_USE`, estado
    /// `Issued` e janela de 24h do Stripe antes de acionar o PSP.
    pub fn validate_for_execution(
        &self,
        candidate: &CandidateActCharge,
        now_unix: i64,
    ) -> Result<(), GovernedChargeError> {
        if self.usage_mode != HandleUsageMode::SingleUse {
            return Err(GovernedChargeError::InvalidOrExpiredHandle(
                "usage_mode deve ser SINGLE_USE".into(),
            ));
        }
        match self.state {
            SingleUseHandleState::Issued => {}
            SingleUseHandleState::Consumed => {
                return Err(GovernedChargeError::SingleUseHandleAlreadyConsumed(
                    self.handle_id.clone(),
                ));
            }
            SingleUseHandleState::Expired => {
                return Err(GovernedChargeError::InvalidOrExpiredHandle(
                    "handle já marcado como Expired".into(),
                ));
            }
            SingleUseHandleState::Revoked => {
                return Err(GovernedChargeError::InvalidOrExpiredHandle(
                    "handle revogado".into(),
                ));
            }
        }
        if !is_lower_hex_64(&self.operation_id) {
            return Err(GovernedChargeError::InvalidOrExpiredHandle(
                "operation_id deve conter 64 caracteres hexadecimais minúsculos".into(),
            ));
        }
        if !is_lower_hex_64(&self.gate_digest_hex) {
            return Err(GovernedChargeError::InvalidOrExpiredHandle(
                "gate_digest_hex deve conter 64 caracteres hexadecimais minúsculos".into(),
            ));
        }
        if !self.is_within_stripe_24h_window(now_unix) {
            return Err(GovernedChargeError::InvalidOrExpiredHandle(format!(
                "handle '{}' fora da janela de 24h do Stripe (issued_at={}, expires_at={}, now={})",
                self.handle_id, self.issued_at_unix, self.expires_at_unix, now_unix
            )));
        }
        if self.intent_digest_hex != candidate.intent_digest_hex {
            return Err(GovernedChargeError::BindingMismatch(
                "intent_digest_hex do handle não corresponde ao CandidateActCharge".into(),
            ));
        }
        if self.rail != candidate.rail {
            return Err(GovernedChargeError::BindingMismatch(
                "trilho de pagamento do handle diverge do CandidateActCharge".into(),
            ));
        }
        Ok(())
    }
}

/// Estado do recibo emitido pelo `Finality Sink` (PSP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinalitySinkReceiptStatus {
    Confirmed,
    PendingReconciliation,
    Failed,
}

impl FinalitySinkReceiptStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::PendingReconciliation => "PendingReconciliation",
            Self::Failed => "Failed",
        }
    }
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

impl ChargeFinalityReceiptV1H5 {
    /// Calcula o digest `SHA-256` canônico do recibo V1/H5 sobre todos os campos críticos.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn compute_receipt_digest_hex(
        schema_version: &str,
        invariant_id: &str,
        receipt_id: &str,
        operation_id: &str,
        handle_id: &str,
        intent_digest_hex: &str,
        psp_provider: &str,
        psp_transaction_id: &str,
        rail: PaymentRail,
        amount_minor: u64,
        currency: &str,
        v1_log_digest_hex: &str,
        h5_finality_digest_hex: &str,
        status: FinalitySinkReceiptStatus,
        settled_at_unix: i64,
        reconciliation_cutoff_hour_brt: Option<u8>,
    ) -> String {
        let amount_s = amount_minor.to_string();
        let ts_s = settled_at_unix.to_string();
        let cutoff_s = reconciliation_cutoff_hour_brt
            .map(|h| h.to_string())
            .unwrap_or_else(|| "none".to_owned());
        sha256_domain_hex(
            RECEIPT_V1_H5_DOMAIN,
            &[
                schema_version,
                invariant_id,
                receipt_id,
                operation_id,
                handle_id,
                intent_digest_hex,
                psp_provider,
                psp_transaction_id,
                rail.as_str(),
                &amount_s,
                currency,
                v1_log_digest_hex,
                h5_finality_digest_hex,
                status.as_str(),
                &ts_s,
                &cutoff_s,
            ],
        )
    }

    /// Constrói um recibo V1/H5 determinístico com digests `V1`, `H5` e `receipt_digest_hex`.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        candidate: &CandidateActCharge,
        handle: &SingleUseChargeHandle,
        receipt_id: impl Into<String>,
        psp_provider: impl Into<String>,
        psp_transaction_id: impl Into<String>,
        status: FinalitySinkReceiptStatus,
        settled_at_unix: i64,
    ) -> Result<Self, GovernedChargeError> {
        let receipt_id = receipt_id.into();
        let psp_provider = psp_provider.into();
        let psp_transaction_id = psp_transaction_id.into();
        let reconciliation_cutoff_hour_brt = match candidate.rail {
            PaymentRail::Card => None,
            PaymentRail::PixAutomatico => Some(PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT),
        };
        let v1_log_digest_hex = sha256_domain_hex(
            b"ARKHE:M_S22:V1_LOG:v1\0",
            &[
                &receipt_id,
                &handle.operation_id,
                &candidate.intent_digest_hex,
                &psp_transaction_id,
            ],
        );
        let h5_finality_digest_hex = sha256_domain_hex(
            b"ARKHE:M_S22:H5_FINALITY:v1\0",
            &[
                &handle.handle_id,
                &psp_provider,
                &psp_transaction_id,
                &v1_log_digest_hex,
                status.as_str(),
            ],
        );
        let receipt_digest_hex = Self::compute_receipt_digest_hex(
            CHARGE_RECEIPT_V1_H5_SCHEMA,
            INVARIANT_M_S22,
            &receipt_id,
            &handle.operation_id,
            &handle.handle_id,
            &candidate.intent_digest_hex,
            &psp_provider,
            &psp_transaction_id,
            candidate.rail,
            candidate.amount_minor,
            &candidate.currency,
            &v1_log_digest_hex,
            &h5_finality_digest_hex,
            status,
            settled_at_unix,
            reconciliation_cutoff_hour_brt,
        );
        let receipt = Self {
            schema_version: CHARGE_RECEIPT_V1_H5_SCHEMA.to_owned(),
            invariant_id: INVARIANT_M_S22.to_owned(),
            receipt_id,
            operation_id: handle.operation_id.clone(),
            handle_id: handle.handle_id.clone(),
            intent_digest_hex: candidate.intent_digest_hex.clone(),
            psp_provider,
            psp_transaction_id,
            rail: candidate.rail,
            amount_minor: candidate.amount_minor,
            currency: candidate.currency.clone(),
            v1_log_digest_hex,
            h5_finality_digest_hex,
            receipt_digest_hex,
            status,
            settled_at_unix,
            reconciliation_cutoff_hour_brt,
        };
        receipt.verify_integrity()?;
        Ok(receipt)
    }

    /// Verifica a integridade criptográfica e estrutural do recibo V1/H5 em modo fail-closed.
    pub fn verify_integrity(&self) -> Result<(), GovernedChargeError> {
        if self.schema_version != CHARGE_RECEIPT_V1_H5_SCHEMA {
            return Err(GovernedChargeError::InvalidV1H5Receipt(format!(
                "schema_version inválido: esperado '{}', recebido '{}'",
                CHARGE_RECEIPT_V1_H5_SCHEMA, self.schema_version
            )));
        }
        if self.invariant_id != INVARIANT_M_S22 {
            return Err(GovernedChargeError::InvalidV1H5Receipt(format!(
                "invariant_id inválido: esperado '{}', recebido '{}'",
                INVARIANT_M_S22, self.invariant_id
            )));
        }
        if self.receipt_id.trim().is_empty()
            || self.handle_id.trim().is_empty()
            || self.psp_provider.trim().is_empty()
            || self.psp_transaction_id.trim().is_empty()
        {
            return Err(GovernedChargeError::InvalidV1H5Receipt(
                "campos identificadores do recibo V1/H5 não podem ser vazios".into(),
            ));
        }
        if self.amount_minor == 0 {
            return Err(GovernedChargeError::InvalidV1H5Receipt(
                "amount_minor do recibo V1/H5 deve ser > 0".into(),
            ));
        }
        if !is_lower_hex_64(&self.operation_id)
            || !is_lower_hex_64(&self.intent_digest_hex)
            || !is_lower_hex_64(&self.v1_log_digest_hex)
            || !is_lower_hex_64(&self.h5_finality_digest_hex)
            || !is_lower_hex_64(&self.receipt_digest_hex)
        {
            return Err(GovernedChargeError::InvalidV1H5Receipt(
                "digests V1/H5/operation_id/intent_digest devem conter 64 hex minúsculos".into(),
            ));
        }
        if self.rail == PaymentRail::PixAutomatico
            && self.reconciliation_cutoff_hour_brt
                != Some(PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT)
        {
            return Err(GovernedChargeError::InvalidV1H5Receipt(
                "recibo Pix Automático exige reconciliation_cutoff_hour_brt == Some(21)".into(),
            ));
        }
        let expected_digest = Self::compute_receipt_digest_hex(
            &self.schema_version,
            &self.invariant_id,
            &self.receipt_id,
            &self.operation_id,
            &self.handle_id,
            &self.intent_digest_hex,
            &self.psp_provider,
            &self.psp_transaction_id,
            self.rail,
            self.amount_minor,
            &self.currency,
            &self.v1_log_digest_hex,
            &self.h5_finality_digest_hex,
            self.status,
            self.settled_at_unix,
            self.reconciliation_cutoff_hour_brt,
        );
        if self.receipt_digest_hex != expected_digest {
            return Err(GovernedChargeError::InvalidV1H5Receipt(
                "receipt_digest_hex diverge dos campos V1/H5 (possível adulteração)".into(),
            ));
        }
        Ok(())
    }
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

/// Implementação determinística fail-closed de [`ChargeActionGate`] para a invariante `M-S22`.
#[derive(Debug, Clone)]
pub struct DeterministicChargeActionGate {
    pub expected_policy_epoch: u64,
    pub expected_safety_plane_epoch: u64,
    pub max_amount_minor: u64,
    pub allowed_currency: String,
    pub halted: bool,
}

impl DeterministicChargeActionGate {
    /// Cria um `ActionGate` fail-closed para cobranças em `BRL`.
    #[must_use]
    pub fn new(
        expected_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
        max_amount_minor: u64,
    ) -> Self {
        Self {
            expected_policy_epoch,
            expected_safety_plane_epoch,
            max_amount_minor,
            allowed_currency: "BRL".to_owned(),
            halted: false,
        }
    }
}

impl ChargeActionGate for DeterministicChargeActionGate {
    fn evaluate(&self, candidate: &CandidateActCharge, now_unix: i64) -> ActionGateDecision {
        if self.halted {
            return ActionGateDecision::Rejected {
                reason: "kill-switch ativo no ActionGate (halted=true)".into(),
            };
        }
        if let Err(err) = candidate.validate() {
            return ActionGateDecision::Rejected {
                reason: err.to_string(),
            };
        }
        if candidate.policy_epoch != self.expected_policy_epoch
            || candidate.safety_plane_epoch != self.expected_safety_plane_epoch
        {
            return ActionGateDecision::Rejected {
                reason: format!(
                    "divergência de dual-epoch: esperado ({}, {}), recebido ({}, {})",
                    self.expected_policy_epoch,
                    self.expected_safety_plane_epoch,
                    candidate.policy_epoch,
                    candidate.safety_plane_epoch
                ),
            };
        }
        if candidate.currency != self.allowed_currency {
            return ActionGateDecision::Rejected {
                reason: format!(
                    "moeda '{}' não autorizada (permitida: '{}')",
                    candidate.currency, self.allowed_currency
                ),
            };
        }
        if candidate.amount_minor > self.max_amount_minor {
            return ActionGateDecision::Rejected {
                reason: format!(
                    "valor {} excede o teto autorizado de {} centavos",
                    candidate.amount_minor, self.max_amount_minor
                ),
            };
        }

        let policy_s = candidate.policy_epoch.to_string();
        let safety_s = candidate.safety_plane_epoch.to_string();
        let ts_s = now_unix.to_string();
        let gate_digest_hex = sha256_domain_hex(
            ACTION_GATE_DOMAIN,
            &[
                INVARIANT_M_S22,
                &candidate.act_id,
                &candidate.intent_digest_hex,
                &policy_s,
                &safety_s,
                &ts_s,
            ],
        );
        let gate_approval_id = format!("ag_{}", &gate_digest_hex[..16]);
        ActionGateDecision::Approved {
            gate_approval_id,
            gate_digest_hex,
            policy_epoch: candidate.policy_epoch,
            safety_plane_epoch: candidate.safety_plane_epoch,
            approved_at_unix: now_unix,
        }
    }
}

/// Ledger de receita e assinaturas ativas com proibição estrita de receita fantasma.
///
/// Nenhuma assinatura ativa ou MRR é persistido sem um [`ChargeFinalityReceiptV1H5`]
/// criptograficamente verificado com status [`FinalitySinkReceiptStatus::Confirmed`] e
/// estado [`EffectLedgerState::Commit`].
#[derive(Debug, Default, Clone)]
pub struct BillingRevenueLedger {
    subscriptions_by_tenant: BTreeMap<String, SubscriptionMrrState>,
}

impl BillingRevenueLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Persiste assinatura ativa e MRR apenas se houver recibo V1/H5 confirmado e estado `Commit`.
    pub fn activate_from_confirmed_receipt(
        &mut self,
        candidate: &CandidateActCharge,
        receipt: Option<&ChargeFinalityReceiptV1H5>,
        ledger_state: EffectLedgerState,
    ) -> Result<SubscriptionMrrState, GovernedChargeError> {
        let Some(receipt) = receipt else {
            return Err(GovernedChargeError::PhantomRevenueBlocked(
                "recibo V1/H5 ausente".into(),
            ));
        };
        if ledger_state != EffectLedgerState::Commit {
            return Err(GovernedChargeError::PhantomRevenueBlocked(format!(
                "estado do Effect Ledger é '{}' (obrigatório: 'Commit')",
                ledger_state
            )));
        }
        receipt.verify_integrity()?;
        if receipt.status != FinalitySinkReceiptStatus::Confirmed {
            return Err(GovernedChargeError::PhantomRevenueBlocked(format!(
                "recibo V1/H5 '{}' possui status '{}' (obrigatório: 'Confirmed')",
                receipt.receipt_id,
                receipt.status.as_str()
            )));
        }
        if receipt.intent_digest_hex != candidate.intent_digest_hex
            || receipt.amount_minor != candidate.amount_minor
            || receipt.currency != candidate.currency
            || receipt.rail != candidate.rail
        {
            return Err(GovernedChargeError::BindingMismatch(
                "recibo V1/H5 não corresponde ao CandidateActCharge".into(),
            ));
        }

        let state = SubscriptionMrrState {
            tenant_id: candidate.tenant_id.clone(),
            subscription_id: candidate.subscription_id.clone(),
            plan_tier: candidate.plan_tier.clone(),
            active: true,
            mrr_minor_brl: receipt.amount_minor,
            confirmed_receipt_id: receipt.receipt_id.clone(),
            confirmed_receipt_digest_hex: receipt.receipt_digest_hex.clone(),
            activated_at_unix: receipt.settled_at_unix,
        };
        self.subscriptions_by_tenant
            .insert(candidate.tenant_id.clone(), state.clone());
        Ok(state)
    }

    /// Suspende a assinatura ativa e estorna o MRR em resposta a contingência Ring 6 (`G0`).
    pub fn reverse_for_contingency(&mut self, tenant_id: &str, disputed_amount_minor: u64) -> u64 {
        let Some(sub) = self.subscriptions_by_tenant.get_mut(tenant_id) else {
            return 0;
        };
        let reversed = sub.mrr_minor_brl.min(disputed_amount_minor);
        sub.mrr_minor_brl = sub.mrr_minor_brl.saturating_sub(reversed);
        sub.active = false;
        reversed
    }

    /// Retorna a assinatura ativa do tenant, se existir.
    #[must_use]
    pub fn active_subscription(&self, tenant_id: &str) -> Option<&SubscriptionMrrState> {
        self.subscriptions_by_tenant
            .get(tenant_id)
            .filter(|sub| sub.active)
    }

    /// Retorna o registro de assinatura do tenant (ativo ou suspenso).
    #[must_use]
    pub fn subscription(&self, tenant_id: &str) -> Option<&SubscriptionMrrState> {
        self.subscriptions_by_tenant.get(tenant_id)
    }

    /// Retorna o MRR total confirmado (somente assinaturas ativas).
    #[must_use]
    pub fn total_confirmed_mrr_minor_brl(&self) -> u64 {
        self.subscriptions_by_tenant
            .values()
            .filter(|sub| sub.active)
            .map(|sub| sub.mrr_minor_brl)
            .sum()
    }
}

/// Registro interno de uma operação de cobrança executada pelo pipeline.
#[derive(Debug, Clone)]
struct ExecutedChargeRecord {
    candidate: CandidateActCharge,
    receipt: ChargeFinalityReceiptV1H5,
    effect_ledger_state: EffectLedgerState,
    transitions: Vec<EffectLedgerTransitionRecord>,
    reentry_tickets: Vec<Ring6G0ReentryTicket>,
}

/// Orquestrador ponta a ponta do Walking Skeleton "Cobrar R$ 1,00" (`M-S22`).
pub struct GovernedChargePipeline<G: ChargeActionGate, P: PspFinalitySink> {
    action_gate: G,
    finality_sink: P,
    revenue_ledger: BillingRevenueLedger,
    consumed_handles: BTreeSet<String>,
    consumed_operations: BTreeSet<String>,
    operations: BTreeMap<String, ExecutedChargeRecord>,
}

impl<G: ChargeActionGate, P: PspFinalitySink> GovernedChargePipeline<G, P> {
    #[must_use]
    pub fn new(action_gate: G, finality_sink: P) -> Self {
        Self {
            action_gate,
            finality_sink,
            revenue_ledger: BillingRevenueLedger::new(),
            consumed_handles: BTreeSet::new(),
            consumed_operations: BTreeSet::new(),
            operations: BTreeMap::new(),
        }
    }

    /// Acesso somente leitura ao [`BillingRevenueLedger`] para inspeção de MRR e assinaturas.
    #[must_use]
    pub fn revenue_ledger(&self) -> &BillingRevenueLedger {
        &self.revenue_ledger
    }

    /// Acesso somente leitura ao `Finality Sink` (PSP).
    #[must_use]
    pub fn finality_sink(&self) -> &P {
        &self.finality_sink
    }

    /// Retorna o histórico de transições canônicas do `EffectLedger` de uma operação.
    #[must_use]
    pub fn transitions_for(&self, operation_id: &str) -> Option<&[EffectLedgerTransitionRecord]> {
        self.operations
            .get(operation_id)
            .map(|rec| rec.transitions.as_slice())
    }

    /// Retorna os bilhetes Ring 6 -> `G0` emitidos para uma operação.
    #[must_use]
    pub fn reentry_tickets_for(&self, operation_id: &str) -> Option<&[Ring6G0ReentryTicket]> {
        self.operations
            .get(operation_id)
            .map(|rec| rec.reentry_tickets.as_slice())
    }

    /// Etapa 1 + 2: avalia [`CandidateActCharge`] no `ActionGate` e emite um
    /// [`SingleUseChargeHandle`] vinculado ao intento dentro da janela de 24h do Stripe.
    pub fn issue_single_use_handle(
        &self,
        candidate: &CandidateActCharge,
        now_unix: i64,
        handle_ttl_secs: i64,
    ) -> Result<SingleUseChargeHandle, GovernedChargeError> {
        candidate.validate()?;
        if handle_ttl_secs <= 0 || handle_ttl_secs > STRIPE_IDEMPOTENCY_WINDOW_SECS {
            return Err(GovernedChargeError::InvalidOrExpiredHandle(format!(
                "TTL do handle ({handle_ttl_secs}s) deve estar em 1..={STRIPE_IDEMPOTENCY_WINDOW_SECS}s (janela de 24h do Stripe)"
            )));
        }

        let (gate_approval_id, gate_digest_hex) =
            match self.action_gate.evaluate(candidate, now_unix) {
                ActionGateDecision::Approved {
                    gate_approval_id,
                    gate_digest_hex,
                    ..
                } => (gate_approval_id, gate_digest_hex),
                ActionGateDecision::Rejected { reason } => {
                    return Err(GovernedChargeError::ActionGateRejected(reason));
                }
            };

        let operation_id = sha256_domain_hex(
            OPERATION_ID_DOMAIN,
            &[
                INVARIANT_M_S22,
                &candidate.act_id,
                &candidate.intent_digest_hex,
                &gate_digest_hex,
            ],
        );
        let handle_id = format!("suh_{}", &operation_id[..16]);
        let idempotency_key = format!("arkhe_ms22_{}", &operation_id[..32]);
        let expires_at_unix = now_unix.checked_add(handle_ttl_secs).ok_or_else(|| {
            GovernedChargeError::InvalidOrExpiredHandle(
                "overflow ao calcular expires_at_unix".into(),
            )
        })?;

        Ok(SingleUseChargeHandle {
            handle_id,
            operation_id,
            usage_mode: HandleUsageMode::SingleUse,
            intent_digest_hex: candidate.intent_digest_hex.clone(),
            gate_approval_id,
            gate_digest_hex,
            idempotency_key,
            rail: candidate.rail,
            issued_at_unix: now_unix,
            expires_at_unix,
            state: SingleUseHandleState::Issued,
        })
    }

    /// Etapa 3 + 4: consome irreversivelmente o [`SingleUseChargeHandle`], executa no
    /// `Finality Sink` (PSP), valida o recibo V1/H5, registra transições no `EffectLedger`
    /// e só persiste MRR/assinatura ativa após confirmação V1/H5 + `Commit`.
    pub fn execute_with_handle(
        &mut self,
        candidate: CandidateActCharge,
        mut handle: SingleUseChargeHandle,
        now_unix: i64,
    ) -> Result<GovernedChargeOutcome, GovernedChargeError> {
        candidate.validate()?;
        if self.consumed_handles.contains(&handle.handle_id)
            || self.consumed_operations.contains(&handle.operation_id)
        {
            return Err(GovernedChargeError::SingleUseHandleAlreadyConsumed(
                handle.handle_id,
            ));
        }
        handle.validate_for_execution(&candidate, now_unix)?;

        let prepare_to_execute = EffectLedgerTransitionRecord::new(
            handle.operation_id.clone(),
            EffectLedgerState::Prepare,
            EffectLedgerState::Execute,
            1,
            None,
            None,
        )?;

        // Consumo irreversível SINGLE_USE antes de acionar o Finality Sink (PSP).
        handle.state = SingleUseHandleState::Consumed;
        self.consumed_handles.insert(handle.handle_id.clone());
        self.consumed_operations.insert(handle.operation_id.clone());

        let receipt = self
            .finality_sink
            .execute_charge(&candidate, &handle, now_unix)?;
        receipt.verify_integrity()?;
        if receipt.operation_id != handle.operation_id
            || receipt.handle_id != handle.handle_id
            || receipt.intent_digest_hex != candidate.intent_digest_hex
            || receipt.rail != candidate.rail
            || receipt.amount_minor != candidate.amount_minor
            || receipt.currency != candidate.currency
        {
            return Err(GovernedChargeError::BindingMismatch(
                "recibo V1/H5 retornado pelo PSP não corresponde ao handle/intento".into(),
            ));
        }

        let (final_state, second_transition, subscription_state) = match receipt.status {
            FinalitySinkReceiptStatus::Confirmed => {
                let commit = EffectLedgerTransitionRecord::new(
                    handle.operation_id.clone(),
                    EffectLedgerState::Execute,
                    EffectLedgerState::Commit,
                    2,
                    Some(receipt.receipt_digest_hex.clone()),
                    None,
                )?;
                let sub = self.revenue_ledger.activate_from_confirmed_receipt(
                    &candidate,
                    Some(&receipt),
                    EffectLedgerState::Commit,
                )?;
                (EffectLedgerState::Commit, commit, Some(sub))
            }
            FinalitySinkReceiptStatus::PendingReconciliation => {
                let rec = EffectLedgerTransitionRecord::new(
                    handle.operation_id.clone(),
                    EffectLedgerState::Execute,
                    EffectLedgerState::ReconciliationRequired,
                    2,
                    None,
                    Some("recibo V1/H5 pendente de conciliação no PSP".into()),
                )?;
                (EffectLedgerState::ReconciliationRequired, rec, None)
            }
            FinalitySinkReceiptStatus::Failed => {
                let comp = EffectLedgerTransitionRecord::new(
                    handle.operation_id.clone(),
                    EffectLedgerState::Execute,
                    EffectLedgerState::Compensate,
                    2,
                    None,
                    Some("cobrança recusada pelo Finality Sink (PSP)".into()),
                )?;
                (EffectLedgerState::Compensate, comp, None)
            }
        };

        let transitions = vec![prepare_to_execute, second_transition];
        let operation_id = handle.operation_id.clone();
        self.operations.insert(
            operation_id.clone(),
            ExecutedChargeRecord {
                candidate,
                receipt: receipt.clone(),
                effect_ledger_state: final_state,
                transitions: transitions.clone(),
                reentry_tickets: Vec::new(),
            },
        );

        Ok(GovernedChargeOutcome {
            operation_id,
            handle,
            receipt,
            effect_ledger_state: final_state,
            ledger_transitions: transitions,
            subscription_state,
        })
    }

    /// Executa o fluxo completo ponta a ponta (`ActionGate` -> `SingleUseChargeHandle` ->
    /// `Finality Sink` -> recibo V1/H5 -> `EffectLedger` -> MRR/assinatura ativa).
    pub fn execute_charge(
        &mut self,
        candidate: CandidateActCharge,
        now_unix: i64,
        handle_ttl_secs: i64,
    ) -> Result<GovernedChargeOutcome, GovernedChargeError> {
        let handle = self.issue_single_use_handle(&candidate, now_unix, handle_ttl_secs)?;
        self.execute_with_handle(candidate, handle, now_unix)
    }

    /// Etapa 5: trata contingência pós-execução diferenciada por trilho (Cartão via chargeback;
    /// Pix Automático via MED 2.0, sem chargeback, conciliação somente após 21h BRT),
    /// reentrando em `G0` via Ring 6 e estornando/suspendendo o MRR correspondente.
    pub fn handle_contingency(
        &mut self,
        event: RailContingencyEvent,
        now_unix: i64,
    ) -> Result<Ring6G0ReentryTicket, GovernedChargeError> {
        match event {
            RailContingencyEvent::CardChargeback {
                chargeback_id,
                operation_id,
                psp_transaction_id,
                reason_code,
                disputed_amount_minor,
                reported_at_unix,
            } => {
                let record = self
                    .operations
                    .get_mut(&operation_id)
                    .ok_or_else(|| GovernedChargeError::UnknownOperation(operation_id.clone()))?;
                if record.candidate.rail != PaymentRail::Card {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "Pix Automático não possui chargeback; utilize RailContingencyEvent::PixMed20 (MED 2.0)"
                            .into(),
                    ));
                }
                if chargeback_id.trim().is_empty() || reason_code.trim().is_empty() {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "chargeback_id e reason_code são obrigatórios".into(),
                    ));
                }
                if psp_transaction_id != record.receipt.psp_transaction_id {
                    return Err(GovernedChargeError::BindingMismatch(
                        "psp_transaction_id do chargeback diverge do recibo V1/H5".into(),
                    ));
                }
                if disputed_amount_minor == 0
                    || disputed_amount_minor > record.candidate.amount_minor
                {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "disputed_amount_minor fora da faixa válida da cobrança".into(),
                    ));
                }

                let mrr_reversed = self
                    .revenue_ledger
                    .reverse_for_contingency(&record.candidate.tenant_id, disputed_amount_minor);
                let ts_s = reported_at_unix.to_string();
                let ticket_digest = sha256_domain_hex(
                    RING6_REENTRY_DOMAIN,
                    &[
                        "CARD_CHARGEBACK",
                        &chargeback_id,
                        &operation_id,
                        &psp_transaction_id,
                        &reason_code,
                        &ts_s,
                    ],
                );
                let ticket = Ring6G0ReentryTicket {
                    ticket_id: format!("r6g0_{}", &ticket_digest[..16]),
                    operation_id,
                    rail: PaymentRail::Card,
                    contingency_kind: "CARD_CHARGEBACK".to_owned(),
                    canonical_ring6_path: CANONICAL_RING6_REENTRY_PATH.to_owned(),
                    reentry_gate: CANONICAL_REENTRY_GATE.to_owned(),
                    mrr_reversed_minor_brl: mrr_reversed,
                    subscription_suspended: true,
                    reconciliation_after_21h_brt: false,
                    reentered_at_unix: now_unix,
                };
                record.reentry_tickets.push(ticket.clone());
                Ok(ticket)
            }
            RailContingencyEvent::PixMed20 {
                med_protocol_id,
                operation_id,
                end_to_end_id,
                infraction_reason,
                disputed_amount_minor,
                reported_at_unix,
                reconciliation_hour_brt,
            } => {
                let record = self
                    .operations
                    .get_mut(&operation_id)
                    .ok_or_else(|| GovernedChargeError::UnknownOperation(operation_id.clone()))?;
                if record.candidate.rail != PaymentRail::PixAutomatico {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "MED 2.0 aplica-se exclusivamente ao trilho Pix Automático".into(),
                    ));
                }
                if med_protocol_id.trim().is_empty() || infraction_reason.trim().is_empty() {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "med_protocol_id e infraction_reason são obrigatórios".into(),
                    ));
                }
                if end_to_end_id != record.receipt.psp_transaction_id {
                    return Err(GovernedChargeError::BindingMismatch(
                        "end_to_end_id do MED 2.0 diverge do recibo V1/H5".into(),
                    ));
                }
                if disputed_amount_minor == 0
                    || disputed_amount_minor > record.candidate.amount_minor
                {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "disputed_amount_minor fora da faixa válida da cobrança Pix".into(),
                    ));
                }
                if reconciliation_hour_brt > 23 {
                    return Err(GovernedChargeError::UnsupportedRailContingency(
                        "reconciliation_hour_brt deve estar entre 0 e 23".into(),
                    ));
                }
                if reconciliation_hour_brt < PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT {
                    return Err(GovernedChargeError::PixReconciliationWindowNotOpen {
                        hour_brt: reconciliation_hour_brt,
                        required_cutoff_hour_brt: PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT,
                    });
                }

                let mrr_reversed = self
                    .revenue_ledger
                    .reverse_for_contingency(&record.candidate.tenant_id, disputed_amount_minor);
                let ts_s = reported_at_unix.to_string();
                let hour_s = reconciliation_hour_brt.to_string();
                let ticket_digest = sha256_domain_hex(
                    RING6_REENTRY_DOMAIN,
                    &[
                        "PIX_MED_2_0",
                        &med_protocol_id,
                        &operation_id,
                        &end_to_end_id,
                        &infraction_reason,
                        &ts_s,
                        &hour_s,
                    ],
                );
                let ticket = Ring6G0ReentryTicket {
                    ticket_id: format!("r6g0_{}", &ticket_digest[..16]),
                    operation_id,
                    rail: PaymentRail::PixAutomatico,
                    contingency_kind: "PIX_MED_2_0".to_owned(),
                    canonical_ring6_path: CANONICAL_RING6_REENTRY_PATH.to_owned(),
                    reentry_gate: CANONICAL_REENTRY_GATE.to_owned(),
                    mrr_reversed_minor_brl: mrr_reversed,
                    subscription_suspended: true,
                    reconciliation_after_21h_brt: true,
                    reentered_at_unix: now_unix,
                };
                record.reentry_tickets.push(ticket.clone());
                Ok(ticket)
            }
        }
    }

    /// Retorna o estado atual do `EffectLedger` para uma operação executada.
    #[must_use]
    pub fn effect_ledger_state_for(&self, operation_id: &str) -> Option<EffectLedgerState> {
        self.operations
            .get(operation_id)
            .map(|rec| rec.effect_ledger_state)
    }
}
