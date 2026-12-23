//! Interface canônica do Walking Skeleton "Cobrar R$ 1,00" e recibo `V1/H5`.
//!
//! Define o contrato determinístico e *fail-closed* para a cadeia:
//! `Candidate Act -> SINGLE_USE -> V1/H5 -> Ring 6 -> G0`,
//! desacoplando o sink de PSP (`Stripe` e `Pix Automático / MED 2.0`)
//! antes da conexão de webhooks reais.

use crate::{is_hex64, valid_id};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Schema do ato candidato de cobrança.
pub const CHARGE_CANDIDATE_ACT_SCHEMA: &str = "arkhe-charge-candidate-act/v1";
/// Schema do token criptográfico de uso único (`SINGLE_USE`).
pub const CHARGE_SINGLE_USE_SCHEMA: &str = "arkhe-charge-single-use/v1";
/// Schema do recibo selado `V1/H5`.
pub const CHARGE_RECEIPT_V1_H5_SCHEMA: &str = "arkhe-charge-receipt-v1-h5/v1";

/// Valor canônico do Walking Skeleton "Cobrar R$ 1,00" em centavos (inteiro exato).
pub const WALKING_SKELETON_AMOUNT_MINOR: i64 = 100;
/// Moeda canônica do Walking Skeleton "Cobrar R$ 1,00".
pub const WALKING_SKELETON_CURRENCY: &str = "BRL";

/// Caminho canônico de escalonamento Ring 0–6 v7.
pub const RING6_CANONICAL_ESCALATION_PATH: &str =
    "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]";
/// Rota canônica de reconciliação `V1/H5`.
pub const V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";

const DOMAIN_CANDIDATE_ACT: &[u8] = b"ARKHE:CHARGE:CANDIDATE_ACT:v1\0";
const DOMAIN_SINGLE_USE: &[u8] = b"ARKHE:CHARGE:SINGLE_USE:v1\0";
const DOMAIN_V1_LOG: &[u8] = b"ARKHE:CHARGE:V1_LOG:v1\0";
const DOMAIN_H5_ANCHOR: &[u8] = b"ARKHE:CHARGE:H5_ANCHOR:v1\0";
const DOMAIN_RECEIPT_V1_H5: &[u8] = b"ARKHE:CHARGE:RECEIPT_V1_H5:v1\0";

/// Trilho de liquidação do PSP suportado pelo Walking Skeleton.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PspRail {
    /// Cobrança via Stripe (PaymentIntent / Checkout).
    Stripe,
    /// Cobrança via Pix Automático com trilha de disputa MED 2.0 (BCB).
    PixAutomaticoMed2,
}

impl PspRail {
    /// Identificador canônico estável usado na derivação de hashes.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::PixAutomaticoMed2 => "pix_automatico_med2",
        }
    }
}

/// Política determinística de mandato e devolução MED 2.0 para Pix Automático.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Med2DisputePolicy {
    /// Identificador do mandato de recorrência autorizado pelo pagador.
    pub mandate_id: String,
    /// Indica se o mecanismo especial de devolução (MED 2.0) está ativo.
    pub med2_enabled: bool,
    /// Janela de contestação MED 2.0 em horas (ex.: 1920h = 80 dias).
    pub dispute_window_hours: u16,
    /// Teto máximo por débito automático em centavos (inteiro exato).
    pub max_auto_debit_minor: i64,
}

impl Med2DisputePolicy {
    /// Valida invariantes estruturais da política Pix Automático / MED 2.0.
    pub fn validate(&self) -> Result<(), ChargeError> {
        if !valid_id(&self.mandate_id) {
            return Err(ChargeError::InvalidCandidateAct(
                "mandate_id inválido para Pix Automático".to_string(),
            ));
        }
        if !self.med2_enabled {
            return Err(ChargeError::Med2PolicyViolation(
                "MED 2.0 deve permanecer habilitado em cobranças Pix Automático".to_string(),
            ));
        }
        if self.dispute_window_hours == 0 {
            return Err(ChargeError::Med2PolicyViolation(
                "dispute_window_hours deve ser maior que zero".to_string(),
            ));
        }
        if self.max_auto_debit_minor <= 0 {
            return Err(ChargeError::Med2PolicyViolation(
                "max_auto_debit_minor deve ser positivo".to_string(),
            ));
        }
        Ok(())
    }
}

/// Ato candidato (`Candidate Act`) submetido à cadeia fail-closed de cobrança.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChargeCandidateAct {
    pub schema: String,
    pub act_id: String,
    pub tenant_id: String,
    /// Valor em unidade mínima monetária (centavos, inteiro exato; nunca float).
    pub amount_minor: i64,
    /// Código ISO-4217 em maiúsculas (ex.: `"BRL"`).
    pub currency: String,
    pub psp_rail: PspRail,
    /// Digest SHA-256 (64 hex minúsculos) do propósito comercial vinculado.
    pub purpose_digest_sha256: String,
    /// Época de política (dual-epoch Ring 0–6).
    pub policy_epoch: u64,
    /// Época do SafetyPlane (dual-epoch Ring 0–6).
    pub safety_plane_epoch: u64,
    /// Carimbo de tempo Unix determinístico (segundos).
    pub created_at_unix: i64,
    /// Política obrigatória quando `psp_rail == PspRail::PixAutomaticoMed2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med2_policy: Option<Med2DisputePolicy>,
}

impl ChargeCandidateAct {
    /// Construtor canônico do Walking Skeleton "Cobrar R$ 1,00" (`100` centavos em `BRL`).
    pub fn cobrar_1_real(
        act_id: impl Into<String>,
        tenant_id: impl Into<String>,
        psp_rail: PspRail,
        purpose_digest_sha256: impl Into<String>,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        created_at_unix: i64,
        med2_policy: Option<Med2DisputePolicy>,
    ) -> Self {
        Self {
            schema: CHARGE_CANDIDATE_ACT_SCHEMA.to_string(),
            act_id: act_id.into(),
            tenant_id: tenant_id.into(),
            amount_minor: WALKING_SKELETON_AMOUNT_MINOR,
            currency: WALKING_SKELETON_CURRENCY.to_string(),
            psp_rail,
            purpose_digest_sha256: purpose_digest_sha256.into(),
            policy_epoch,
            safety_plane_epoch,
            created_at_unix,
            med2_policy,
        }
    }

    /// Valida todos os campos estruturais do `Candidate Act` em modo *fail-closed*.
    pub fn validate(&self) -> Result<(), ChargeError> {
        if self.schema != CHARGE_CANDIDATE_ACT_SCHEMA {
            return Err(ChargeError::InvalidCandidateAct(format!(
                "schema desconhecido '{}'",
                self.schema
            )));
        }
        if !valid_id(&self.act_id) {
            return Err(ChargeError::InvalidCandidateAct(
                "act_id fora dos limites válidos".to_string(),
            ));
        }
        if !valid_id(&self.tenant_id) {
            return Err(ChargeError::InvalidCandidateAct(
                "tenant_id fora dos limites válidos".to_string(),
            ));
        }
        if self.amount_minor <= 0 {
            return Err(ChargeError::InvalidCandidateAct(
                "amount_minor deve ser estritamente positivo".to_string(),
            ));
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(ChargeError::InvalidCandidateAct(format!(
                "moeda '{}' inválida (exigido ISO-4217 maiúsculo)",
                self.currency
            )));
        }
        if !is_hex64(&self.purpose_digest_sha256) {
            return Err(ChargeError::InvalidCandidateAct(
                "purpose_digest_sha256 deve ter 64 caracteres hexadecimais minúsculos".to_string(),
            ));
        }
        if self.policy_epoch == 0 || self.safety_plane_epoch == 0 {
            return Err(ChargeError::InvalidCandidateAct(
                "policy_epoch e safety_plane_epoch devem ser >= 1".to_string(),
            ));
        }
        if self.created_at_unix < 0 {
            return Err(ChargeError::InvalidCandidateAct(
                "created_at_unix não pode ser negativo".to_string(),
            ));
        }
        if self.psp_rail == PspRail::PixAutomaticoMed2 {
            if self.currency != WALKING_SKELETON_CURRENCY {
                return Err(ChargeError::Med2PolicyViolation(
                    "Pix Automático / MED 2.0 exige moeda BRL".to_string(),
                ));
            }
            let policy = self.med2_policy.as_ref().ok_or_else(|| {
                ChargeError::Med2PolicyViolation(
                    "med2_policy é obrigatória para Pix Automático / MED 2.0".to_string(),
                )
            })?;
            policy.validate()?;
            if self.amount_minor > policy.max_auto_debit_minor {
                return Err(ChargeError::Med2PolicyViolation(format!(
                    "valor {} excede teto do mandato MED 2.0 ({})",
                    self.amount_minor, policy.max_auto_debit_minor
                )));
            }
        }
        Ok(())
    }

    /// Calcula o digest SHA-256 canônico e determinístico do `Candidate Act`.
    pub fn canonical_digest_sha256(&self) -> String {
        let canonical = serde_json::json!({
            "act_id": self.act_id,
            "amount_minor": self.amount_minor,
            "created_at_unix": self.created_at_unix,
            "currency": self.currency,
            "med2_policy": self.med2_policy,
            "policy_epoch": self.policy_epoch,
            "psp_rail": self.psp_rail.as_str(),
            "purpose_digest_sha256": self.purpose_digest_sha256,
            "safety_plane_epoch": self.safety_plane_epoch,
            "schema": self.schema,
            "tenant_id": self.tenant_id,
        });
        sha256_domain_hex(DOMAIN_CANDIDATE_ACT, canonical.to_string().as_bytes())
    }
}

/// Token criptográfico de uso único (`SINGLE_USE`) vinculado ao digest exato do `Candidate Act`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SingleUseChargeToken {
    pub schema: String,
    /// Nonce único de 32 caracteres hexadecimais minúsculos (128 bits).
    pub nonce_hex: String,
    /// Digest SHA-256 (64 hex) do [`ChargeCandidateAct`] autorizado.
    pub candidate_act_digest: String,
    pub tenant_id: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub issuer_key_id: String,
    /// Assinatura Ed25519 em hexadecimal (128 caracteres).
    pub signature_hex: String,
}

impl SingleUseChargeToken {
    /// Constrói e assina um token `SINGLE_USE` para um [`ChargeCandidateAct`].
    pub fn issue(
        nonce_hex: impl Into<String>,
        act: &ChargeCandidateAct,
        issued_at_unix: i64,
        expires_at_unix: i64,
        issuer_key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Self {
        let mut token = Self {
            schema: CHARGE_SINGLE_USE_SCHEMA.to_string(),
            nonce_hex: nonce_hex.into(),
            candidate_act_digest: act.canonical_digest_sha256(),
            tenant_id: act.tenant_id.clone(),
            policy_epoch: act.policy_epoch,
            safety_plane_epoch: act.safety_plane_epoch,
            issued_at_unix,
            expires_at_unix,
            issuer_key_id: issuer_key_id.into(),
            signature_hex: String::new(),
        };
        let sig = signing_key.sign(&token.canonical_signing_bytes());
        token.signature_hex = hex::encode(sig.to_bytes());
        token
    }

    /// Pré-imagem canônica separada por domínio coberta pela assinatura Ed25519.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let body = serde_json::json!({
            "candidate_act_digest": self.candidate_act_digest,
            "expires_at_unix": self.expires_at_unix,
            "issued_at_unix": self.issued_at_unix,
            "issuer_key_id": self.issuer_key_id,
            "nonce_hex": self.nonce_hex,
            "policy_epoch": self.policy_epoch,
            "safety_plane_epoch": self.safety_plane_epoch,
            "schema": self.schema,
            "tenant_id": self.tenant_id,
        });
        let mut out = DOMAIN_SINGLE_USE.to_vec();
        out.extend_from_slice(body.to_string().as_bytes());
        out
    }

    /// Verifica estrutura, janela temporal, vínculo com `act` e assinatura Ed25519 estrita.
    pub fn verify(
        &self,
        act: &ChargeCandidateAct,
        verifying_key: &VerifyingKey,
        now_unix: i64,
    ) -> Result<(), ChargeError> {
        if self.schema != CHARGE_SINGLE_USE_SCHEMA {
            return Err(ChargeError::InvalidSingleUseToken(format!(
                "schema desconhecido '{}'",
                self.schema
            )));
        }
        if !is_hex32(&self.nonce_hex) {
            return Err(ChargeError::InvalidSingleUseToken(
                "nonce_hex deve ter exatamente 32 caracteres hexadecimais minúsculos".to_string(),
            ));
        }
        if !is_hex64(&self.candidate_act_digest) {
            return Err(ChargeError::InvalidSingleUseToken(
                "candidate_act_digest inválido".to_string(),
            ));
        }
        if !valid_id(&self.issuer_key_id) {
            return Err(ChargeError::InvalidSingleUseToken(
                "issuer_key_id inválido".to_string(),
            ));
        }
        if self.issued_at_unix >= self.expires_at_unix {
            return Err(ChargeError::InvalidSingleUseToken(
                "janela de validade do token SINGLE_USE malformada".to_string(),
            ));
        }
        if now_unix < self.issued_at_unix {
            return Err(ChargeError::InvalidSingleUseToken(
                "token SINGLE_USE ainda não está vigente".to_string(),
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(ChargeError::InvalidSingleUseToken(
                "token SINGLE_USE expirado".to_string(),
            ));
        }
        let expected_digest = act.canonical_digest_sha256();
        if self.candidate_act_digest != expected_digest {
            return Err(ChargeError::InvalidSingleUseToken(
                "candidate_act_digest divergente do Candidate Act".to_string(),
            ));
        }
        if self.tenant_id != act.tenant_id {
            return Err(ChargeError::InvalidSingleUseToken(
                "tenant_id do token SINGLE_USE diverge do Candidate Act".to_string(),
            ));
        }
        if self.policy_epoch != act.policy_epoch
            || self.safety_plane_epoch != act.safety_plane_epoch
        {
            return Err(ChargeError::Ring6EpochMismatch {
                expected_policy_epoch: act.policy_epoch,
                actual_policy_epoch: self.policy_epoch,
                expected_safety_plane_epoch: act.safety_plane_epoch,
                actual_safety_plane_epoch: self.safety_plane_epoch,
            });
        }
        let sig_bytes = hex::decode(&self.signature_hex).map_err(|_| {
            ChargeError::InvalidSingleUseToken("assinatura hexadecimal malformada".to_string())
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            ChargeError::InvalidSingleUseToken("assinatura Ed25519 deve ter 64 bytes".to_string())
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify_strict(&self.canonical_signing_bytes(), &signature)
            .map_err(|_| {
                ChargeError::InvalidSingleUseToken(
                    "assinatura Ed25519 do token SINGLE_USE inválida".to_string(),
                )
            })
    }
}

/// Estado transacional do canal `H5 <-> FS` no Ring 0.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FinalitySinkState {
    /// Cobrança reservada em validação no Finality Sink (`H5 <-> FS`).
    InFlight,
    /// Cobrança efetivada e token `SINGLE_USE` consumido de forma irreversível em `H5`.
    Consumed,
}

/// Prova de liquidação retornada por uma implementação de [`ChargeSink`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PspSettlementProof {
    pub psp_rail: PspRail,
    pub provider_tx_id: String,
    /// Identificador E2E do BCB (32 caracteres alfanuméricos) para Pix Automático.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pix_end_to_end_id: Option<String>,
    /// Identificador de registro MED 2.0 quando aplicável ao Pix Automático.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med2_dispute_id: Option<String>,
    pub amount_minor: i64,
    pub currency: String,
    pub settled_at_unix: i64,
    /// `true` para adaptadores simulados do Walking Skeleton antes de webhooks reais.
    pub simulated: bool,
}

/// Veredito determinístico do Ring 6 para a cobrança.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Ring6Verdict {
    /// Admitido após validação completa `Candidate Act -> SINGLE_USE -> V1/H5`.
    Admitted,
    /// Escalonado para `R8` por anomalia ou tentativa de replay.
    EscalatedToR8,
    /// Interrompido em modo *fail-closed* (ex.: kill-switch ativo ou divergência de época).
    HaltedFailClosed,
}

/// Atestação Ring 6 anexada ao recibo `V1/H5`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ring6Attestation {
    pub escalation_path: String,
    pub reconciliation_route: String,
    pub verdict: Ring6Verdict,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
}

/// Decisão final do portão `G0` ao término da cadeia.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum G0GateDecision {
    Allow { receipt_digest_sha256: String },
    Deny { code: String, reason: String },
}

/// Recibo determinístico selado `V1/H5` com atestação `Ring 6` e decisão `G0`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChargeReceiptV1H5 {
    pub schema: String,
    pub receipt_id: String,
    pub candidate_act_digest: String,
    pub single_use_nonce_hex: String,
    pub tenant_id: String,
    pub psp_rail: PspRail,
    pub amount_minor: i64,
    pub currency: String,
    pub settlement: PspSettlementProof,
    pub fs_state: FinalitySinkState,
    /// Digest imutável do registro no log `V1`.
    pub v1_log_digest: String,
    /// Digest da âncora de finalidade `H5` vinculando `V1`, liquidação e `SINGLE_USE`.
    pub h5_anchor_digest: String,
    pub ring6: Ring6Attestation,
    pub g0_decision: G0GateDecision,
    pub issued_at_unix: i64,
    /// Digest SHA-256 canônico cobrindo todo o recibo `V1/H5`.
    pub receipt_digest_sha256: String,
}

impl ChargeReceiptV1H5 {
    /// Deriva o digest canônico do registro no log imutável `V1`.
    pub fn compute_v1_log_digest(
        candidate_act_digest: &str,
        single_use_nonce_hex: &str,
        settlement: &PspSettlementProof,
        issued_at_unix: i64,
    ) -> String {
        let payload = serde_json::json!({
            "candidate_act_digest": candidate_act_digest,
            "issued_at_unix": issued_at_unix,
            "settlement": settlement,
            "single_use_nonce_hex": single_use_nonce_hex,
        });
        sha256_domain_hex(DOMAIN_V1_LOG, payload.to_string().as_bytes())
    }

    /// Deriva o digest da âncora `H5` (`V0 -> H5`, `H5 <-> FS`).
    pub fn compute_h5_anchor_digest(
        v1_log_digest: &str,
        single_use_nonce_hex: &str,
        policy_epoch: u64,
        safety_plane_epoch: u64,
    ) -> String {
        let payload = serde_json::json!({
            "fs_state": "consumed",
            "policy_epoch": policy_epoch,
            "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
            "safety_plane_epoch": safety_plane_epoch,
            "single_use_nonce_hex": single_use_nonce_hex,
            "v1_log_digest": v1_log_digest,
        });
        sha256_domain_hex(DOMAIN_H5_ANCHOR, payload.to_string().as_bytes())
    }

    /// Calcula o digest canônico do recibo (sem os campos derivados `receipt_digest_sha256` e `g0_decision`).
    pub fn compute_receipt_digest(&self) -> String {
        let payload = serde_json::json!({
            "amount_minor": self.amount_minor,
            "candidate_act_digest": self.candidate_act_digest,
            "currency": self.currency,
            "fs_state": self.fs_state,
            "h5_anchor_digest": self.h5_anchor_digest,
            "issued_at_unix": self.issued_at_unix,
            "psp_rail": self.psp_rail.as_str(),
            "ring6": self.ring6,
            "schema": self.schema,
            "settlement": self.settlement,
            "single_use_nonce_hex": self.single_use_nonce_hex,
            "tenant_id": self.tenant_id,
            "v1_log_digest": self.v1_log_digest,
        });
        sha256_domain_hex(DOMAIN_RECEIPT_V1_H5, payload.to_string().as_bytes())
    }

    /// Verifica offline a integridade criptográfica e os invariantes `V1/H5 -> Ring 6 -> G0` do recibo.
    pub fn verify_integrity(&self) -> Result<(), ChargeError> {
        if self.schema != CHARGE_RECEIPT_V1_H5_SCHEMA {
            return Err(ChargeError::ReceiptIntegrityFailure(format!(
                "schema de recibo desconhecido '{}'",
                self.schema
            )));
        }
        if self.fs_state != FinalitySinkState::Consumed {
            return Err(ChargeError::ReceiptIntegrityFailure(
                "recibo V1/H5 admitido exige fs_state == Consumed".to_string(),
            ));
        }
        if self.ring6.verdict != Ring6Verdict::Admitted
            || self.ring6.escalation_path != RING6_CANONICAL_ESCALATION_PATH
            || self.ring6.reconciliation_route != V1_H5_RECONCILIATION_ROUTE
        {
            return Err(ChargeError::ReceiptIntegrityFailure(
                "atestação Ring 6 inválida ou não admitida".to_string(),
            ));
        }
        let expected_v1 = Self::compute_v1_log_digest(
            &self.candidate_act_digest,
            &self.single_use_nonce_hex,
            &self.settlement,
            self.issued_at_unix,
        );
        if self.v1_log_digest != expected_v1 {
            return Err(ChargeError::ReceiptIntegrityFailure(
                "v1_log_digest divergente".to_string(),
            ));
        }
        let expected_h5 = Self::compute_h5_anchor_digest(
            &self.v1_log_digest,
            &self.single_use_nonce_hex,
            self.ring6.policy_epoch,
            self.ring6.safety_plane_epoch,
        );
        if self.h5_anchor_digest != expected_h5 {
            return Err(ChargeError::ReceiptIntegrityFailure(
                "h5_anchor_digest divergente".to_string(),
            ));
        }
        let expected_digest = self.compute_receipt_digest();
        if self.receipt_digest_sha256 != expected_digest || self.receipt_id != expected_digest {
            return Err(ChargeError::ReceiptIntegrityFailure(
                "receipt_digest_sha256/receipt_id divergente".to_string(),
            ));
        }
        match &self.g0_decision {
            G0GateDecision::Allow {
                receipt_digest_sha256,
            } if receipt_digest_sha256 == &expected_digest => Ok(()),
            _ => Err(ChargeError::ReceiptIntegrityFailure(
                "decisão G0 ausente ou divergente do receipt_digest_sha256".to_string(),
            )),
        }
    }
}

/// Erros *fail-closed* da cadeia `Candidate Act -> SINGLE_USE -> V1/H5 -> Ring 6 -> G0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChargeError {
    InvalidCandidateAct(String),
    InvalidSingleUseToken(String),
    SingleUseReplay {
        nonce_hex: String,
    },
    SingleUseInFlight {
        nonce_hex: String,
    },
    Ring6KillSwitchActive,
    Ring6EpochMismatch {
        expected_policy_epoch: u64,
        actual_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
        actual_safety_plane_epoch: u64,
    },
    Ring6AmountCapExceeded {
        amount_minor: i64,
        max_charge_minor: i64,
    },
    RailMismatch {
        expected: PspRail,
        actual: PspRail,
    },
    Med2PolicyViolation(String),
    PspSinkFailure {
        rail: PspRail,
        retryable: bool,
        message: String,
    },
    SettlementMismatch(String),
    ReceiptIntegrityFailure(String),
}

impl fmt::Display for ChargeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCandidateAct(msg) => {
                write!(f, "FAIL_CLOSED: Candidate Act inválido: {msg}")
            }
            Self::InvalidSingleUseToken(msg) => {
                write!(f, "FAIL_CLOSED: token SINGLE_USE inválido: {msg}")
            }
            Self::SingleUseReplay { nonce_hex } => write!(
                f,
                "FAIL_CLOSED: replay bloqueado em H5 <-> FS para nonce SINGLE_USE '{nonce_hex}' ({V1_H5_RECONCILIATION_ROUTE})"
            ),
            Self::SingleUseInFlight { nonce_hex } => write!(
                f,
                "FAIL_CLOSED: nonce SINGLE_USE '{nonce_hex}' já está em execução concorrente (in-flight)"
            ),
            Self::Ring6KillSwitchActive => write!(
                f,
                "FAIL_CLOSED: Ring 6 bloqueou cobrança com kill-switch ativo ({RING6_CANONICAL_ESCALATION_PATH})"
            ),
            Self::Ring6EpochMismatch {
                expected_policy_epoch,
                actual_policy_epoch,
                expected_safety_plane_epoch,
                actual_safety_plane_epoch,
            } => write!(
                f,
                "FAIL_CLOSED: divergência dual-epoch no Ring 6 (esperado policy={expected_policy_epoch}/safety={expected_safety_plane_epoch}, recebido policy={actual_policy_epoch}/safety={actual_safety_plane_epoch})"
            ),
            Self::Ring6AmountCapExceeded {
                amount_minor,
                max_charge_minor,
            } => write!(
                f,
                "FAIL_CLOSED: valor {amount_minor} excede limite Ring 6 ({max_charge_minor})"
            ),
            Self::RailMismatch { expected, actual } => write!(
                f,
                "FAIL_CLOSED: trilho PSP divergente (esperado {}, recebido {})",
                expected.as_str(),
                actual.as_str()
            ),
            Self::Med2PolicyViolation(msg) => {
                write!(f, "FAIL_CLOSED: violação de política Pix Automático/MED 2.0: {msg}")
            }
            Self::PspSinkFailure {
                rail,
                retryable,
                message,
            } => write!(
                f,
                "FAIL_CLOSED: falha no sink PSP {} (retryable={retryable}): {message}",
                rail.as_str()
            ),
            Self::SettlementMismatch(msg) => {
                write!(f, "FAIL_CLOSED: prova de liquidação divergente do Candidate Act: {msg}")
            }
            Self::ReceiptIntegrityFailure(msg) => {
                write!(f, "FAIL_CLOSED: integridade do recibo V1/H5 violada: {msg}")
            }
        }
    }
}

impl std::error::Error for ChargeError {}

/// Trait canônico do sink de cobrança PSP (Stripe ou Pix Automático / MED 2.0).
///
/// Implementações simuladas e futuras integrações reais de webhook implementam
/// este contrato determinístico sem contornar a cadeia `SINGLE_USE -> V1/H5 -> Ring 6 -> G0`.
pub trait ChargeSink: Send + Sync {
    /// Trilho de PSP atendido por este sink.
    fn rail(&self) -> PspRail;

    /// Executa a liquidação de cobrança para um `Candidate Act` previamente
    /// autenticado por `SingleUseChargeToken`, retornando a prova de liquidação.
    fn execute_charge(
        &self,
        act: &ChargeCandidateAct,
        token: &SingleUseChargeToken,
        now_unix: i64,
    ) -> Result<PspSettlementProof, ChargeError>;
}

pub(crate) fn sha256_domain_hex(domain: &[u8], payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(payload);
    hex::encode(hasher.finalize())
}

pub(crate) fn is_hex32(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
