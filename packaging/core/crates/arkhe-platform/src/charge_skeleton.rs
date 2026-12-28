//! Interface canônica do Walking Skeleton "Cobrar R$ 1,00" e recibo `V1/H5`.
//!
//! Define o contrato determinístico e *fail-closed* para a cadeia:
//! `Candidate Act -> SINGLE_USE -> V1/H5 -> Ring 6 -> G0`,
//! desacoplando o sink de PSP (`Stripe` e `Pix Automático / MED 2.0`)
//! antes da conexão de webhooks reais.
//!
//! ## Contrato Canônico do Recibo `"arkhe-charge-receipt-v1-h5/v1"` (Passo 5)
//!
//! Todo recibo selado [`ChargeReceiptV1H5`] serializado em JSON segue estritamente
//! `#[serde(deny_unknown_fields)]` com os 17 campos obrigatórios:
//! - `schema`: `"arkhe-charge-receipt-v1-h5/v1"`
//! - `receipt_id`: 64 hex minúsculos, idêntico a `receipt_digest_sha256`
//! - `candidate_act_digest`: 64 hex minúsculos
//! - `single_use_nonce_hex`: 32 hex minúsculos (128 bits)
//! - `tenant_id`: identificador válido (`1..=64` caracteres `[a-z0-9-]`)
//! - `psp_rail`: `"stripe"` ou `"pix_automatico_med2"`
//! - `amount_minor`: inteiro estritamente positivo (`> 0`, nunca ponto flutuante)
//! - `currency`: código ISO-4217 com 3 letras ASCII maiúsculas (`"BRL"` obrigatório em Pix Automático)
//! - `pricing_gate`: objeto [`PricingGateDecision`] com `verdict == "allowed"`, sem `denial_reason`,
//!   coerente com `tenant_id`, `amount_minor` e `currency`
//! - `settlement`: objeto [`PspSettlementProof`] coerente com `psp_rail`, `amount_minor` e `currency`
//!   (`pix_end_to_end_id` no formato BCB de 32 caracteres iniciando em `'E'` e `med2_dispute_id`
//!   não vazio quando `psp_rail == "pix_automatico_med2"`; campos opcionais ausentes são omitidos)
//! - `fs_state`: `"consumed"` (recibos admitidos nunca permanecem em `"in_flight"`)
//! - `v1_log_digest`: `SHA-256("ARKHE:CHARGE:V1_LOG:v1\0" || canonical_json({candidate_act_digest, issued_at_unix, settlement, single_use_nonce_hex}))`
//! - `h5_anchor_digest`: `SHA-256("ARKHE:CHARGE:H5_ANCHOR:v1\0" || canonical_json({fs_state:"consumed", policy_epoch, reconciliation_route, safety_plane_epoch, single_use_nonce_hex, v1_log_digest}))`
//! - `ring6`: objeto [`Ring6Attestation`] com `verdict == "admitted"`, `escalation_path == RING6_CANONICAL_ESCALATION_PATH`,
//!   `reconciliation_route == V1_H5_RECONCILIATION_ROUTE`, `policy_epoch >= 1` e `safety_plane_epoch >= 1`
//! - `g0_decision`: `{"decision":"allow","receipt_digest_sha256":"<receipt_digest_sha256>"}`
//! - `issued_at_unix`: inteiro `>= 0`
//! - `receipt_digest_sha256`: `SHA-256("ARKHE:CHARGE:RECEIPT_V1_H5:v1\0" || canonical_json({amount_minor, candidate_act_digest, currency, fs_state, h5_anchor_digest, issued_at_unix, pricing_gate, psp_rail, ring6, schema, settlement, single_use_nonce_hex, tenant_id, v1_log_digest}))`
//!
//! Onde `canonical_json(...)` é UTF-8 compacto (`","` e `":"`, sem espaços) com chaves
//! ordenadas lexicograficamente em todos os níveis.
//!
//! ## Contrato de Saída do Verificador Externo Independente
//!
//! O verificador independente (`scripts/verify_charge_receipt_v1_h5.py`, biblioteca padrão Python,
//! sem importar `arkhe-platform`) aceita um caminho de arquivo JSON ou `-` (stdin) e emite
//! em `stdout` exatamente um objeto JSON [`ExternalVerificationVerdict`] no esquema
//! `"arkhe-charge-receipt-verification-verdict/v1"`:
//!
//! ```json
//! {
//!   "schema": "arkhe-charge-receipt-verification-verdict/v1",
//!   "status": "PASS",
//!   "receipt_schema": "arkhe-charge-receipt-v1-h5/v1",
//!   "receipt_digest_sha256": "<64-hex>",
//!   "checks_passed": ["schema_v1_h5", "..."],
//!   "errors": []
//! }
//! ```
//!
//! - **Aprovação:** código de saída `0`, `status: "PASS"` e `errors: []`.
//! - **Rejeição (*fail-closed*):** código de saída `1`, `status: "FAIL_CLOSED"`
//!   e lista `errors` não vazia com diagnósticos prefixados por `"FAIL_CLOSED: ..."`.

use crate::saas_governance::{
    evaluate_pricing_gate, PricingBootConfig, PricingGateDecision, PricingGateVerdict,
};
use crate::{is_hex64, valid_id};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// Schema do ato candidato de cobrança.
pub const CHARGE_CANDIDATE_ACT_SCHEMA: &str = "arkhe-charge-candidate-act/v1";
/// Schema do token criptográfico de uso único (`SINGLE_USE`).
pub const CHARGE_SINGLE_USE_SCHEMA: &str = "arkhe-charge-single-use/v1";
/// Schema único versionado do recibo selado `V1/H5`.
pub const CHARGE_RECEIPT_V1_H5_SCHEMA: &str = "arkhe-charge-receipt-v1-h5/v1";
/// Schema da especificação JSON canônica para verificação externa independente (Passo 5).
pub const CHARGE_RECEIPT_EXTERNAL_VERIFIER_SPEC_SCHEMA: &str =
    "arkhe-charge-receipt-verifier-spec/v1";
/// Schema do veredito JSON *fail-closed* emitido pelo verificador externo independente.
pub const CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA: &str =
    "arkhe-charge-receipt-verification-verdict/v1";

/// Valor canônico do Walking Skeleton "Cobrar R$ 1,00" em centavos (inteiro exato).
pub const WALKING_SKELETON_AMOUNT_MINOR: i64 = 100;
/// Moeda canônica do Walking Skeleton "Cobrar R$ 1,00".
pub const WALKING_SKELETON_CURRENCY: &str = "BRL";
/// Teto padrão de nonces `SINGLE_USE` mantidos em memória por [`SingleUseReplayGuard`].
pub const DEFAULT_MAX_SINGLE_USE_NONCES: usize = 65_536;
/// Teto padrão de recibos selados mantidos em memória no diário `V1` de [`DeterministicChargeEngine`].
pub const DEFAULT_MAX_V1_JOURNAL_ENTRIES: usize = 65_536;

/// Caminho canônico de escalonamento Ring 0–6 v7.
pub const RING6_CANONICAL_ESCALATION_PATH: &str =
    "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]";
/// Rota canônica de reconciliação `V1/H5`.
pub const V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";

/// Separador de domínio canônico para digest do `Candidate Act`.
pub const DOMAIN_CANDIDATE_ACT: &[u8] = b"ARKHE:CHARGE:CANDIDATE_ACT:v1\0";
/// Separador de domínio canônico para assinatura Ed25519 do token `SINGLE_USE`.
pub const DOMAIN_SINGLE_USE: &[u8] = b"ARKHE:CHARGE:SINGLE_USE:v1\0";
/// Separador de domínio canônico para digest do log imutável `V1`.
pub const DOMAIN_V1_LOG: &[u8] = b"ARKHE:CHARGE:V1_LOG:v1\0";
/// Separador de domínio canônico para digest da âncora `H5`.
pub const DOMAIN_H5_ANCHOR: &[u8] = b"ARKHE:CHARGE:H5_ANCHOR:v1\0";
/// Separador de domínio canônico para digest final do recibo `V1/H5`.
pub const DOMAIN_RECEIPT_V1_H5: &[u8] = b"ARKHE:CHARGE:RECEIPT_V1_H5:v1\0";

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
    /// Pré-condição obrigatória de plano, coorte e grandfathering emitida por `saas_governance` (Passo 2).
    pub pricing_gate: PricingGateDecision,
    /// Política obrigatória quando `psp_rail == PspRail::PixAutomaticoMed2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med2_policy: Option<Med2DisputePolicy>,
}

impl ChargeCandidateAct {
    /// Construtor canônico do Walking Skeleton "Cobrar R$ 1,00" (`100` centavos em `BRL`).
    #[allow(clippy::too_many_arguments)]
    pub fn cobrar_1_real(
        act_id: impl Into<String>,
        tenant_id: impl Into<String>,
        psp_rail: PspRail,
        purpose_digest_sha256: impl Into<String>,
        policy_epoch: u64,
        safety_plane_epoch: u64,
        created_at_unix: i64,
        pricing_gate: PricingGateDecision,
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
            pricing_gate,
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
        validate_pricing_gate_against_act(
            &self.tenant_id,
            self.amount_minor,
            &self.currency,
            &self.pricing_gate,
        )?;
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
            "pricing_gate": self.pricing_gate,
            "psp_rail": self.psp_rail.as_str(),
            "purpose_digest_sha256": self.purpose_digest_sha256,
            "safety_plane_epoch": self.safety_plane_epoch,
            "schema": self.schema,
            "tenant_id": self.tenant_id,
        });
        sha256_domain_hex(
            DOMAIN_CANDIDATE_ACT,
            canonical_json_string(&canonical).as_bytes(),
        )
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
        out.extend_from_slice(canonical_json_string(&body).as_bytes());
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
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum G0GateDecision {
    Allow { receipt_digest_sha256: String },
    Deny { code: String, reason: String },
}

/// Especificação JSON canônica para verificação externa independente do recibo `V1/H5` (Passo 5).
///
/// Define de forma determinística os campos ordenados lexicograficamente, os separadores de domínio,
/// os algoritmos criptográficos (`SHA-256` e `Ed25519`) e o contrato *fail-closed* de saída.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalReceiptVerificationSpec {
    pub schema: String,
    pub receipt_schema: String,
    pub canonical_json_rules: String,
    pub hash_algorithm: String,
    pub signature_algorithm: String,
    pub domain_candidate_act: String,
    pub domain_single_use: String,
    pub domain_v1_log: String,
    pub domain_h5_anchor: String,
    pub domain_receipt_v1_h5: String,
    pub receipt_digest_fields: Vec<String>,
    pub fail_closed_output_schema: String,
    pub fail_closed_exit_code_on_error: i32,
}

/// Formato de saída JSON *fail-closed* do verificador externo independente de recibos `V1/H5`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalVerificationVerdict {
    pub schema: String,
    /// `"PASS"` somente quando todas as invariantes passam; caso contrário `"FAIL_CLOSED"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_digest_sha256: Option<String>,
    pub checks_passed: Vec<String>,
    pub errors: Vec<String>,
}

/// Recibo determinístico selado `V1/H5` com atestação `Ring 6`, decisão `PricingGateDecision` e decisão `G0`.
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
    pub pricing_gate: PricingGateDecision,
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
    /// Retorna a especificação JSON canônica para verificação externa independente (Passo 5).
    pub fn external_verification_spec() -> ExternalReceiptVerificationSpec {
        ExternalReceiptVerificationSpec {
            schema: CHARGE_RECEIPT_EXTERNAL_VERIFIER_SPEC_SCHEMA.to_string(),
            receipt_schema: CHARGE_RECEIPT_V1_H5_SCHEMA.to_string(),
            canonical_json_rules: "compact_utf8_sorted_keys_no_whitespace".to_string(),
            hash_algorithm: "SHA-256".to_string(),
            signature_algorithm: "Ed25519".to_string(),
            domain_candidate_act: "ARKHE:CHARGE:CANDIDATE_ACT:v1\\0".to_string(),
            domain_single_use: "ARKHE:CHARGE:SINGLE_USE:v1\\0".to_string(),
            domain_v1_log: "ARKHE:CHARGE:V1_LOG:v1\\0".to_string(),
            domain_h5_anchor: "ARKHE:CHARGE:H5_ANCHOR:v1\\0".to_string(),
            domain_receipt_v1_h5: "ARKHE:CHARGE:RECEIPT_V1_H5:v1\\0".to_string(),
            receipt_digest_fields: vec![
                "amount_minor".to_string(),
                "candidate_act_digest".to_string(),
                "currency".to_string(),
                "fs_state".to_string(),
                "h5_anchor_digest".to_string(),
                "issued_at_unix".to_string(),
                "pricing_gate".to_string(),
                "psp_rail".to_string(),
                "ring6".to_string(),
                "schema".to_string(),
                "settlement".to_string(),
                "single_use_nonce_hex".to_string(),
                "tenant_id".to_string(),
                "v1_log_digest".to_string(),
            ],
            fail_closed_output_schema: CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA.to_string(),
            fail_closed_exit_code_on_error: 1,
        }
    }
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
        sha256_domain_hex(DOMAIN_V1_LOG, canonical_json_string(&payload).as_bytes())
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
        sha256_domain_hex(DOMAIN_H5_ANCHOR, canonical_json_string(&payload).as_bytes())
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
            "pricing_gate": self.pricing_gate,
            "psp_rail": self.psp_rail.as_str(),
            "ring6": self.ring6,
            "schema": self.schema,
            "settlement": self.settlement,
            "single_use_nonce_hex": self.single_use_nonce_hex,
            "tenant_id": self.tenant_id,
            "v1_log_digest": self.v1_log_digest,
        });
        sha256_domain_hex(
            DOMAIN_RECEIPT_V1_H5,
            canonical_json_string(&payload).as_bytes(),
        )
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
        validate_pricing_gate_against_act(
            &self.tenant_id,
            self.amount_minor,
            &self.currency,
            &self.pricing_gate,
        )
        .map_err(|err| ChargeError::ReceiptIntegrityFailure(err.to_string()))?;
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
    PricingGateRejected(String),
    ReceiptIntegrityFailure(String),
    StateLockPoisoned {
        component: &'static str,
    },
    CapacityLimitExceeded {
        component: &'static str,
        max_entries: usize,
    },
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
            Self::PricingGateRejected(msg) => {
                write!(f, "FAIL_CLOSED: portão de pricing/coorte/grandfathering recusou cobrança: {msg}")
            }
            Self::ReceiptIntegrityFailure(msg) => {
                write!(f, "FAIL_CLOSED: integridade do recibo V1/H5 violada: {msg}")
            }
            Self::StateLockPoisoned { component } => {
                write!(
                    f,
                    "FAIL_CLOSED: lock de estado envenenado em '{component}'"
                )
            }
            Self::CapacityLimitExceeded {
                component,
                max_entries,
            } => {
                write!(
                    f,
                    "FAIL_CLOSED: limite de capacidade excedido em '{component}' (max_entries={max_entries})"
                )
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

pub(crate) fn canonical_json_string(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("chave JSON válida"));
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        other => {
            out.push_str(&other.to_string());
        }
    }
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

fn is_valid_pix_e2e_id(s: &str) -> bool {
    s.len() == 32 && s.starts_with('E') && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Guarda atômica de uso único (`SINGLE_USE`) para o canal `H5 <-> FS`.
///
/// Garante que cada `nonce_hex` execute no máximo uma liquidação bem-sucedida:
/// - Reserva `InFlight` antes de invocar o sink PSP (bloqueando concorrência);
/// - Em falha do sink PSP, libera `InFlight` deixando o token não consumido;
/// - Em sucesso, promove atomicamente para `Consumed` bloqueando qualquer replay.
#[derive(Debug)]
pub struct SingleUseReplayGuard {
    states: Mutex<HashMap<String, FinalitySinkState>>,
    max_entries: usize,
}

impl Default for SingleUseReplayGuard {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_SINGLE_USE_NONCES)
    }
}

impl SingleUseReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cria um guarda `SINGLE_USE` com teto determinístico explícito de entradas em memória.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            max_entries,
        }
    }

    /// Retorna o teto máximo de nonces `SINGLE_USE` configurados para este guarda.
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Reserva atomicamente o nonce em estado `InFlight` antes do efeito no PSP.
    pub fn reserve_in_flight(&self, nonce_hex: &str) -> Result<(), ChargeError> {
        let mut guard = self
            .states
            .lock()
            .map_err(|_| ChargeError::StateLockPoisoned {
                component: "SingleUseReplayGuard",
            })?;
        match guard.get(nonce_hex) {
            Some(FinalitySinkState::Consumed) => Err(ChargeError::SingleUseReplay {
                nonce_hex: nonce_hex.to_string(),
            }),
            Some(FinalitySinkState::InFlight) => Err(ChargeError::SingleUseInFlight {
                nonce_hex: nonce_hex.to_string(),
            }),
            None => {
                if guard.len() >= self.max_entries {
                    return Err(ChargeError::CapacityLimitExceeded {
                        component: "SingleUseReplayGuard",
                        max_entries: self.max_entries,
                    });
                }
                guard.insert(nonce_hex.to_string(), FinalitySinkState::InFlight);
                Ok(())
            }
        }
    }

    /// Libera uma reserva `InFlight` quando o sink PSP falha antes da liquidação.
    pub fn release_in_flight(&self, nonce_hex: &str) -> Result<(), ChargeError> {
        let mut guard = self
            .states
            .lock()
            .map_err(|_| ChargeError::StateLockPoisoned {
                component: "SingleUseReplayGuard",
            })?;
        if matches!(guard.get(nonce_hex), Some(FinalitySinkState::InFlight)) {
            guard.remove(nonce_hex);
        }
        Ok(())
    }

    /// Promove atomicamente `InFlight -> Consumed` após liquidação válida.
    pub fn mark_consumed(&self, nonce_hex: &str) -> Result<(), ChargeError> {
        let mut guard = self
            .states
            .lock()
            .map_err(|_| ChargeError::StateLockPoisoned {
                component: "SingleUseReplayGuard",
            })?;
        match guard.get(nonce_hex) {
            Some(FinalitySinkState::InFlight) => {
                guard.insert(nonce_hex.to_string(), FinalitySinkState::Consumed);
                Ok(())
            }
            Some(FinalitySinkState::Consumed) => Err(ChargeError::SingleUseReplay {
                nonce_hex: nonce_hex.to_string(),
            }),
            None => Err(ChargeError::ReceiptIntegrityFailure(format!(
                "nonce '{nonce_hex}' ausente em H5 <-> FS no fechamento"
            ))),
        }
    }

    /// Consulta o estado atual de um nonce no canal `H5 <-> FS` em modo *fail-closed*.
    pub fn state_of_checked(
        &self,
        nonce_hex: &str,
    ) -> Result<Option<FinalitySinkState>, ChargeError> {
        let guard = self
            .states
            .lock()
            .map_err(|_| ChargeError::StateLockPoisoned {
                component: "SingleUseReplayGuard",
            })?;
        Ok(guard.get(nonce_hex).copied())
    }

    /// Consulta o estado atual de um nonce no canal `H5 <-> FS`.
    pub fn state_of(&self, nonce_hex: &str) -> Option<FinalitySinkState> {
        self.state_of_checked(nonce_hex)
            .expect("FAIL_CLOSED: lock de SingleUseReplayGuard envenenado")
    }
}

/// Contexto de política dual-epoch e limites do Ring 6 para o Walking Skeleton.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ring6PolicyContext {
    pub expected_policy_epoch: u64,
    pub expected_safety_plane_epoch: u64,
    pub max_charge_minor: i64,
    pub kill_switch_engaged: bool,
}

impl Ring6PolicyContext {
    /// Política canônica do Walking Skeleton "Cobrar R$ 1,00" (teto exato de 100 centavos).
    pub const fn cobrar_1_real_default(
        expected_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
    ) -> Self {
        Self {
            expected_policy_epoch,
            expected_safety_plane_epoch,
            max_charge_minor: WALKING_SKELETON_AMOUNT_MINOR,
            kill_switch_engaged: false,
        }
    }
}

/// Núcleo determinístico da cadeia `Candidate Act -> SINGLE_USE -> V1/H5 -> Ring 6 -> G0`.
pub struct DeterministicChargeEngine {
    verifying_key: VerifyingKey,
    policy: Ring6PolicyContext,
    pricing_config: Option<PricingBootConfig>,
    replay_guard: SingleUseReplayGuard,
    v1_journal: Mutex<Vec<ChargeReceiptV1H5>>,
    max_v1_journal_entries: usize,
}

impl DeterministicChargeEngine {
    pub fn new(verifying_key: VerifyingKey, policy: Ring6PolicyContext) -> Self {
        Self {
            verifying_key,
            policy,
            pricing_config: None,
            replay_guard: SingleUseReplayGuard::new(),
            v1_journal: Mutex::new(Vec::new()),
            max_v1_journal_entries: DEFAULT_MAX_V1_JOURNAL_ENTRIES,
        }
    }

    /// Configura tetos determinísticos explícitos para o guarda `SINGLE_USE` e para o diário `V1`.
    pub fn with_capacity_limits(
        mut self,
        max_single_use_nonces: usize,
        max_v1_journal_entries: usize,
    ) -> Self {
        self.replay_guard.max_entries = max_single_use_nonces;
        self.max_v1_journal_entries = max_v1_journal_entries;
        self
    }

    /// Retorna o teto máximo de entradas configurado para o diário `V1`.
    pub const fn max_v1_journal_entries(&self) -> usize {
        self.max_v1_journal_entries
    }

    /// Associa uma configuração de boot `PricingBootConfig` (`saas_governance`) ao motor.
    pub fn with_pricing_config(mut self, pricing_config: PricingBootConfig) -> Self {
        self.pricing_config = Some(pricing_config);
        self
    }

    /// Retorna uma cópia imutável do diário `V1` de recibos selados em modo *fail-closed*.
    pub fn v1_journal_checked(&self) -> Result<Vec<ChargeReceiptV1H5>, ChargeError> {
        let guard = self
            .v1_journal
            .lock()
            .map_err(|_| ChargeError::StateLockPoisoned {
                component: "DeterministicChargeEngine::v1_journal",
            })?;
        Ok(guard.clone())
    }

    /// Retorna uma cópia imutável do diário `V1` de recibos selados.
    pub fn v1_journal(&self) -> Vec<ChargeReceiptV1H5> {
        self.v1_journal_checked()
            .expect("FAIL_CLOSED: lock de DeterministicChargeEngine::v1_journal envenenado")
    }

    /// Consulta o estado `H5 <-> FS` de um nonce `SINGLE_USE` em modo *fail-closed*.
    pub fn single_use_state_checked(
        &self,
        nonce_hex: &str,
    ) -> Result<Option<FinalitySinkState>, ChargeError> {
        self.replay_guard.state_of_checked(nonce_hex)
    }

    /// Consulta o estado `H5 <-> FS` de um nonce `SINGLE_USE`.
    pub fn single_use_state(&self, nonce_hex: &str) -> Option<FinalitySinkState> {
        self.replay_guard.state_of(nonce_hex)
    }

    /// Executa deterministicamente a cadeia completa:
    /// `Candidate Act -> SINGLE_USE -> Ring 6 pre-flight -> ChargeSink -> V1/H5 -> G0`.
    pub fn execute(
        &self,
        act: &ChargeCandidateAct,
        token: &SingleUseChargeToken,
        sink: &dyn ChargeSink,
        now_unix: i64,
    ) -> Result<ChargeReceiptV1H5, ChargeError> {
        // 1. Candidate Act + pré-condição PricingGateDecision (validação estrutural fail-closed)
        act.validate()?;
        if let Some(pricing_config) = &self.pricing_config {
            let now_dt = DateTime::<Utc>::from_timestamp(now_unix, 0).ok_or_else(|| {
                ChargeError::PricingGateRejected(
                    "now_unix fora do intervalo UTC para avaliação de pricing".to_string(),
                )
            })?;
            let live_decision = evaluate_pricing_gate(
                pricing_config,
                &act.tenant_id,
                &act.pricing_gate.cohort_id,
                &act.pricing_gate.plan_tier,
                act.amount_minor,
                &act.currency,
                now_dt,
            )
            .map_err(|err| ChargeError::PricingGateRejected(err.to_string()))?;
            if live_decision.verdict != PricingGateVerdict::Allowed {
                return Err(ChargeError::PricingGateRejected(
                    live_decision.denial_reason.unwrap_or_else(|| {
                        "política contínua de coorte/grandfathering recusou a cobrança".to_string()
                    }),
                ));
            }
            if live_decision.price_book_version != act.pricing_gate.price_book_version
                || live_decision.authorized_amount_minor != act.pricing_gate.authorized_amount_minor
                || live_decision.currency != act.pricing_gate.currency
                || live_decision.grandfathered != act.pricing_gate.grandfathered
            {
                return Err(ChargeError::PricingGateRejected(
                    "PricingGateDecision do Candidate Act diverge da política ativa de coorte/grandfathering"
                        .to_string(),
                ));
            }
        }
        let candidate_act_digest = act.canonical_digest_sha256();

        // 2. SINGLE_USE (autenticação Ed25519 estrita, janela temporal e vínculo com Candidate Act)
        token.verify(act, &self.verifying_key, now_unix)?;

        // 3. Ring 6 pre-flight (kill-switch, dual-epoch, teto de valor e trilho do sink)
        if self.policy.kill_switch_engaged {
            return Err(ChargeError::Ring6KillSwitchActive);
        }
        if act.policy_epoch != self.policy.expected_policy_epoch
            || act.safety_plane_epoch != self.policy.expected_safety_plane_epoch
        {
            return Err(ChargeError::Ring6EpochMismatch {
                expected_policy_epoch: self.policy.expected_policy_epoch,
                actual_policy_epoch: act.policy_epoch,
                expected_safety_plane_epoch: self.policy.expected_safety_plane_epoch,
                actual_safety_plane_epoch: act.safety_plane_epoch,
            });
        }
        if act.amount_minor > self.policy.max_charge_minor {
            return Err(ChargeError::Ring6AmountCapExceeded {
                amount_minor: act.amount_minor,
                max_charge_minor: self.policy.max_charge_minor,
            });
        }
        let sink_rail = sink.rail();
        if sink_rail != act.psp_rail {
            return Err(ChargeError::RailMismatch {
                expected: act.psp_rail,
                actual: sink_rail,
            });
        }

        // 3b. Pré-voo fail-closed de capacidade e saúde do diário V1 antes de reservar SINGLE_USE ou acionar o sink PSP.
        {
            let journal = self
                .v1_journal
                .lock()
                .map_err(|_| ChargeError::StateLockPoisoned {
                    component: "DeterministicChargeEngine::v1_journal",
                })?;
            if journal.len() >= self.max_v1_journal_entries {
                return Err(ChargeError::CapacityLimitExceeded {
                    component: "DeterministicChargeEngine::v1_journal",
                    max_entries: self.max_v1_journal_entries,
                });
            }
        }

        // 4. Reserva atômica SINGLE_USE em H5 <-> FS (`InFlight`) antes de acionar o sink PSP.
        self.replay_guard.reserve_in_flight(&token.nonce_hex)?;

        // 5. Invocação do sink PSP (em caso de erro, libera `InFlight` para não consumir o token).
        let settlement = match sink.execute_charge(act, token, now_unix) {
            Ok(proof) => proof,
            Err(err) => {
                self.replay_guard.release_in_flight(&token.nonce_hex)?;
                return Err(err);
            }
        };

        // 6. Validação fail-closed da prova de liquidação retornada pelo PSP.
        if let Err(err) = validate_settlement_against_act(act, &settlement) {
            self.replay_guard.release_in_flight(&token.nonce_hex)?;
            return Err(err);
        }

        // 7. Consumo irreversível em `H5 <-> FS` (`InFlight -> Consumed`).
        self.replay_guard.mark_consumed(&token.nonce_hex)?;

        // 8. Selagem do recibo `V1/H5`, atestação `Ring 6` e decisão `G0`.
        let v1_log_digest = ChargeReceiptV1H5::compute_v1_log_digest(
            &candidate_act_digest,
            &token.nonce_hex,
            &settlement,
            now_unix,
        );
        let h5_anchor_digest = ChargeReceiptV1H5::compute_h5_anchor_digest(
            &v1_log_digest,
            &token.nonce_hex,
            act.policy_epoch,
            act.safety_plane_epoch,
        );
        let ring6 = Ring6Attestation {
            escalation_path: RING6_CANONICAL_ESCALATION_PATH.to_string(),
            reconciliation_route: V1_H5_RECONCILIATION_ROUTE.to_string(),
            verdict: Ring6Verdict::Admitted,
            policy_epoch: act.policy_epoch,
            safety_plane_epoch: act.safety_plane_epoch,
        };
        let mut receipt = ChargeReceiptV1H5 {
            schema: CHARGE_RECEIPT_V1_H5_SCHEMA.to_string(),
            receipt_id: String::new(),
            candidate_act_digest,
            single_use_nonce_hex: token.nonce_hex.clone(),
            tenant_id: act.tenant_id.clone(),
            psp_rail: act.psp_rail,
            amount_minor: act.amount_minor,
            currency: act.currency.clone(),
            pricing_gate: act.pricing_gate.clone(),
            settlement,
            fs_state: FinalitySinkState::Consumed,
            v1_log_digest,
            h5_anchor_digest,
            ring6,
            g0_decision: G0GateDecision::Deny {
                code: "PENDING_SEAL".to_string(),
                reason: "recibo ainda não selado".to_string(),
            },
            issued_at_unix: now_unix,
            receipt_digest_sha256: String::new(),
        };
        let digest = receipt.compute_receipt_digest();
        receipt.receipt_id = digest.clone();
        receipt.receipt_digest_sha256 = digest.clone();
        receipt.g0_decision = G0GateDecision::Allow {
            receipt_digest_sha256: digest,
        };
        receipt.verify_integrity()?;

        let mut journal = self
            .v1_journal
            .lock()
            .map_err(|_| ChargeError::StateLockPoisoned {
                component: "DeterministicChargeEngine::v1_journal",
            })?;
        if journal.len() >= self.max_v1_journal_entries {
            return Err(ChargeError::CapacityLimitExceeded {
                component: "DeterministicChargeEngine::v1_journal",
                max_entries: self.max_v1_journal_entries,
            });
        }
        journal.push(receipt.clone());

        Ok(receipt)
    }
}

fn validate_pricing_gate_against_act(
    tenant_id: &str,
    amount_minor: i64,
    currency: &str,
    gate: &PricingGateDecision,
) -> Result<(), ChargeError> {
    gate.validate()
        .map_err(|err| ChargeError::PricingGateRejected(err.to_string()))?;
    if gate.verdict != PricingGateVerdict::Allowed {
        return Err(ChargeError::PricingGateRejected(
            gate.denial_reason
                .clone()
                .unwrap_or_else(|| "decisão de pricing negada".to_string()),
        ));
    }
    if gate.tenant_id != tenant_id {
        return Err(ChargeError::PricingGateRejected(format!(
            "tenant_id '{}' da PricingGateDecision diverge do Candidate Act '{}'",
            gate.tenant_id, tenant_id
        )));
    }
    if gate.currency != currency {
        return Err(ChargeError::PricingGateRejected(format!(
            "moeda '{}' da PricingGateDecision diverge do Candidate Act '{}'",
            gate.currency, currency
        )));
    }
    if gate.authorized_amount_minor != amount_minor {
        return Err(ChargeError::PricingGateRejected(format!(
            "valor autorizado {} da PricingGateDecision diverge do Candidate Act {}",
            gate.authorized_amount_minor, amount_minor
        )));
    }
    Ok(())
}

fn validate_settlement_against_act(
    act: &ChargeCandidateAct,
    settlement: &PspSettlementProof,
) -> Result<(), ChargeError> {
    if settlement.psp_rail != act.psp_rail {
        return Err(ChargeError::SettlementMismatch(format!(
            "trilho '{}' diverge de '{}'",
            settlement.psp_rail.as_str(),
            act.psp_rail.as_str()
        )));
    }
    if settlement.amount_minor != act.amount_minor {
        return Err(ChargeError::SettlementMismatch(format!(
            "valor liquidado {} diverge do Candidate Act {}",
            settlement.amount_minor, act.amount_minor
        )));
    }
    if settlement.currency != act.currency {
        return Err(ChargeError::SettlementMismatch(format!(
            "moeda liquidada '{}' diverge do Candidate Act '{}'",
            settlement.currency, act.currency
        )));
    }
    if settlement.provider_tx_id.trim().is_empty() {
        return Err(ChargeError::SettlementMismatch(
            "provider_tx_id ausente na prova de liquidação".to_string(),
        ));
    }
    if act.psp_rail == PspRail::PixAutomaticoMed2 {
        let Some(e2e) = settlement.pix_end_to_end_id.as_deref() else {
            return Err(ChargeError::SettlementMismatch(
                "pix_end_to_end_id obrigatório para Pix Automático / MED 2.0".to_string(),
            ));
        };
        if !is_valid_pix_e2e_id(e2e) {
            return Err(ChargeError::SettlementMismatch(format!(
                "pix_end_to_end_id '{e2e}' fora do formato BCB de 32 caracteres"
            )));
        }
        if settlement
            .med2_dispute_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
        {
            return Err(ChargeError::SettlementMismatch(
                "med2_dispute_id obrigatório quando MED 2.0 está ativo".to_string(),
            ));
        }
    }
    Ok(())
}

/// Adaptador simulado determinístico do PSP **Stripe** para o Walking Skeleton "Cobrar R$ 1,00".
#[derive(Debug, Default)]
pub struct SimulatedStripeSink {
    fail_next_attempts: AtomicU32,
    executed_tx_ids: Mutex<Vec<String>>,
}

impl SimulatedStripeSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configura falhas transitórias determinísticas nas próximas `count` tentativas.
    pub fn with_transient_failures(count: u32) -> Self {
        Self {
            fail_next_attempts: AtomicU32::new(count),
            executed_tx_ids: Mutex::new(Vec::new()),
        }
    }

    /// Lista os `provider_tx_id` efetivamente liquidados neste sink simulado.
    pub fn executed_tx_ids(&self) -> Vec<String> {
        self.executed_tx_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ChargeSink for SimulatedStripeSink {
    fn rail(&self) -> PspRail {
        PspRail::Stripe
    }

    fn execute_charge(
        &self,
        act: &ChargeCandidateAct,
        token: &SingleUseChargeToken,
        now_unix: i64,
    ) -> Result<PspSettlementProof, ChargeError> {
        let decremented =
            self.fail_next_attempts
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
        if decremented.is_ok() {
            return Err(ChargeError::PspSinkFailure {
                rail: PspRail::Stripe,
                retryable: true,
                message: "falha transitória simulada do PSP Stripe (429/503)".to_string(),
            });
        }

        let seed = sha256_domain_hex(
            b"ARKHE:PSP:STRIPE:SIM:v1\0",
            format!(
                "{}:{}:{}:{}",
                act.canonical_digest_sha256(),
                token.nonce_hex,
                act.amount_minor,
                act.currency
            )
            .as_bytes(),
        );
        let provider_tx_id = format!("pi_sim_{}", &seed[..24]);
        self.executed_tx_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(provider_tx_id.clone());

        Ok(PspSettlementProof {
            psp_rail: PspRail::Stripe,
            provider_tx_id,
            pix_end_to_end_id: None,
            med2_dispute_id: None,
            amount_minor: act.amount_minor,
            currency: act.currency.clone(),
            settled_at_unix: now_unix,
            simulated: true,
        })
    }
}

/// Adaptador simulado determinístico do PSP **Pix Automático / MED 2.0** (BCB).
#[derive(Debug, Default)]
pub struct SimulatedPixAutomaticoMed2Sink {
    fail_next_attempts: AtomicU32,
    executed_e2e_ids: Mutex<Vec<String>>,
}

impl SimulatedPixAutomaticoMed2Sink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configura falhas transitórias determinísticas nas próximas `count` tentativas.
    pub fn with_transient_failures(count: u32) -> Self {
        Self {
            fail_next_attempts: AtomicU32::new(count),
            executed_e2e_ids: Mutex::new(Vec::new()),
        }
    }

    /// Lista os `end_to_end_id` BCB efetivamente liquidados neste sink simulado.
    pub fn executed_e2e_ids(&self) -> Vec<String> {
        self.executed_e2e_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ChargeSink for SimulatedPixAutomaticoMed2Sink {
    fn rail(&self) -> PspRail {
        PspRail::PixAutomaticoMed2
    }

    fn execute_charge(
        &self,
        act: &ChargeCandidateAct,
        token: &SingleUseChargeToken,
        now_unix: i64,
    ) -> Result<PspSettlementProof, ChargeError> {
        let policy = act.med2_policy.as_ref().ok_or_else(|| {
            ChargeError::Med2PolicyViolation(
                "mandato MED 2.0 ausente na execução do sink Pix Automático".to_string(),
            )
        })?;
        policy.validate()?;

        let decremented =
            self.fail_next_attempts
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
        if decremented.is_ok() {
            return Err(ChargeError::PspSinkFailure {
                rail: PspRail::PixAutomaticoMed2,
                retryable: true,
                message: "indisponibilidade transitória simulada do SPI/Pix Automático".to_string(),
            });
        }

        let seed = sha256_domain_hex(
            b"ARKHE:PSP:PIX_MED2:SIM:v1\0",
            format!(
                "{}:{}:{}:{}",
                act.canonical_digest_sha256(),
                token.nonce_hex,
                policy.mandate_id,
                now_unix
            )
            .as_bytes(),
        );
        // Formato BCB: 32 caracteres alfanuméricos começando com 'E' + ISPB sintético de 8 dígitos + 23 hex.
        let e2e_id = format!("E00000000{}", seed[..23].to_ascii_uppercase());
        let med2_dispute_id = format!("med2_sim_{}", &seed[23..39]);
        let provider_tx_id = format!("pix_auto_sim_{}", &seed[..20]);

        self.executed_e2e_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(e2e_id.clone());

        Ok(PspSettlementProof {
            psp_rail: PspRail::PixAutomaticoMed2,
            provider_tx_id,
            pix_end_to_end_id: Some(e2e_id),
            med2_dispute_id: Some(med2_dispute_id),
            amount_minor: act.amount_minor,
            currency: act.currency.clone(),
            settled_at_unix: now_unix,
            simulated: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn purpose_digest() -> String {
        "a".repeat(64)
    }

    fn pix_med2_policy() -> Med2DisputePolicy {
        Med2DisputePolicy {
            mandate_id: "mandato-pix-auto-001".to_string(),
            med2_enabled: true,
            dispute_window_hours: 1920,
            max_auto_debit_minor: WALKING_SKELETON_AMOUNT_MINOR,
        }
    }

    fn test_pricing_gate(tenant_id: &str, evaluated_at_unix: i64) -> PricingGateDecision {
        PricingGateDecision::allowed(
            tenant_id,
            "starter",
            "cohort-2026-q4-br",
            "pb-2026-v1",
            WALKING_SKELETON_CURRENCY,
            WALKING_SKELETON_AMOUNT_MINOR,
            false,
            evaluated_at_unix,
        )
    }

    #[test]
    fn deterministic_cobrar_1_real_produces_identical_v1_h5_receipts_for_same_inputs() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let now = 1_766_450_000;

        let act = ChargeCandidateAct::cobrar_1_real(
            "act-cobrar-1-real-01",
            "tenant-br-01",
            PspRail::PixAutomaticoMed2,
            purpose_digest(),
            7,
            3,
            now - 5,
            test_pricing_gate("tenant-br-01", now - 5),
            Some(pix_med2_policy()),
        );
        let token = SingleUseChargeToken::issue(
            "0123456789abcdef0123456789abcdef",
            &act,
            now - 10,
            now + 300,
            "key-ring6-v1",
            &sk,
        );

        let engine_a =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(7, 3));
        let engine_b =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(7, 3));

        let receipt_a = engine_a
            .execute(&act, &token, &SimulatedPixAutomaticoMed2Sink::new(), now)
            .expect("primeira execução determinística deve passar");
        let receipt_b = engine_b
            .execute(&act, &token, &SimulatedPixAutomaticoMed2Sink::new(), now)
            .expect("segunda execução com mesmas entradas deve ser idêntica");

        assert_eq!(receipt_a, receipt_b);
        assert_eq!(receipt_a.amount_minor, 100);
        assert_eq!(receipt_a.currency, "BRL");
        assert_eq!(receipt_a.fs_state, FinalitySinkState::Consumed);
        assert_eq!(receipt_a.ring6.verdict, Ring6Verdict::Admitted);
        assert!(matches!(
            receipt_a.g0_decision,
            G0GateDecision::Allow { .. }
        ));
        receipt_a.verify_integrity().expect("integridade V1/H5");
    }

    #[test]
    fn single_use_replay_is_rejected_and_failed_psp_leaves_token_unused() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let now = 1_766_450_100;

        let act = ChargeCandidateAct::cobrar_1_real(
            "act-stripe-retry-01",
            "tenant-br-02",
            PspRail::Stripe,
            purpose_digest(),
            2,
            2,
            now - 5,
            test_pricing_gate("tenant-br-02", now - 5),
            None,
        );
        let nonce = "fedcba9876543210fedcba9876543210";
        let token =
            SingleUseChargeToken::issue(nonce, &act, now - 10, now + 60, "key-ring6-v1", &sk);

        let engine =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(2, 2));
        let sink = SimulatedStripeSink::with_transient_failures(1);

        // 1. Primeira tentativa falha no sink PSP -> token permanece não consumido.
        let err = engine
            .execute(&act, &token, &sink, now)
            .expect_err("falha transitória do sink deve abortar fail-closed");
        assert!(matches!(
            err,
            ChargeError::PspSinkFailure {
                rail: PspRail::Stripe,
                retryable: true,
                ..
            }
        ));
        assert_eq!(engine.single_use_state(nonce), None);
        assert!(sink.executed_tx_ids().is_empty());

        // 2. Retentativa com o mesmo token SINGLE_USE agora liquida exatamente uma vez.
        let receipt = engine
            .execute(&act, &token, &sink, now + 1)
            .expect("retentativa após falha do sink deve liquidar uma única vez");
        assert_eq!(
            engine.single_use_state(nonce),
            Some(FinalitySinkState::Consumed)
        );
        assert_eq!(sink.executed_tx_ids().len(), 1);
        receipt.verify_integrity().expect("integridade do recibo");

        // 3. Replay do mesmo token SINGLE_USE é bloqueado em H5 <-> FS sem acionar o sink.
        let replay = engine
            .execute(&act, &token, &sink, now + 2)
            .expect_err("replay de token consumido deve falhar fechado");
        assert_eq!(
            replay,
            ChargeError::SingleUseReplay {
                nonce_hex: nonce.to_string(),
            }
        );
        assert_eq!(sink.executed_tx_ids().len(), 1);
    }

    #[test]
    fn ring6_kill_switch_and_epoch_mismatch_fail_closed_before_sink() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let now = 1_766_450_200;

        let act = ChargeCandidateAct::cobrar_1_real(
            "act-ring6-gate-01",
            "tenant-br-03",
            PspRail::Stripe,
            purpose_digest(),
            5,
            4,
            now - 1,
            test_pricing_gate("tenant-br-03", now - 1),
            None,
        );
        let token = SingleUseChargeToken::issue(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &act,
            now - 5,
            now + 60,
            "key-ring6-v1",
            &sk,
        );
        let sink = SimulatedStripeSink::new();

        // Kill-switch ativo bloqueia antes de tocar no sink.
        let mut kill_policy = Ring6PolicyContext::cobrar_1_real_default(5, 4);
        kill_policy.kill_switch_engaged = true;
        let kill_engine = DeterministicChargeEngine::new(vk, kill_policy);
        assert_eq!(
            kill_engine.execute(&act, &token, &sink, now),
            Err(ChargeError::Ring6KillSwitchActive)
        );
        assert!(sink.executed_tx_ids().is_empty());

        // Divergência de dual-epoch bloqueia antes de tocar no sink.
        let epoch_engine =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(6, 4));
        assert!(matches!(
            epoch_engine.execute(&act, &token, &sink, now),
            Err(ChargeError::Ring6EpochMismatch {
                expected_policy_epoch: 6,
                actual_policy_epoch: 5,
                ..
            })
        ));
        assert!(sink.executed_tx_ids().is_empty());
    }

    #[test]
    fn pricing_gate_with_grandfathering_and_boot_config_is_enforced_fail_closed() {
        use crate::saas_governance::CohortPricingPolicy;
        use std::collections::{BTreeMap, BTreeSet};

        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let now = 1_766_450_300i64;
        let now_dt = DateTime::<Utc>::from_timestamp(now, 0).expect("timestamp válido");

        let mut plan_entitlements = BTreeMap::new();
        plan_entitlements.insert(
            "starter".to_string(),
            BTreeSet::from(["core_charge".to_string()]),
        );

        let pricing_config = PricingBootConfig {
            current_plan_entitlements: plan_entitlements,
            cohort_policies: vec![CohortPricingPolicy {
                cohort_id: "cohort-early-2026-br".to_string(),
                plan_tier: "starter".to_string(),
                price_book_version: "pb-legacy-2026-v1".to_string(),
                currency: WALKING_SKELETON_CURRENCY.to_string(),
                monthly_base_minor: WALKING_SKELETON_AMOUNT_MINOR,
                unit_price_minor: WALKING_SKELETON_AMOUNT_MINOR,
                grandfathered_features: BTreeSet::from(["legacy_pix_zero_fee".to_string()]),
            }],
            grants: Vec::new(),
            feature_flags: Vec::new(),
        };

        // 1. Decisão autorizada com grandfathering via saas_governance::evaluate_pricing_gate.
        let allowed_decision = evaluate_pricing_gate(
            &pricing_config,
            "tenant-gf-01",
            "cohort-early-2026-br",
            "starter",
            WALKING_SKELETON_AMOUNT_MINOR,
            WALKING_SKELETON_CURRENCY,
            now_dt,
        )
        .expect("coorte com grandfathering deve ser avaliada com sucesso");
        assert_eq!(allowed_decision.verdict, PricingGateVerdict::Allowed);
        assert!(allowed_decision.grandfathered);

        let engine =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(9, 4))
                .with_pricing_config(pricing_config.clone());
        let sink = SimulatedStripeSink::new();

        let act = ChargeCandidateAct::cobrar_1_real(
            "act-gf-ok-01",
            "tenant-gf-01",
            PspRail::Stripe,
            purpose_digest(),
            9,
            4,
            now - 5,
            allowed_decision.clone(),
            None,
        );
        let token = SingleUseChargeToken::issue(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &act,
            now - 10,
            now + 120,
            "key-ring6-v1",
            &sk,
        );
        let receipt = engine
            .execute(&act, &token, &sink, now)
            .expect("cobrança autorizada pelo gate de pricing/grandfathering deve passar");
        assert!(receipt.pricing_gate.grandfathered);
        assert_eq!(receipt.pricing_gate.cohort_id, "cohort-early-2026-br");
        receipt
            .verify_integrity()
            .expect("recibo com PricingGateDecision válido deve passar integridade");
        assert_eq!(sink.executed_tx_ids().len(), 1);

        // 2. Plano divergente retorna veredito Denied e bloqueia antes de acionar o sink PSP.
        let denied_decision = evaluate_pricing_gate(
            &pricing_config,
            "tenant-gf-01",
            "cohort-early-2026-br",
            "enterprise",
            WALKING_SKELETON_AMOUNT_MINOR,
            WALKING_SKELETON_CURRENCY,
            now_dt,
        )
        .expect("divergência de plano deve retornar PricingGateDecision::Denied");
        assert_eq!(denied_decision.verdict, PricingGateVerdict::Denied);
        let denied_act = ChargeCandidateAct::cobrar_1_real(
            "act-gf-denied-01",
            "tenant-gf-01",
            PspRail::Stripe,
            purpose_digest(),
            9,
            4,
            now - 2,
            denied_decision,
            None,
        );
        let denied_token = SingleUseChargeToken::issue(
            "cccccccccccccccccccccccccccccccc",
            &denied_act,
            now - 10,
            now + 120,
            "key-ring6-v1",
            &sk,
        );
        let denied_err = engine
            .execute(&denied_act, &denied_token, &sink, now)
            .expect_err("PricingGateDecision Denied deve falhar fechado antes do PSP");
        assert!(matches!(denied_err, ChargeError::PricingGateRejected(_)));
        assert_eq!(sink.executed_tx_ids().len(), 1);

        // 3. Decisão forjada (grandfathered=false quando a coorte exige true) falha contra PricingBootConfig.
        let mut forged_decision = allowed_decision;
        forged_decision.grandfathered = false;
        let forged_act = ChargeCandidateAct::cobrar_1_real(
            "act-gf-forged-01",
            "tenant-gf-01",
            PspRail::Stripe,
            purpose_digest(),
            9,
            4,
            now - 1,
            forged_decision,
            None,
        );
        let forged_token = SingleUseChargeToken::issue(
            "dddddddddddddddddddddddddddddddd",
            &forged_act,
            now - 10,
            now + 120,
            "key-ring6-v1",
            &sk,
        );
        let forged_err = engine
            .execute(&forged_act, &forged_token, &sink, now)
            .expect_err("PricingGateDecision divergente do PricingBootConfig deve falhar fechado");
        assert!(matches!(forged_err, ChargeError::PricingGateRejected(_)));
        assert_eq!(sink.executed_tx_ids().len(), 1);
    }

    #[test]
    fn external_verification_spec_matches_canonical_receipt_digest_contract() {
        let spec = ChargeReceiptV1H5::external_verification_spec();
        assert_eq!(spec.schema, CHARGE_RECEIPT_EXTERNAL_VERIFIER_SPEC_SCHEMA);
        assert_eq!(spec.receipt_schema, CHARGE_RECEIPT_V1_H5_SCHEMA);
        assert_eq!(
            spec.fail_closed_output_schema,
            CHARGE_RECEIPT_EXTERNAL_VERDICT_SCHEMA
        );
        assert_eq!(spec.hash_algorithm, "SHA-256");
        assert_eq!(spec.signature_algorithm, "Ed25519");
        assert_ne!(spec.fail_closed_exit_code_on_error, 0);
        // Garante que a lista de campos do digest está estritamente ordenada lexicograficamente.
        let mut sorted = spec.receipt_digest_fields.clone();
        sorted.sort();
        assert_eq!(spec.receipt_digest_fields, sorted);
        assert!(spec
            .receipt_digest_fields
            .iter()
            .any(|f| f == "pricing_gate"));
    }

    #[test]
    fn single_use_guard_and_v1_journal_fail_closed_on_capacity_and_poisoned_lock() {
        let sk = SigningKey::from_bytes(&[91u8; 32]);
        let vk = sk.verifying_key();
        let now = 1_766_520_000i64;
        let pricing_gate = PricingGateDecision::allowed(
            "tenant-cap-01",
            "starter",
            "cohort-2026-q4-br",
            "pb-2026-v1",
            WALKING_SKELETON_CURRENCY,
            WALKING_SKELETON_AMOUNT_MINOR,
            false,
            now - 5,
        );

        // 1. Saturação de capacidade no SingleUseReplayGuard bloqueia novo nonce sem afetar replay.
        let guard = SingleUseReplayGuard::with_max_entries(1);
        assert_eq!(guard.max_entries(), 1);
        let nonce_a = "10000000000000000000000000000001";
        let nonce_b = "10000000000000000000000000000002";
        guard
            .reserve_in_flight(nonce_a)
            .expect("primeira reserva deve caber no limite");
        guard
            .mark_consumed(nonce_a)
            .expect("promoção para Consumed deve suceder");
        assert_eq!(
            guard.reserve_in_flight(nonce_a),
            Err(ChargeError::SingleUseReplay {
                nonce_hex: nonce_a.to_string(),
            })
        );
        let cap_err = guard
            .reserve_in_flight(nonce_b)
            .expect_err("segundo nonce distinto deve exceder max_entries=1");
        assert_eq!(
            cap_err,
            ChargeError::CapacityLimitExceeded {
                component: "SingleUseReplayGuard",
                max_entries: 1,
            }
        );
        assert!(cap_err.to_string().starts_with("FAIL_CLOSED:"));

        // 2. Saturação de v1_journal em DeterministicChargeEngine bloqueia ANTES de acionar o sink PSP.
        let engine_journal_cap =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(5, 2))
                .with_capacity_limits(4, 1);
        assert_eq!(engine_journal_cap.max_v1_journal_entries(), 1);
        let sink = SimulatedStripeSink::new();

        let act_1 = ChargeCandidateAct::cobrar_1_real(
            "act-cap-01",
            "tenant-cap-01",
            PspRail::Stripe,
            purpose_digest(),
            5,
            2,
            now - 5,
            pricing_gate.clone(),
            None,
        );
        let token_1 = SingleUseChargeToken::issue(
            "20000000000000000000000000000001",
            &act_1,
            now - 10,
            now + 120,
            "key-cap-v1",
            &sk,
        );
        engine_journal_cap
            .execute(&act_1, &token_1, &sink, now)
            .expect("primeira cobrança deve caber no diário V1");
        assert_eq!(sink.executed_tx_ids().len(), 1);
        assert_eq!(
            engine_journal_cap
                .v1_journal_checked()
                .expect("leitura do diário V1 deve suceder")
                .len(),
            1
        );

        let act_2 = ChargeCandidateAct::cobrar_1_real(
            "act-cap-02",
            "tenant-cap-01",
            PspRail::Stripe,
            purpose_digest(),
            5,
            2,
            now - 4,
            pricing_gate,
            None,
        );
        let nonce_2 = "20000000000000000000000000000002";
        let token_2 =
            SingleUseChargeToken::issue(nonce_2, &act_2, now - 10, now + 120, "key-cap-v1", &sk);
        let journal_cap_err = engine_journal_cap
            .execute(&act_2, &token_2, &sink, now + 1)
            .expect_err("diário V1 saturado deve falhar fechado antes do sink PSP");
        assert_eq!(
            journal_cap_err,
            ChargeError::CapacityLimitExceeded {
                component: "DeterministicChargeEngine::v1_journal",
                max_entries: 1,
            }
        );
        assert_eq!(
            sink.executed_tx_ids().len(),
            1,
            "sink PSP não pode ser acionado quando v1_journal está saturado"
        );
        assert_eq!(
            engine_journal_cap
                .single_use_state_checked(nonce_2)
                .expect("consulta checked de SINGLE_USE deve suceder"),
            None,
            "nonce não deve ser reservado quando pré-voo de capacidade falha"
        );

        // 3. Envenenamento do Mutex de SingleUseReplayGuard falha fechado sem acionar o sink PSP.
        let engine_poison_guard =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(5, 2));
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _lock = engine_poison_guard
                    .replay_guard
                    .states
                    .lock()
                    .expect("lock inicial para envenenamento");
                panic!("envenenamento intencional de SingleUseReplayGuard");
            })
            .join()
        });
        assert_eq!(
            engine_poison_guard.single_use_state_checked(nonce_2),
            Err(ChargeError::StateLockPoisoned {
                component: "SingleUseReplayGuard",
            })
        );
        let poison_guard_sink = SimulatedStripeSink::new();
        let poison_guard_err = engine_poison_guard
            .execute(&act_2, &token_2, &poison_guard_sink, now + 2)
            .expect_err("SingleUseReplayGuard envenenado deve falhar fechado");
        assert_eq!(
            poison_guard_err,
            ChargeError::StateLockPoisoned {
                component: "SingleUseReplayGuard",
            }
        );
        assert!(poison_guard_err.to_string().starts_with("FAIL_CLOSED:"));
        assert!(poison_guard_sink.executed_tx_ids().is_empty());

        // 4. Envenenamento do Mutex de v1_journal falha fechado sem acionar o sink PSP.
        let engine_poison_journal =
            DeterministicChargeEngine::new(vk, Ring6PolicyContext::cobrar_1_real_default(5, 2));
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _lock = engine_poison_journal
                    .v1_journal
                    .lock()
                    .expect("lock inicial para envenenamento de v1_journal");
                panic!("envenenamento intencional de v1_journal");
            })
            .join()
        });
        assert_eq!(
            engine_poison_journal.v1_journal_checked(),
            Err(ChargeError::StateLockPoisoned {
                component: "DeterministicChargeEngine::v1_journal",
            })
        );
        let poison_journal_sink = SimulatedStripeSink::new();
        let poison_journal_err = engine_poison_journal
            .execute(&act_2, &token_2, &poison_journal_sink, now + 3)
            .expect_err("v1_journal envenenado deve falhar fechado");
        assert_eq!(
            poison_journal_err,
            ChargeError::StateLockPoisoned {
                component: "DeterministicChargeEngine::v1_journal",
            }
        );
        assert!(poison_journal_err.to_string().starts_with("FAIL_CLOSED:"));
        assert!(poison_journal_sink.executed_tx_ids().is_empty());
    }
}
