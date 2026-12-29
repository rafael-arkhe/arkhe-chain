//! Política transacional P9 e emissão/verificação determinística de recibos `SPT-Txn`.
//!
//! Módulo puro e determinístico (sem imports de host, relógio, rede ou aleatoriedade)
//! projetado para compilação em `wasm32-unknown-unknown` e consumo via `wasmi` em
//! `arkhe-kernel` e `quadratic-agi/packages/agi-core`.
//!
//! Semântica estrita *fail-closed*:
//! - Contexto confiável (`P9TrustedContext`) pertence exclusivamente ao host.
//! - Qualquer violação de esquema, profundidade JSON, janela temporal, orçamento,
//!   allowlist, nonce ou aprovação humana resulta em `verdict = "DENY"` com
//!   `rejection_code` determinístico e `receipt = None`.
//! - Recibos `SPT-Txn` provam apenas avaliação determinística de política sobre as
//!   entradas apresentadas (`tau_level = "PROPOSAL"`), nunca liquidação financeira externa.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Versão ABI exportada por `arkhe_policy_p9_abi_version`.
pub const P9_ABI_VERSION: u64 = 1;

/// Esquema canônico da requisição transacional P9 (`SPT-Txn`).
pub const P9_TXN_REQUEST_SCHEMA: &str = "arkhe.p9.spt-txn.v1";

/// Esquema canônico do recibo `SPT-Txn`.
pub const SPT_TXN_RECEIPT_SCHEMA: &str = "arkhe.p9.spt-txn-receipt.v1";

/// Identificador normativo do tipo de recibo.
pub const SPT_TXN_RECEIPT_TYPE: &str = "SPT-Txn";

/// Identificador normativo da versão de política.
pub const P9_POLICY_VERSION: &str = "P9";

/// Nível epistêmico determinístico de avaliação off-chain (sem alegação de liquidação).
pub const SPT_TXN_TAU_LEVEL: &str = "PROPOSAL";

/// Limite máximo de tamanho de payload JSON aceito na fronteira P9 (64 KiB).
pub const MAX_P9_INPUT_BYTES: usize = 65_536;

/// Teto normativo de profundidade estrutural JSON (alinhado a B22/P9 `MAX_JSON_DEPTH`).
pub const MAX_P9_JSON_DEPTH: u32 = 32;

/// Separadores de domínio SHA-256 canônicos.
pub const DOMAIN_P9_POLICY: &[u8] = b"AKG:P9:POLICY:RULES:v1\0";
pub const DOMAIN_P9_REQUEST: &[u8] = b"AKG:P9:SPT_TXN:REQUEST:v1\0";
pub const DOMAIN_P9_RECEIPT: &[u8] = b"AKG:P9:SPT_TXN:RECEIPT:v1\0";
pub const DOMAIN_P9_STATUS_LIST: &[u8] = b"AKG:P9:STATUS_LIST:SNAPSHOT:v1\0";

/// Códigos determinísticos de rejeição *fail-closed* da política P9.
pub const ERR_P9_INPUT_TOO_LARGE: &str = "ERR_P9_INPUT_TOO_LARGE";
pub const ERR_P9_MAX_DEPTH: &str = "ERR_P9_MAX_DEPTH";
pub const ERR_P9_INVALID_JSON: &str = "ERR_P9_INVALID_JSON";
pub const ERR_P9_SCHEMA_VERSION: &str = "ERR_P9_SCHEMA_VERSION";
pub const ERR_P9_INVALID_FIELD: &str = "ERR_P9_INVALID_FIELD";
pub const ERR_P9_POLICY_DIGEST_MISMATCH: &str = "ERR_P9_POLICY_DIGEST_MISMATCH";
pub const ERR_P9_PRINCIPAL_DENIED: &str = "ERR_P9_PRINCIPAL_DENIED";
pub const ERR_P9_COUNTERPARTY_DENIED: &str = "ERR_P9_COUNTERPARTY_DENIED";
pub const ERR_P9_CURRENCY_DENIED: &str = "ERR_P9_CURRENCY_DENIED";
pub const ERR_P9_CAPABILITY_DENIED: &str = "ERR_P9_CAPABILITY_DENIED";
pub const ERR_P9_AMOUNT_ZERO: &str = "ERR_P9_AMOUNT_ZERO";
pub const ERR_P9_AMOUNT_EXCEEDS_LIMIT: &str = "ERR_P9_AMOUNT_EXCEEDS_LIMIT";
pub const ERR_P9_TOKEN_CEILING_EXCEEDED: &str = "ERR_P9_TOKEN_CEILING_EXCEEDED";
pub const ERR_P9_BUDGET_EXCEEDED: &str = "ERR_P9_BUDGET_EXCEEDED";
pub const ERR_P9_TIME_WINDOW: &str = "ERR_P9_TIME_WINDOW";
pub const ERR_P9_TTL_EXCEEDED: &str = "ERR_P9_TTL_EXCEEDED";
pub const ERR_P9_INVALID_NONCE: &str = "ERR_P9_INVALID_NONCE";
pub const ERR_P9_HUMAN_APPROVAL_REQUIRED: &str = "ERR_P9_HUMAN_APPROVAL_REQUIRED";
pub const ERR_P9_INVALID_POLICY: &str = "ERR_P9_INVALID_POLICY";
pub const ERR_P9_NON_MONOTONIC_TTL: &str = "R-I34:NON_MONOTONIC_TTL";
pub const ERR_P9_GRANT_REVOKED: &str = "R-I35:GRANT_REVOKED";
pub const ERR_P9_MISSING_STATUS_LIST: &str = "R-I35:MISSING_STATUS_LIST_SNAPSHOT";
pub const ERR_P9_INVALID_STATUS_LIST: &str = "R-I35:INVALID_STATUS_LIST_SNAPSHOT";

/// Snapshot assinado da `status-list` recebido no input confiável do guest WASM (`R-I35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStatusListSnapshot {
    pub list_id: String,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked_grants: BTreeSet<String>,
    pub issuer_pubkey_hex: String,
    pub signature_hex: String,
}

/// Política P9 mantida pelo host (default-deny).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9Policy {
    pub policy_id: String,
    pub max_amount_cents: u64,
    pub period_budget_cents: u64,
    pub human_approval_threshold_cents: u64,
    pub max_ttl_secs: i64,
    pub max_nesting_depth: u32,
    pub require_human_approval: bool,
    pub allowed_currencies: BTreeSet<String>,
    pub allowed_counterparties: BTreeSet<String>,
    pub allowed_capabilities: BTreeSet<String>,
    pub allowed_principals: BTreeSet<String>,
    #[serde(default)]
    pub trusted_status_list_pubkey_hex: Option<String>,
    #[serde(default)]
    pub min_status_list_sequence: u64,
}

/// Requisição transacional P9 associada a um Scoped Payment Token (`SPT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9TxnRequest {
    pub schema_version: String,
    pub operation_id: String,
    pub spt_token_id: String,
    pub principal_id: String,
    pub counterparty_id: String,
    pub currency: String,
    pub amount_cents: u64,
    pub token_ceiling_cents: u64,
    pub capability_scope: String,
    pub policy_digest: String,
    pub not_before: i64,
    pub expires_at: i64,
    pub nonce: String,
    #[serde(default)]
    pub human_approval_digest: Option<String>,
    #[serde(default)]
    pub metadata_digest: Option<String>,
    #[serde(default)]
    pub delegation_depth: u32,
    #[serde(default)]
    pub parent_expires_at: Option<i64>,
    #[serde(default)]
    pub parent_ttl_secs: Option<i64>,
}

/// Contexto confiável fornecido exclusivamente pelo host (nunca pelo agente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9TrustedContext {
    pub policy: P9Policy,
    pub host_now: i64,
    pub cumulative_spent_cents: u64,
    #[serde(default)]
    pub status_list_snapshot: Option<SignedStatusListSnapshot>,
}

/// Recibo determinístico `SPT-Txn` emitido somente quando a política P9 aprova a requisição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SptTxnReceipt {
    pub schema_version: String,
    pub receipt_type: String,
    pub policy_version: String,
    pub policy_id: String,
    pub verdict: String,
    pub tau_level: String,
    pub operation_id: String,
    pub spt_token_id: String,
    pub principal_id: String,
    pub counterparty_id: String,
    pub currency: String,
    pub amount_cents: u64,
    pub capability_scope: String,
    pub nonce: String,
    pub evaluated_at: i64,
    pub human_approval_digest: Option<String>,
    pub policy_digest: String,
    pub request_digest: String,
    pub receipt_digest: String,
}

/// Resultado determinístico da avaliação da política P9.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9EvaluationOutcome {
    pub policy_version: String,
    pub verdict: String,
    pub rejection_code: Option<String>,
    pub policy_digest: Option<String>,
    pub request_digest: Option<String>,
    pub receipt: Option<SptTxnReceipt>,
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_field(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(v) => {
            out.push(1);
            push_field(out, v.as_bytes());
        }
        None => {
            out.push(0);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_strict_lower_hex(s: &str, min_len: usize, max_len: usize) -> bool {
    let len = s.len();
    len >= min_len
        && len <= max_len
        && len.is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_non_empty_bounded_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.trim() == s
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_iso4217_currency(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}

/// Calcula a profundidade máxima de aninhamento JSON (`{}` / `[]`) sobre bytes brutos
/// sem recorrer à pilha de recursão, bloqueando payloads profundos antes do parser.
pub fn scan_json_nesting_depth(bytes: &[u8], max_depth: u32) -> Result<u32, &'static str> {
    let mut depth: u32 = 0;
    let mut observed_max: u32 = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > observed_max {
                    observed_max = depth;
                }
                if depth > max_depth {
                    return Err(ERR_P9_MAX_DEPTH);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(observed_max)
}

impl SignedStatusListSnapshot {
    /// Serializa o payload canônico com separador de domínio para verificação Ed25519 (`R-I35`).
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        let mut out = DOMAIN_P9_STATUS_LIST.to_vec();
        push_field(&mut out, self.list_id.as_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&(self.revoked_grants.len() as u64).to_be_bytes());
        for grant in &self.revoked_grants {
            push_field(&mut out, grant.as_bytes());
        }
        push_field(&mut out, self.issuer_pubkey_hex.as_bytes());
        out
    }

    /// Verifica assinatura Ed25519 (`verify_strict`), chave pinada, anti-rollback,
    /// frescor temporal e revogação do grant/token (`R-I35`).
    pub fn verify_against_trust(
        &self,
        trusted_issuer_pubkey_hex: &str,
        min_sequence: u64,
        host_now: i64,
        grant_id: &str,
    ) -> Result<(), &'static str> {
        if !is_non_empty_bounded_id(&self.list_id, 128) {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        }
        if !is_strict_lower_hex(trusted_issuer_pubkey_hex, 64, 64)
            || self.issuer_pubkey_hex != trusted_issuer_pubkey_hex
        {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        }
        if self.sequence < min_sequence {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        }
        if self.expires_at <= self.issued_at
            || host_now < self.issued_at
            || host_now >= self.expires_at
        {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        }
        if !is_strict_lower_hex(&self.signature_hex, 128, 128) {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        }

        let Ok(pk_bytes) = hex::decode(&self.issuer_pubkey_hex) else {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        };

        let Ok(sig_bytes) = hex::decode(&self.signature_hex) else {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        };
        let signature = Signature::from_bytes(&sig_arr);
        let payload = self.canonical_signing_payload();
        if verifying_key.verify_strict(&payload, &signature).is_err() {
            return Err(ERR_P9_INVALID_STATUS_LIST);
        }

        if self.revoked_grants.contains(grant_id) {
            return Err(ERR_P9_GRANT_REVOKED);
        }

        Ok(())
    }
}

impl P9Policy {
    /// Valida invariantes estruturais da política P9 em modo *fail-closed*.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_non_empty_bounded_id(&self.policy_id, 128) {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if self.max_amount_cents == 0 || self.period_budget_cents == 0 {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if self.max_amount_cents > self.period_budget_cents {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if self.max_ttl_secs <= 0 {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if self.max_nesting_depth == 0 || self.max_nesting_depth > MAX_P9_JSON_DEPTH {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if self.allowed_currencies.is_empty()
            || !self
                .allowed_currencies
                .iter()
                .all(|c| is_valid_iso4217_currency(c))
        {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if self.allowed_counterparties.is_empty()
            || self.allowed_capabilities.is_empty()
            || self.allowed_principals.is_empty()
        {
            return Err(ERR_P9_INVALID_POLICY);
        }
        // Proibir wildcards permissivos em allowlists de segurança.
        if self.allowed_counterparties.contains("*")
            || self.allowed_capabilities.contains("*")
            || self.allowed_principals.contains("*")
        {
            return Err(ERR_P9_INVALID_POLICY);
        }
        if let Some(ref pk) = self.trusted_status_list_pubkey_hex {
            if !is_strict_lower_hex(pk, 64, 64) {
                return Err(ERR_P9_INVALID_POLICY);
            }
        }
        Ok(())
    }

    /// Calcula o digest SHA-256 canônico (64 hex minúsculos) das regras P9.
    pub fn digest_hex(&self) -> String {
        let mut out = DOMAIN_P9_POLICY.to_vec();
        push_field(&mut out, self.policy_id.as_bytes());
        out.extend_from_slice(&self.max_amount_cents.to_be_bytes());
        out.extend_from_slice(&self.period_budget_cents.to_be_bytes());
        out.extend_from_slice(&self.human_approval_threshold_cents.to_be_bytes());
        out.extend_from_slice(&self.max_ttl_secs.to_be_bytes());
        out.extend_from_slice(&self.max_nesting_depth.to_be_bytes());
        out.push(u8::from(self.require_human_approval));

        for set in [
            &self.allowed_currencies,
            &self.allowed_counterparties,
            &self.allowed_capabilities,
            &self.allowed_principals,
        ] {
            out.extend_from_slice(&(set.len() as u64).to_be_bytes());
            for item in set {
                push_field(&mut out, item.as_bytes());
            }
        }
        push_opt_field(&mut out, self.trusted_status_list_pubkey_hex.as_deref());
        out.extend_from_slice(&self.min_status_list_sequence.to_be_bytes());
        sha256_hex(&out)
    }
}

impl P9TxnRequest {
    /// Calcula o digest SHA-256 canônico (64 hex minúsculos) da requisição P9.
    pub fn digest_hex(&self) -> String {
        let mut out = DOMAIN_P9_REQUEST.to_vec();
        push_field(&mut out, self.schema_version.as_bytes());
        push_field(&mut out, self.operation_id.as_bytes());
        push_field(&mut out, self.spt_token_id.as_bytes());
        push_field(&mut out, self.principal_id.as_bytes());
        push_field(&mut out, self.counterparty_id.as_bytes());
        push_field(&mut out, self.currency.as_bytes());
        out.extend_from_slice(&self.amount_cents.to_be_bytes());
        out.extend_from_slice(&self.token_ceiling_cents.to_be_bytes());
        push_field(&mut out, self.capability_scope.as_bytes());
        push_field(&mut out, self.policy_digest.as_bytes());
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        push_field(&mut out, self.nonce.as_bytes());
        push_opt_field(&mut out, self.human_approval_digest.as_deref());
        push_opt_field(&mut out, self.metadata_digest.as_deref());
        out.extend_from_slice(&self.delegation_depth.to_be_bytes());
        match self.parent_expires_at {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_be_bytes());
            }
            None => out.push(0),
        }
        match self.parent_ttl_secs {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_be_bytes());
            }
            None => out.push(0),
        }
        sha256_hex(&out)
    }
}

impl SptTxnReceipt {
    /// Recomputa o digest SHA-256 canônico do recibo `SPT-Txn`.
    pub fn compute_receipt_digest(&self) -> String {
        let mut out = DOMAIN_P9_RECEIPT.to_vec();
        push_field(&mut out, self.schema_version.as_bytes());
        push_field(&mut out, self.receipt_type.as_bytes());
        push_field(&mut out, self.policy_version.as_bytes());
        push_field(&mut out, self.policy_id.as_bytes());
        push_field(&mut out, self.verdict.as_bytes());
        push_field(&mut out, self.tau_level.as_bytes());
        push_field(&mut out, self.operation_id.as_bytes());
        push_field(&mut out, self.spt_token_id.as_bytes());
        push_field(&mut out, self.principal_id.as_bytes());
        push_field(&mut out, self.counterparty_id.as_bytes());
        push_field(&mut out, self.currency.as_bytes());
        out.extend_from_slice(&self.amount_cents.to_be_bytes());
        push_field(&mut out, self.capability_scope.as_bytes());
        push_field(&mut out, self.nonce.as_bytes());
        out.extend_from_slice(&self.evaluated_at.to_be_bytes());
        push_opt_field(&mut out, self.human_approval_digest.as_deref());
        push_field(&mut out, self.policy_digest.as_bytes());
        push_field(&mut out, self.request_digest.as_bytes());
        sha256_hex(&out)
    }
}

fn deny(
    code: &'static str,
    policy_digest: Option<String>,
    request_digest: Option<String>,
) -> P9EvaluationOutcome {
    P9EvaluationOutcome {
        policy_version: P9_POLICY_VERSION.to_string(),
        verdict: "DENY".to_string(),
        rejection_code: Some(code.to_string()),
        policy_digest,
        request_digest,
        receipt: None,
    }
}

/// Avalia a política P9 sobre tipos já deserializados e emite recibo `SPT-Txn` em caso de aprovação.
pub fn evaluate_p9(request: &P9TxnRequest, ctx: &P9TrustedContext) -> P9EvaluationOutcome {
    if let Err(code) = ctx.policy.validate() {
        return deny(code, None, None);
    }
    let policy_digest = ctx.policy.digest_hex();
    let request_digest = request.digest_hex();

    if request.schema_version != P9_TXN_REQUEST_SCHEMA {
        return deny(
            ERR_P9_SCHEMA_VERSION,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if !is_non_empty_bounded_id(&request.operation_id, 128)
        || !is_non_empty_bounded_id(&request.spt_token_id, 128)
        || !is_non_empty_bounded_id(&request.principal_id, 128)
        || !is_non_empty_bounded_id(&request.counterparty_id, 128)
        || !is_non_empty_bounded_id(&request.capability_scope, 128)
    {
        return deny(
            ERR_P9_INVALID_FIELD,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if let Some(ref meta) = request.metadata_digest {
        if !is_strict_lower_hex(meta, 64, 64) {
            return deny(
                ERR_P9_INVALID_FIELD,
                Some(policy_digest),
                Some(request_digest),
            );
        }
    }
    if request.policy_digest != policy_digest {
        return deny(
            ERR_P9_POLICY_DIGEST_MISMATCH,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if !is_strict_lower_hex(&request.nonce, 32, 64) {
        return deny(
            ERR_P9_INVALID_NONCE,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if !ctx
        .policy
        .allowed_principals
        .contains(&request.principal_id)
    {
        return deny(
            ERR_P9_PRINCIPAL_DENIED,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if !ctx
        .policy
        .allowed_counterparties
        .contains(&request.counterparty_id)
    {
        return deny(
            ERR_P9_COUNTERPARTY_DENIED,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if !is_valid_iso4217_currency(&request.currency)
        || !ctx.policy.allowed_currencies.contains(&request.currency)
    {
        return deny(
            ERR_P9_CURRENCY_DENIED,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if !ctx
        .policy
        .allowed_capabilities
        .contains(&request.capability_scope)
    {
        return deny(
            ERR_P9_CAPABILITY_DENIED,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if request.expires_at <= request.not_before
        || ctx.host_now < request.not_before
        || ctx.host_now >= request.expires_at
    {
        return deny(
            ERR_P9_TIME_WINDOW,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    let Some(ttl) = request.expires_at.checked_sub(request.not_before) else {
        return deny(
            ERR_P9_TIME_WINDOW,
            Some(policy_digest),
            Some(request_digest),
        );
    };
    if ttl > ctx.policy.max_ttl_secs {
        return deny(
            ERR_P9_TTL_EXCEEDED,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    // R-I34: atenuação monotônica de TTL em cadeias de delegação.
    if request.delegation_depth > 0
        && request.parent_expires_at.is_none()
        && request.parent_ttl_secs.is_none()
    {
        return deny(
            ERR_P9_NON_MONOTONIC_TTL,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if let Some(parent_exp) = request.parent_expires_at {
        if request.expires_at > parent_exp {
            return deny(
                ERR_P9_NON_MONOTONIC_TTL,
                Some(policy_digest),
                Some(request_digest),
            );
        }
    }
    if let Some(parent_ttl) = request.parent_ttl_secs {
        if parent_ttl <= 0 || ttl > parent_ttl {
            return deny(
                ERR_P9_NON_MONOTONIC_TTL,
                Some(policy_digest),
                Some(request_digest),
            );
        }
    }
    // R-I35: verificação fail-closed de revogação via snapshot assinado da status-list.
    if let Some(ref trusted_pk) = ctx.policy.trusted_status_list_pubkey_hex {
        let Some(ref snapshot) = ctx.status_list_snapshot else {
            return deny(
                ERR_P9_MISSING_STATUS_LIST,
                Some(policy_digest),
                Some(request_digest),
            );
        };
        if let Err(code) = snapshot.verify_against_trust(
            trusted_pk,
            ctx.policy.min_status_list_sequence,
            ctx.host_now,
            &request.spt_token_id,
        ) {
            return deny(code, Some(policy_digest), Some(request_digest));
        }
    } else if ctx.status_list_snapshot.is_some() {
        return deny(
            ERR_P9_INVALID_STATUS_LIST,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if request.amount_cents == 0 {
        return deny(
            ERR_P9_AMOUNT_ZERO,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if request.amount_cents > ctx.policy.max_amount_cents {
        return deny(
            ERR_P9_AMOUNT_EXCEEDS_LIMIT,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    if request.token_ceiling_cents == 0 || request.amount_cents > request.token_ceiling_cents {
        return deny(
            ERR_P9_TOKEN_CEILING_EXCEEDED,
            Some(policy_digest),
            Some(request_digest),
        );
    }
    let Some(new_total) = ctx.cumulative_spent_cents.checked_add(request.amount_cents) else {
        return deny(
            ERR_P9_BUDGET_EXCEEDED,
            Some(policy_digest),
            Some(request_digest),
        );
    };
    if new_total > ctx.policy.period_budget_cents {
        return deny(
            ERR_P9_BUDGET_EXCEEDED,
            Some(policy_digest),
            Some(request_digest),
        );
    }

    let needs_human_approval = ctx.policy.require_human_approval
        || request.amount_cents > ctx.policy.human_approval_threshold_cents;
    if needs_human_approval {
        match request.human_approval_digest.as_deref() {
            Some(digest) if is_strict_lower_hex(digest, 64, 64) => {}
            _ => {
                return deny(
                    ERR_P9_HUMAN_APPROVAL_REQUIRED,
                    Some(policy_digest),
                    Some(request_digest),
                );
            }
        }
    } else if let Some(ref digest) = request.human_approval_digest {
        if !is_strict_lower_hex(digest, 64, 64) {
            return deny(
                ERR_P9_HUMAN_APPROVAL_REQUIRED,
                Some(policy_digest),
                Some(request_digest),
            );
        }
    }

    let mut receipt = SptTxnReceipt {
        schema_version: SPT_TXN_RECEIPT_SCHEMA.to_string(),
        receipt_type: SPT_TXN_RECEIPT_TYPE.to_string(),
        policy_version: P9_POLICY_VERSION.to_string(),
        policy_id: ctx.policy.policy_id.clone(),
        verdict: "ALLOW".to_string(),
        tau_level: SPT_TXN_TAU_LEVEL.to_string(),
        operation_id: request.operation_id.clone(),
        spt_token_id: request.spt_token_id.clone(),
        principal_id: request.principal_id.clone(),
        counterparty_id: request.counterparty_id.clone(),
        currency: request.currency.clone(),
        amount_cents: request.amount_cents,
        capability_scope: request.capability_scope.clone(),
        nonce: request.nonce.clone(),
        evaluated_at: ctx.host_now,
        human_approval_digest: request.human_approval_digest.clone(),
        policy_digest: policy_digest.clone(),
        request_digest: request_digest.clone(),
        receipt_digest: String::new(),
    };
    receipt.receipt_digest = receipt.compute_receipt_digest();

    P9EvaluationOutcome {
        policy_version: P9_POLICY_VERSION.to_string(),
        verdict: "ALLOW".to_string(),
        rejection_code: None,
        policy_digest: Some(policy_digest),
        request_digest: Some(request_digest),
        receipt: Some(receipt),
    }
}

/// Avalia a política P9 a partir de bytes JSON brutos com checagem de tamanho e profundidade P9.
pub fn evaluate_p9_bytes(request_bytes: &[u8], context_bytes: &[u8]) -> P9EvaluationOutcome {
    if request_bytes.len() > MAX_P9_INPUT_BYTES || context_bytes.len() > MAX_P9_INPUT_BYTES {
        return deny(ERR_P9_INPUT_TOO_LARGE, None, None);
    }
    if scan_json_nesting_depth(context_bytes, MAX_P9_JSON_DEPTH).is_err() {
        return deny(ERR_P9_MAX_DEPTH, None, None);
    }
    let Ok(ctx) = serde_json::from_slice::<P9TrustedContext>(context_bytes) else {
        return deny(ERR_P9_INVALID_JSON, None, None);
    };
    if let Err(code) = ctx.policy.validate() {
        return deny(code, None, None);
    }
    let max_depth = ctx.policy.max_nesting_depth.min(MAX_P9_JSON_DEPTH);
    if scan_json_nesting_depth(request_bytes, max_depth).is_err() {
        return deny(ERR_P9_MAX_DEPTH, Some(ctx.policy.digest_hex()), None);
    }
    let Ok(request) = serde_json::from_slice::<P9TxnRequest>(request_bytes) else {
        return deny(ERR_P9_INVALID_JSON, Some(ctx.policy.digest_hex()), None);
    };
    evaluate_p9(&request, &ctx)
}

/// Verifica em modo *fail-closed* se um recibo `SPT-Txn` corresponde exatamente à avaliação P9.
pub fn verify_spt_txn_receipt_bytes(
    receipt_bytes: &[u8],
    request_bytes: &[u8],
    context_bytes: &[u8],
) -> Result<bool, &'static str> {
    if receipt_bytes.len() > MAX_P9_INPUT_BYTES
        || request_bytes.len() > MAX_P9_INPUT_BYTES
        || context_bytes.len() > MAX_P9_INPUT_BYTES
    {
        return Err(ERR_P9_INPUT_TOO_LARGE);
    }
    scan_json_nesting_depth(receipt_bytes, MAX_P9_JSON_DEPTH)?;
    scan_json_nesting_depth(context_bytes, MAX_P9_JSON_DEPTH)?;

    let receipt: SptTxnReceipt =
        serde_json::from_slice(receipt_bytes).map_err(|_| ERR_P9_INVALID_JSON)?;
    let outcome = evaluate_p9_bytes(request_bytes, context_bytes);
    let Some(expected) = outcome.receipt else {
        return Ok(false);
    };
    if receipt.receipt_digest != receipt.compute_receipt_digest() {
        return Ok(false);
    }
    Ok(receipt == expected)
}

/// Calcula o digest SHA-256 canônico de uma política P9 em JSON.
pub fn compute_policy_digest_bytes(policy_bytes: &[u8]) -> Result<String, &'static str> {
    if policy_bytes.len() > MAX_P9_INPUT_BYTES {
        return Err(ERR_P9_INPUT_TOO_LARGE);
    }
    scan_json_nesting_depth(policy_bytes, MAX_P9_JSON_DEPTH)?;
    let policy: P9Policy = serde_json::from_slice(policy_bytes).map_err(|_| ERR_P9_INVALID_JSON)?;
    policy.validate()?;
    Ok(policy.digest_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> P9Policy {
        P9Policy {
            policy_id: "p9-prod-v1".into(),
            max_amount_cents: 50_000,
            period_budget_cents: 200_000,
            human_approval_threshold_cents: 10_000,
            max_ttl_secs: 300,
            max_nesting_depth: 16,
            require_human_approval: false,
            allowed_currencies: BTreeSet::from(["BRL".into(), "USD".into()]),
            allowed_counterparties: BTreeSet::from(["merchant-acme".into()]),
            allowed_capabilities: BTreeSet::from(["spt.checkout.pay".into()]),
            allowed_principals: BTreeSet::from(["agent-alpha".into()]),
            trusted_status_list_pubkey_hex: None,
            min_status_list_sequence: 0,
        }
    }

    fn sample_context(policy: P9Policy) -> P9TrustedContext {
        P9TrustedContext {
            policy,
            host_now: 1_760_000_100,
            cumulative_spent_cents: 25_000,
            status_list_snapshot: None,
        }
    }

    fn sample_request(policy: &P9Policy) -> P9TxnRequest {
        P9TxnRequest {
            schema_version: P9_TXN_REQUEST_SCHEMA.into(),
            operation_id: "op-2026-0001".into(),
            spt_token_id: "spt_tok_0192837465".into(),
            principal_id: "agent-alpha".into(),
            counterparty_id: "merchant-acme".into(),
            currency: "BRL".into(),
            amount_cents: 5_000,
            token_ceiling_cents: 10_000,
            capability_scope: "spt.checkout.pay".into(),
            policy_digest: policy.digest_hex(),
            not_before: 1_760_000_000,
            expires_at: 1_760_000_250,
            nonce: "0123456789abcdef0123456789abcdef".into(),
            human_approval_digest: None,
            metadata_digest: None,
            delegation_depth: 0,
            parent_expires_at: None,
            parent_ttl_secs: None,
        }
    }

    #[test]
    fn allow_issues_deterministic_spt_txn_receipt_and_verifies() {
        let policy = sample_policy();
        let ctx = sample_context(policy.clone());
        let req = sample_request(&policy);

        let outcome = evaluate_p9(&req, &ctx);
        assert_eq!(outcome.verdict, "ALLOW");
        assert_eq!(outcome.rejection_code, None);
        let receipt = outcome.receipt.expect("recibo SPT-Txn esperado em ALLOW");
        assert_eq!(receipt.receipt_type, SPT_TXN_RECEIPT_TYPE);
        assert_eq!(receipt.schema_version, SPT_TXN_RECEIPT_SCHEMA);
        assert_eq!(receipt.receipt_digest, receipt.compute_receipt_digest());

        let verified = verify_spt_txn_receipt_bytes(
            &serde_json::to_vec(&receipt).unwrap(),
            &serde_json::to_vec(&req).unwrap(),
            &serde_json::to_vec(&ctx).unwrap(),
        )
        .unwrap();
        assert!(verified);

        // Adulteração de 1 centavo no recibo deve falhar fechado.
        let mut tampered = receipt.clone();
        tampered.amount_cents += 1;
        let verified_tampered = verify_spt_txn_receipt_bytes(
            &serde_json::to_vec(&tampered).unwrap(),
            &serde_json::to_vec(&req).unwrap(),
            &serde_json::to_vec(&ctx).unwrap(),
        )
        .unwrap();
        assert!(!verified_tampered);
    }

    #[test]
    fn denies_all_policy_violations_fail_closed_without_receipt() {
        let policy = sample_policy();
        let ctx = sample_context(policy.clone());

        // 1. Valor acima do limiar exige aprovação humana.
        let mut req_human = sample_request(&policy);
        req_human.amount_cents = 15_000;
        req_human.token_ceiling_cents = 20_000;
        let out = evaluate_p9(&req_human, &ctx);
        assert_eq!(out.verdict, "DENY");
        assert_eq!(
            out.rejection_code.as_deref(),
            Some(ERR_P9_HUMAN_APPROVAL_REQUIRED)
        );
        assert!(out.receipt.is_none());

        // Com digest de aprovação humana válido, aprova.
        req_human.human_approval_digest = Some("a".repeat(64));
        let out_ok = evaluate_p9(&req_human, &ctx);
        assert_eq!(out_ok.verdict, "ALLOW");
        assert!(out_ok.receipt.is_some());

        // 2. Orçamento acumulado excedido (incluindo overflow u64).
        let mut ctx_overflow = ctx.clone();
        ctx_overflow.cumulative_spent_cents = u64::MAX - 10;
        let out_ov = evaluate_p9(&sample_request(&policy), &ctx_overflow);
        assert_eq!(out_ov.verdict, "DENY");
        assert_eq!(
            out_ov.rejection_code.as_deref(),
            Some(ERR_P9_BUDGET_EXCEEDED)
        );
        assert!(out_ov.receipt.is_none());

        // 3. Profundidade JSON excessiva (P9).
        let deep_json = format!("{}{}", "[".repeat(40), "]".repeat(40));
        let out_depth = evaluate_p9_bytes(deep_json.as_bytes(), &serde_json::to_vec(&ctx).unwrap());
        assert_eq!(out_depth.verdict, "DENY");
        assert_eq!(out_depth.rejection_code.as_deref(), Some(ERR_P9_MAX_DEPTH));
        assert!(out_depth.receipt.is_none());

        // 4. Wildcard na política rejeitado fail-closed.
        let mut bad_policy = policy.clone();
        bad_policy.allowed_counterparties.insert("*".into());
        assert_eq!(bad_policy.validate(), Err(ERR_P9_INVALID_POLICY));
    }
}
