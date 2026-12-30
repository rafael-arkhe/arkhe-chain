//! Subsistema central **Warden (W1–W4)** para governança fail-closed de kill-switch,
//! revogação irrevogável de grants, consulta pré-tool (`check_address`) com emissão/verificação
//! Ed25519 de `CallToken` de vida curta e rastreamento de estado de kill-hook (`OutcomeReport`).
//!
//! Fronteira epistêmica: mantém `FREEZE = NOT_AUTHORIZED` e separa estritamente a limpeza
//! operacional de latches (`reset_latch`) da revogação permanente de grants (`R-I28`).

pub use arkhe_warden::protocol::{
    AuthorityRole, KillHookOutcomeV42, OutcomeOrigin, ZombieBoundConfig,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Fronteira epistêmica do subsistema Warden: mantém `FREEZE = NOT_AUTHORIZED`.
pub const WARDEN_FREEZE_STATUS: &str = "NOT_AUTHORIZED";

/// Separação de domínio criptográfico para assinatura Ed25519 de ordens Warden (W1).
pub const WARDEN_ORDER_DOMAIN: &[u8] = b"ARKHE:WARDEN:ORDER:v1\0";

/// Separação de domínio criptográfico para assinatura Ed25519 de `CallToken` (W3).
pub const WARDEN_CALL_TOKEN_DOMAIN: &[u8] = b"ARKHE:WARDEN:CALL_TOKEN:v1\0";

/// Janela máxima padrão de frescor de ordens Warden (em segundos).
pub const DEFAULT_ORDER_MAX_AGE_SECS: u64 = 60;

/// Tempo de vida padrão (curto) de um `CallToken` Ed25519 (em segundos).
pub const DEFAULT_CALL_TOKEN_TTL_SECS: u64 = 30;

/// Tolerância máxima padrão de clock skew para timestamps (em segundos).
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;

/// Endereço coringa que representa o latch global do Warden.
pub const WARDEN_GLOBAL_ADDRESS: &str = "*";

/// Erros tipados *fail-closed* do subsistema Warden (W1–W4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WardenError {
    #[error("FAIL_CLOSED: assinatura Ed25519 inválida na ordem Warden ({reason})")]
    InvalidOrderSignature { reason: String },

    #[error("FAIL_CLOSED: ordem Warden expirada ou fora da janela de frescor (issued_at={issued_at}, now={now}, max_age_secs={max_age_secs})")]
    StaleOrder {
        issued_at: u64,
        now: u64,
        max_age_secs: u64,
    },

    #[error("FAIL_CLOSED: ordem Warden com timestamp no futuro além do skew permitido (issued_at={issued_at}, now={now})")]
    FutureOrderTimestamp { issued_at: u64, now: u64 },

    #[error("FAIL_CLOSED: replay de order_id detectado em W1 ('{order_id}')")]
    ReplayedOrder { order_id: String },

    #[error("FAIL_CLOSED: emissor da ordem Warden não autorizado ('{issuer}')")]
    UnauthorizedIssuer { issuer: String },

    #[error("FAIL_CLOSED: payload da ordem Warden inválido ({reason})")]
    InvalidOrderPayload { reason: String },

    #[error(
        "FAIL_CLOSED: trava (latch) do Warden ativa para endereço '{address}' (motivo: {reason})"
    )]
    AddressLatched { address: String, reason: String },

    #[error("FAIL_CLOSED: grant '{grant_id}' foi revogado permanentemente e não pode ser restaurado por reset")]
    GrantPermanentlyRevoked { grant_id: String },

    #[error(
        "FAIL_CLOSED: status-list de revogação indisponível ou não configurada ({reason}) (R-I35)"
    )]
    StatusListUnavailable { reason: String },

    #[error(
        "FAIL_CLOSED: consulta check_address pré-tool obrigatória ausente para '{address}' (R-I26)"
    )]
    MissingCheckAddress { address: String },

    #[error("FAIL_CLOSED: call_token ausente no receptor/dispatch (R-I27)")]
    MissingCallToken,

    #[error("FAIL_CLOSED: assinatura Ed25519 do call_token inválida ({reason})")]
    InvalidCallTokenSignature { reason: String },

    #[error("FAIL_CLOSED: call_token expirado (expires_at={expires_at}, now={now})")]
    ExpiredCallToken { expires_at: u64, now: u64 },

    #[error("FAIL_CLOSED: replay de call_token detectado (token_id='{token_id}')")]
    ReplayedCallToken { token_id: String },

    #[error("FAIL_CLOSED: call_token não corresponde ao endereço/operação esperado (expected='{expected}', got='{got}')")]
    CallTokenScopeMismatch { expected: String, got: String },

    #[error("FAIL_CLOSED: transição de estado de OutcomeReport inválida ({from:?} -> {to:?})")]
    InvalidOutcomeTransition {
        from: Option<KillHookOutcomeV42>,
        to: KillHookOutcomeV42,
    },

    #[error("FAIL_CLOSED: worker não pode reportar outcome UNKNOWN; exclusivo do Warden (R-I39)")]
    WorkerCannotReportUnknown,

    #[error("FAIL_CLOSED: limite de vida zumbi excedido em W4 (age_ms={age_ms}, bound_ms={bound_ms}) (R-I37)")]
    ZombieBoundExceeded { age_ms: u64, bound_ms: u64 },

    #[error("FAIL_CLOSED: reset de latch em W2 exige autoridade não-operador (recebido {role:?}) (R-I40)")]
    NonOperatorAuthorityRequired { role: Option<AuthorityRole> },

    #[error("FAIL_CLOSED: relatório de outcome corrompido ou incompleto ({reason})")]
    CorruptedOutcomeReport { reason: String },

    #[error("FAIL_CLOSED: falha ao executar dispatch autorizado pelo Warden ({reason})")]
    DispatchExecutionFailed { reason: String },

    #[error("FAIL_CLOSED: lock interno do Warden envenenado")]
    LockPoisoned,

    #[error("FAIL_CLOSED: componente Warden ainda não implementado ({component})")]
    NotImplemented { component: &'static str },
}

fn decode_ed25519_signature(
    signature_hex: &str,
    for_token: bool,
) -> Result<Signature, WardenError> {
    let raw = hex::decode(signature_hex.trim()).map_err(|e| {
        let reason = format!("hex inválido na assinatura Ed25519: {e}");
        if for_token {
            WardenError::InvalidCallTokenSignature { reason }
        } else {
            WardenError::InvalidOrderSignature { reason }
        }
    })?;
    let sig_bytes: [u8; 64] = raw.try_into().map_err(|_| {
        let reason = "assinatura Ed25519 deve conter exatamente 64 bytes".to_string();
        if for_token {
            WardenError::InvalidCallTokenSignature { reason }
        } else {
            WardenError::InvalidOrderSignature { reason }
        }
    })?;
    Ok(Signature::from_bytes(&sig_bytes))
}

// ============================================================================
// W1 — Validação de Ordens Warden (`WardenOrderValidator`)
// ============================================================================

/// Tipo de ordem operacional aceita pelo subsistema Warden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WardenOrderKind {
    /// Trava (latch) o endereço alvo e revoga permanentemente os grants listados.
    LatchAndRevoke,
    /// Revoga permanentemente os grants listados sem travar o endereço.
    RevokeGrant,
    /// Limpa apenas o latch operacional do endereço alvo; NUNCA restaura grants revogados (`R-I28`).
    ResetLatch,
}

/// Corpo canônico de uma ordem Warden assinada em Ed25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenOrderPayload {
    pub order_id: String,
    pub issuer: String,
    pub kind: WardenOrderKind,
    pub target_address: String,
    pub revoke_grant_ids: Vec<String>,
    pub reason: String,
    pub issued_at: u64,
    pub ttl_secs: u64,
    #[serde(default)]
    pub authority_role: Option<AuthorityRole>,
}

/// Ordem tipada de reset de latch em W2 com papel explícito de autoridade (`R-I40`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetLatchOrder {
    pub order_id: String,
    pub issuer: String,
    pub target_address: String,
    pub role: AuthorityRole,
    pub reason: String,
    pub issued_at: u64,
    pub ttl_secs: u64,
}

impl ResetLatchOrder {
    /// Converte a ordem tipada de reset em [`WardenOrderPayload`] para assinatura Ed25519 em W1.
    pub fn to_order_payload(&self) -> WardenOrderPayload {
        WardenOrderPayload {
            order_id: self.order_id.clone(),
            issuer: self.issuer.clone(),
            kind: WardenOrderKind::ResetLatch,
            target_address: self.target_address.clone(),
            revoke_grant_ids: Vec::new(),
            reason: self.reason.clone(),
            issued_at: self.issued_at,
            ttl_secs: self.ttl_secs,
            authority_role: Some(self.role),
        }
    }

    /// Assina a ordem de reset de latch com a chave Ed25519 do emissor autorizado.
    pub fn sign(&self, signing_key: &SigningKey) -> Result<SignedWardenOrder, WardenError> {
        SignedWardenOrder::sign(self.to_order_payload(), signing_key)
    }
}

impl WardenOrderPayload {
    /// Serialização canônica com separação de domínio para assinatura e verificação Ed25519.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, WardenError> {
        let mut out = WARDEN_ORDER_DOMAIN.to_vec();
        let body = serde_json::to_vec(self).map_err(|e| WardenError::InvalidOrderPayload {
            reason: format!("falha ao serializar payload da ordem: {e}"),
        })?;
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Ordem Warden assinada em Ed25519 pronta para validação em W1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWardenOrder {
    pub payload: WardenOrderPayload,
    pub signature_hex: String,
}

impl SignedWardenOrder {
    /// Assina uma ordem Warden com a chave Ed25519 do emissor autorizado.
    pub fn sign(
        payload: WardenOrderPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, WardenError> {
        let bytes = payload.canonical_signing_bytes()?;
        let sig: Signature = signing_key.sign(&bytes);
        Ok(Self {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Ordem Warden já autenticada e validada por [`WardenOrderValidator`] (W1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWardenOrder {
    payload: WardenOrderPayload,
    order_digest: [u8; 32],
}

impl ValidatedWardenOrder {
    pub fn payload(&self) -> &WardenOrderPayload {
        &self.payload
    }

    pub fn order_digest(&self) -> [u8; 32] {
        self.order_digest
    }
}

/// Contrato W1: valida assinatura Ed25519, autorização do emissor, frescor e anti-replay.
pub trait WardenOrderValidator: Send + Sync {
    fn validate_order(
        &self,
        order: &SignedWardenOrder,
        now_secs: u64,
    ) -> Result<ValidatedWardenOrder, WardenError>;
}

/// Implementação Ed25519 de W1 (`WardenOrderValidator`).
pub struct Ed25519WardenOrderValidator {
    trusted_issuers: BTreeMap<String, VerifyingKey>,
    max_order_age_secs: u64,
    max_clock_skew_secs: u64,
    seen_order_ids: Mutex<HashSet<String>>,
}

impl Ed25519WardenOrderValidator {
    pub fn new(
        trusted_issuers: BTreeMap<String, VerifyingKey>,
        max_order_age_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Self {
        Self {
            trusted_issuers,
            max_order_age_secs,
            max_clock_skew_secs,
            seen_order_ids: Mutex::new(HashSet::new()),
        }
    }

    pub fn with_single_issuer(issuer: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        let mut issuers = BTreeMap::new();
        issuers.insert(issuer.into(), verifying_key);
        Self::new(
            issuers,
            DEFAULT_ORDER_MAX_AGE_SECS,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )
    }
}

impl WardenOrderValidator for Ed25519WardenOrderValidator {
    fn validate_order(
        &self,
        order: &SignedWardenOrder,
        now_secs: u64,
    ) -> Result<ValidatedWardenOrder, WardenError> {
        let payload = &order.payload;
        if payload.order_id.trim().is_empty()
            || payload.issuer.trim().is_empty()
            || payload.target_address.trim().is_empty()
            || payload.reason.trim().is_empty()
        {
            return Err(WardenError::InvalidOrderPayload {
                reason: "order_id, issuer, target_address e reason são obrigatórios".into(),
            });
        }

        let verifying_key = self.trusted_issuers.get(&payload.issuer).ok_or_else(|| {
            WardenError::UnauthorizedIssuer {
                issuer: payload.issuer.clone(),
            }
        })?;

        // 1. Verificação estrita da assinatura Ed25519 antes de registrar estado anti-replay.
        let signing_bytes = payload.canonical_signing_bytes()?;
        let signature = decode_ed25519_signature(&order.signature_hex, false)?;
        verifying_key
            .verify_strict(&signing_bytes, &signature)
            .map_err(|e| WardenError::InvalidOrderSignature {
                reason: format!("verificação Ed25519 falhou: {e}"),
            })?;

        // 2. Validação de frescor e janela de clock skew.
        if payload.issued_at > now_secs.saturating_add(self.max_clock_skew_secs) {
            return Err(WardenError::FutureOrderTimestamp {
                issued_at: payload.issued_at,
                now: now_secs,
            });
        }
        let effective_max_age = payload.ttl_secs.min(self.max_order_age_secs);
        if effective_max_age == 0 || now_secs.saturating_sub(payload.issued_at) > effective_max_age
        {
            return Err(WardenError::StaleOrder {
                issued_at: payload.issued_at,
                now: now_secs,
                max_age_secs: effective_max_age,
            });
        }

        // 3. Anti-replay de order_id (fail-closed em envenenamento de lock).
        let mut seen = self
            .seen_order_ids
            .lock()
            .map_err(|_| WardenError::LockPoisoned)?;
        if !seen.insert(payload.order_id.clone()) {
            return Err(WardenError::ReplayedOrder {
                order_id: payload.order_id.clone(),
            });
        }

        let digest = *blake3::hash(&signing_bytes).as_bytes();
        Ok(ValidatedWardenOrder {
            payload: payload.clone(),
            order_digest: digest,
        })
    }
}

// ============================================================================
// W2 — Armazenamento de Estado (`WardenStateStore`)
// ============================================================================

/// Trava (latch) ativa registrada em W2 para um endereço ou para `"*"` (global).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenAddressLatch {
    pub address: String,
    pub reason: String,
    pub latched_at: u64,
    pub order_id: String,
}

/// Fotografia imutável do estado W2 do Warden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenStateSnapshot {
    pub epoch: u64,
    pub active_latches: BTreeMap<String, WardenAddressLatch>,
    pub revoked_grants: BTreeSet<String>,
}

/// Contrato W2: mantém latches por endereço e conjunto irrevogável de grants revogados (`R-I28`).
pub trait WardenStateStore: Send + Sync {
    fn apply_validated_order(
        &self,
        order: &ValidatedWardenOrder,
        now_secs: u64,
    ) -> Result<WardenStateSnapshot, WardenError>;

    fn active_latch(&self, address: &str) -> Result<Option<WardenAddressLatch>, WardenError>;

    fn is_grant_revoked(&self, grant_id: &str) -> Result<bool, WardenError>;

    /// Limpa apenas o latch do endereço alvo; NUNCA restaura grants revogados (`R-I28`).
    fn reset_latch(
        &self,
        target_address: &str,
        order: &ValidatedWardenOrder,
    ) -> Result<WardenStateSnapshot, WardenError>;

    fn snapshot(&self) -> Result<WardenStateSnapshot, WardenError>;
}

#[derive(Debug, Default)]
struct WardenStateInner {
    epoch: u64,
    active_latches: BTreeMap<String, WardenAddressLatch>,
    revoked_grants: BTreeSet<String>,
}

impl WardenStateInner {
    fn to_snapshot(&self) -> WardenStateSnapshot {
        WardenStateSnapshot {
            epoch: self.epoch,
            active_latches: self.active_latches.clone(),
            revoked_grants: self.revoked_grants.clone(),
        }
    }
}

/// Implementação em memória protegida por `Mutex` (fail-closed em envenenamento) de W2.
#[derive(Debug, Default)]
pub struct InMemoryWardenStateStore {
    inner: Mutex<WardenStateInner>,
}

impl InMemoryWardenStateStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WardenStateStore for InMemoryWardenStateStore {
    fn apply_validated_order(
        &self,
        order: &ValidatedWardenOrder,
        now_secs: u64,
    ) -> Result<WardenStateSnapshot, WardenError> {
        let payload = order.payload();
        let mut guard = self.inner.lock().map_err(|_| WardenError::LockPoisoned)?;

        match payload.kind {
            WardenOrderKind::LatchAndRevoke => {
                guard.active_latches.insert(
                    payload.target_address.clone(),
                    WardenAddressLatch {
                        address: payload.target_address.clone(),
                        reason: payload.reason.clone(),
                        latched_at: now_secs,
                        order_id: payload.order_id.clone(),
                    },
                );
                for grant_id in &payload.revoke_grant_ids {
                    if !grant_id.trim().is_empty() {
                        guard.revoked_grants.insert(grant_id.clone());
                    }
                }
            }
            WardenOrderKind::RevokeGrant => {
                for grant_id in &payload.revoke_grant_ids {
                    if !grant_id.trim().is_empty() {
                        guard.revoked_grants.insert(grant_id.clone());
                    }
                }
            }
            WardenOrderKind::ResetLatch => {
                // Invariante R-I40: reset de latch em W2 exige autoridade não-operador.
                match payload.authority_role {
                    Some(role) if role.can_reset_latch() => {}
                    other => {
                        return Err(WardenError::NonOperatorAuthorityRequired { role: other });
                    }
                }
                // Invariante R-I28: remove APENAS o latch operacional; NUNCA toca `revoked_grants`.
                guard.active_latches.remove(&payload.target_address);
            }
        }

        guard.epoch = guard.epoch.saturating_add(1);
        Ok(guard.to_snapshot())
    }

    fn active_latch(&self, address: &str) -> Result<Option<WardenAddressLatch>, WardenError> {
        let guard = self.inner.lock().map_err(|_| WardenError::LockPoisoned)?;
        if let Some(global) = guard.active_latches.get(WARDEN_GLOBAL_ADDRESS) {
            return Ok(Some(global.clone()));
        }
        Ok(guard.active_latches.get(address).cloned())
    }

    fn is_grant_revoked(&self, grant_id: &str) -> Result<bool, WardenError> {
        let guard = self.inner.lock().map_err(|_| WardenError::LockPoisoned)?;
        Ok(guard.revoked_grants.contains(grant_id))
    }

    fn reset_latch(
        &self,
        target_address: &str,
        order: &ValidatedWardenOrder,
    ) -> Result<WardenStateSnapshot, WardenError> {
        let payload = order.payload();
        if payload.kind != WardenOrderKind::ResetLatch || payload.target_address != target_address {
            return Err(WardenError::InvalidOrderPayload {
                reason: format!(
                    "reset_latch exige ordem ResetLatch para '{target_address}', recebido {:?} para '{}'",
                    payload.kind, payload.target_address
                ),
            });
        }
        // Invariante R-I40: reset de latch em W2 exige autoridade não-operador.
        match payload.authority_role {
            Some(role) if role.can_reset_latch() => {}
            other => {
                return Err(WardenError::NonOperatorAuthorityRequired { role: other });
            }
        }
        let mut guard = self.inner.lock().map_err(|_| WardenError::LockPoisoned)?;
        // Invariante R-I28: limpa apenas o latch; `revoked_grants` é estritamente monotônico.
        guard.active_latches.remove(target_address);
        guard.epoch = guard.epoch.saturating_add(1);
        Ok(guard.to_snapshot())
    }

    fn snapshot(&self) -> Result<WardenStateSnapshot, WardenError> {
        let guard = self.inner.lock().map_err(|_| WardenError::LockPoisoned)?;
        Ok(guard.to_snapshot())
    }
}

// ============================================================================
// W3 — Consulta `check_address` e `CallToken` Ed25519 (`WardenCheckAddress`)
// ============================================================================

/// Declarações autenticadas de um `CallToken` de vida curta emitido por W3 (`R-I26`, `R-I27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTokenClaims {
    pub token_id: String,
    pub address: String,
    pub grant_id: String,
    pub operation_id: String,
    pub state_epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl CallTokenClaims {
    /// Serialização canônica com separação de domínio para assinatura e verificação Ed25519.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, WardenError> {
        let mut out = WARDEN_CALL_TOKEN_DOMAIN.to_vec();
        let body =
            serde_json::to_vec(self).map_err(|e| WardenError::InvalidCallTokenSignature {
                reason: format!("falha ao serializar claims do call_token: {e}"),
            })?;
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Token Ed25519 de vida curta e uso único que prova consulta pré-tool `check_address` aprovada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallToken {
    pub claims: CallTokenClaims,
    pub signature_hex: String,
}

impl CallToken {
    /// Assina `CallTokenClaims` com uma chave Ed25519.
    pub fn sign(claims: CallTokenClaims, signing_key: &SigningKey) -> Result<Self, WardenError> {
        let bytes = claims.canonical_signing_bytes()?;
        let sig: Signature = signing_key.sign(&bytes);
        Ok(Self {
            claims,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Contrato W3: exige consulta pré-tool `check_address` (`R-I26`) e valida `CallToken` no receptor (`R-I27`).
pub trait WardenCheckAddress: Send + Sync {
    fn check_address(
        &self,
        address: &str,
        grant_id: &str,
        operation_id: &str,
        now_secs: u64,
    ) -> Result<CallToken, WardenError>;

    fn verify_call_token(
        &self,
        token: Option<&CallToken>,
        expected_address: &str,
        expected_operation_id: &str,
        now_secs: u64,
    ) -> Result<CallTokenClaims, WardenError>;
}

/// Implementação Ed25519 de W3 (`WardenCheckAddress`) acoplada a W2 (`WardenStateStore`).
pub struct Ed25519WardenCheckAddress<S: WardenStateStore = InMemoryWardenStateStore> {
    state_store: Arc<S>,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    token_ttl_secs: u64,
    max_clock_skew_secs: u64,
    nonce_counter: AtomicU64,
    consumed_tokens: Mutex<HashSet<String>>,
}

impl<S: WardenStateStore> Ed25519WardenCheckAddress<S> {
    pub fn new(
        state_store: Arc<S>,
        signing_key: SigningKey,
        token_ttl_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Self {
        let verifying_key = signing_key.verifying_key();
        Self {
            state_store,
            signing_key,
            verifying_key,
            token_ttl_secs: token_ttl_secs.max(1),
            max_clock_skew_secs,
            nonce_counter: AtomicU64::new(1),
            consumed_tokens: Mutex::new(HashSet::new()),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }
}

impl<S: WardenStateStore> WardenCheckAddress for Ed25519WardenCheckAddress<S> {
    fn check_address(
        &self,
        address: &str,
        grant_id: &str,
        operation_id: &str,
        now_secs: u64,
    ) -> Result<CallToken, WardenError> {
        if address.trim().is_empty() || grant_id.trim().is_empty() || operation_id.trim().is_empty()
        {
            return Err(WardenError::MissingCheckAddress {
                address: address.to_string(),
            });
        }

        // 1. Fail-closed se houver latch global ("*") ou latch específico do endereço em W2.
        if let Some(latch) = self.state_store.active_latch(address)? {
            return Err(WardenError::AddressLatched {
                address: latch.address,
                reason: latch.reason,
            });
        }

        // 2. Fail-closed se o grant foi revogado permanentemente em W2 (`R-I28`).
        if self.state_store.is_grant_revoked(grant_id)? {
            return Err(WardenError::GrantPermanentlyRevoked {
                grant_id: grant_id.to_string(),
            });
        }

        // 3. Emite `CallToken` Ed25519 de vida curta vinculado ao endereço, grant e operação.
        let snapshot = self.state_store.snapshot()?;
        let seq = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
        let mut hasher = blake3::Hasher::new();
        hasher.update(WARDEN_CALL_TOKEN_DOMAIN);
        hasher.update(&seq.to_le_bytes());
        hasher.update(address.as_bytes());
        hasher.update(b"\0");
        hasher.update(grant_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(operation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(&now_secs.to_le_bytes());
        let token_id = format!("ct-{seq}-{}", &hasher.finalize().to_hex()[..16]);

        let claims = CallTokenClaims {
            token_id,
            address: address.to_string(),
            grant_id: grant_id.to_string(),
            operation_id: operation_id.to_string(),
            state_epoch: snapshot.epoch,
            issued_at: now_secs,
            expires_at: now_secs.saturating_add(self.token_ttl_secs),
        };
        CallToken::sign(claims, &self.signing_key)
    }

    fn verify_call_token(
        &self,
        token: Option<&CallToken>,
        expected_address: &str,
        expected_operation_id: &str,
        now_secs: u64,
    ) -> Result<CallTokenClaims, WardenError> {
        let token = token.ok_or(WardenError::MissingCallToken)?;
        let claims = &token.claims;

        // 1. Verificação estrita da assinatura Ed25519.
        let signing_bytes = claims.canonical_signing_bytes()?;
        let signature = decode_ed25519_signature(&token.signature_hex, true)?;
        self.verifying_key
            .verify_strict(&signing_bytes, &signature)
            .map_err(|e| WardenError::InvalidCallTokenSignature {
                reason: format!("verificação Ed25519 do call_token falhou: {e}"),
            })?;

        // 2. Verificação de escopo (endereço + operation_id).
        if claims.address != expected_address {
            return Err(WardenError::CallTokenScopeMismatch {
                expected: expected_address.to_string(),
                got: claims.address.clone(),
            });
        }
        if claims.operation_id != expected_operation_id {
            return Err(WardenError::CallTokenScopeMismatch {
                expected: expected_operation_id.to_string(),
                got: claims.operation_id.clone(),
            });
        }

        // 3. Verificação de frescor e expiração curta.
        if claims.expires_at <= claims.issued_at
            || claims.expires_at.saturating_sub(claims.issued_at) > self.token_ttl_secs
            || claims.issued_at > now_secs.saturating_add(self.max_clock_skew_secs)
            || now_secs > claims.expires_at
        {
            return Err(WardenError::ExpiredCallToken {
                expires_at: claims.expires_at,
                now: now_secs,
            });
        }

        // 4. Revalidação fail-closed do estado W2 atual (bloqueia tokens emitidos antes de latch/revogação).
        if let Some(latch) = self.state_store.active_latch(&claims.address)? {
            return Err(WardenError::AddressLatched {
                address: latch.address,
                reason: latch.reason,
            });
        }
        if self.state_store.is_grant_revoked(&claims.grant_id)? {
            return Err(WardenError::GrantPermanentlyRevoked {
                grant_id: claims.grant_id.clone(),
            });
        }

        // 5. Consumo único anti-replay de `token_id`.
        let mut consumed = self
            .consumed_tokens
            .lock()
            .map_err(|_| WardenError::LockPoisoned)?;
        if !consumed.insert(claims.token_id.clone()) {
            return Err(WardenError::ReplayedCallToken {
                token_id: claims.token_id.clone(),
            });
        }

        Ok(claims.clone())
    }
}

// ============================================================================
// W4 — Produtor de Relatório de Outcome (`OutcomeReportProducer`)
// ============================================================================

/// Monitor fail-closed do limite de vida zumbi em W4 (`R-I37`):
/// `bound_ms = w_max_ms + delta_h_ms + epsilon_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZombieBoundMonitor {
    config: ZombieBoundConfig,
}

impl ZombieBoundMonitor {
    pub const fn new(config: ZombieBoundConfig) -> Self {
        Self { config }
    }

    pub const fn config(&self) -> ZombieBoundConfig {
        self.config
    }

    /// Verifica se a idade `age_ms` de um worker em voo respeita o teto `w_max_ms + delta_h_ms + epsilon_ms`.
    pub fn check_age(&self, age_ms: u64) -> Result<(), WardenError> {
        let bound_ms = self.config.bound_ms();
        if self.config.w_max_ms == 0 || age_ms > bound_ms {
            return Err(WardenError::ZombieBoundExceeded { age_ms, bound_ms });
        }
        Ok(())
    }
}

/// Predicado puro de transição válida de outcome v4.2 do kill-hook em W4 (`R-I38`).
pub const fn is_valid_outcome_transition(
    from: Option<KillHookOutcomeV42>,
    to: KillHookOutcomeV42,
) -> bool {
    matches!(
        (from, to),
        (None, _)
            | (
                Some(KillHookOutcomeV42::Partial),
                KillHookOutcomeV42::Undone
                    | KillHookOutcomeV42::UndoFailed
                    | KillHookOutcomeV42::Indeterminate
                    | KillHookOutcomeV42::Unknown
            )
            | (
                Some(KillHookOutcomeV42::Indeterminate),
                KillHookOutcomeV42::Undone
                    | KillHookOutcomeV42::UndoFailed
                    | KillHookOutcomeV42::Unknown
            )
    )
}

/// Evento individual de transição de estado no relatório de outcome v4.2 (`R-I38`, `R-I39`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeStateTransition {
    pub state: KillHookOutcomeV42,
    pub origin: OutcomeOrigin,
    pub recorded_at: u64,
    pub detail: String,
}

/// Relatório consolidado de outcome de kill-hook v4.2 produzido por W4 (`R-I38`, `R-I39`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillHookOutcomeReport {
    pub order_id: String,
    pub target_address: String,
    pub current_state: KillHookOutcomeV42,
    pub transitions: Vec<OutcomeStateTransition>,
    pub freeze_status: String,
}

/// Contrato W4: rastreia e valida os 7 outcomes RED-ARKHE v4.2 (`R-I38`) e exclusividade `UNKNOWN` (`R-I39`).
pub trait OutcomeReportProducer: Send + Sync {
    fn record_transition(
        &self,
        order_id: &str,
        target_address: &str,
        next_state: KillHookOutcomeV42,
        origin: OutcomeOrigin,
        recorded_at: u64,
        detail: &str,
    ) -> Result<KillHookOutcomeReport, WardenError>;

    fn get_report(&self, order_id: &str) -> Result<Option<KillHookOutcomeReport>, WardenError>;

    fn validate_report(&self, report: &KillHookOutcomeReport) -> Result<(), WardenError>;
}

/// Implementação em memória de W4 (`OutcomeReportProducer`).
#[derive(Debug, Default)]
pub struct InMemoryOutcomeReportProducer {
    reports: Mutex<BTreeMap<String, KillHookOutcomeReport>>,
}

impl InMemoryOutcomeReportProducer {
    pub fn new() -> Self {
        Self::default()
    }
}

impl OutcomeReportProducer for InMemoryOutcomeReportProducer {
    fn record_transition(
        &self,
        order_id: &str,
        target_address: &str,
        next_state: KillHookOutcomeV42,
        origin: OutcomeOrigin,
        recorded_at: u64,
        detail: &str,
    ) -> Result<KillHookOutcomeReport, WardenError> {
        if order_id.trim().is_empty()
            || target_address.trim().is_empty()
            || detail.trim().is_empty()
        {
            return Err(WardenError::CorruptedOutcomeReport {
                reason: "order_id, target_address e detail são obrigatórios".into(),
            });
        }

        // Invariante R-I39: `Unknown` é exclusivo do `Warden`; `Worker` nunca pode reportar `Unknown`.
        if origin == OutcomeOrigin::Worker && next_state == KillHookOutcomeV42::Unknown {
            return Err(WardenError::WorkerCannotReportUnknown);
        }

        let mut guard = self.reports.lock().map_err(|_| WardenError::LockPoisoned)?;
        let current = guard.get(order_id).map(|r| r.current_state);

        if !is_valid_outcome_transition(current, next_state) {
            return Err(WardenError::InvalidOutcomeTransition {
                from: current,
                to: next_state,
            });
        }

        let transition = OutcomeStateTransition {
            state: next_state,
            origin,
            recorded_at,
            detail: detail.to_string(),
        };

        let report = match guard.get_mut(order_id) {
            Some(existing) => {
                if existing.target_address != target_address {
                    return Err(WardenError::CorruptedOutcomeReport {
                        reason: format!(
                            "target_address divergente para ordem '{order_id}': esperado '{}', recebido '{target_address}'",
                            existing.target_address
                        ),
                    });
                }
                if let Some(last) = existing.transitions.last() {
                    if recorded_at < last.recorded_at {
                        return Err(WardenError::CorruptedOutcomeReport {
                            reason: format!(
                                "timestamp não monotônico no OutcomeReport ({recorded_at} < {})",
                                last.recorded_at
                            ),
                        });
                    }
                }
                existing.current_state = next_state;
                existing.transitions.push(transition);
                existing.clone()
            }
            None => {
                let created = KillHookOutcomeReport {
                    order_id: order_id.to_string(),
                    target_address: target_address.to_string(),
                    current_state: next_state,
                    transitions: vec![transition],
                    freeze_status: WARDEN_FREEZE_STATUS.to_string(),
                };
                guard.insert(order_id.to_string(), created.clone());
                created
            }
        };

        Ok(report)
    }

    fn get_report(&self, order_id: &str) -> Result<Option<KillHookOutcomeReport>, WardenError> {
        let guard = self.reports.lock().map_err(|_| WardenError::LockPoisoned)?;
        Ok(guard.get(order_id).cloned())
    }

    fn validate_report(&self, report: &KillHookOutcomeReport) -> Result<(), WardenError> {
        if report.order_id.trim().is_empty() || report.target_address.trim().is_empty() {
            return Err(WardenError::CorruptedOutcomeReport {
                reason: "order_id e target_address não podem ser vazios".into(),
            });
        }
        if report.freeze_status != WARDEN_FREEZE_STATUS {
            return Err(WardenError::CorruptedOutcomeReport {
                reason: format!(
                    "fronteira epistêmica violada: freeze_status='{}', esperado '{}'",
                    report.freeze_status, WARDEN_FREEZE_STATUS
                ),
            });
        }
        if report.transitions.is_empty() {
            return Err(WardenError::CorruptedOutcomeReport {
                reason: "relatório sem transições registradas".into(),
            });
        }

        let mut prev_state: Option<KillHookOutcomeV42> = None;
        let mut prev_ts: Option<u64> = None;
        for step in &report.transitions {
            if step.detail.trim().is_empty() {
                return Err(WardenError::CorruptedOutcomeReport {
                    reason: "transição com detail vazio".into(),
                });
            }
            if step.origin == OutcomeOrigin::Worker && step.state == KillHookOutcomeV42::Unknown {
                return Err(WardenError::WorkerCannotReportUnknown);
            }
            if !is_valid_outcome_transition(prev_state, step.state) {
                return Err(WardenError::InvalidOutcomeTransition {
                    from: prev_state,
                    to: step.state,
                });
            }
            if let Some(last_ts) = prev_ts {
                if step.recorded_at < last_ts {
                    return Err(WardenError::CorruptedOutcomeReport {
                        reason: format!(
                            "timestamp não monotônico ({} < {last_ts})",
                            step.recorded_at
                        ),
                    });
                }
            }
            prev_state = Some(step.state);
            prev_ts = Some(step.recorded_at);
        }

        if prev_state != Some(report.current_state) {
            return Err(WardenError::CorruptedOutcomeReport {
                reason: format!(
                    "current_state ({:?}) diverge da última transição ({:?})",
                    report.current_state, prev_state
                ),
            });
        }

        Ok(())
    }
}

// ============================================================================
// Fachada integrada W1–W4 (`WardenSubsystem`)
// ============================================================================

/// Fachada integrada dos quatro módulos W1–W4 para consumo direto pelo
/// `CapabilityBroker` e pelo `KillSwitchController` sem criar um daemon duplicado.
pub struct WardenSubsystem {
    pub validator: Arc<Ed25519WardenOrderValidator>,
    pub state_store: Arc<InMemoryWardenStateStore>,
    pub check_address: Arc<Ed25519WardenCheckAddress<InMemoryWardenStateStore>>,
    pub outcome_producer: Arc<InMemoryOutcomeReportProducer>,
}

impl WardenSubsystem {
    pub fn new(
        trusted_issuers: BTreeMap<String, VerifyingKey>,
        token_signing_key: SigningKey,
    ) -> Self {
        let state_store = Arc::new(InMemoryWardenStateStore::new());
        let validator = Arc::new(Ed25519WardenOrderValidator::new(
            trusted_issuers,
            DEFAULT_ORDER_MAX_AGE_SECS,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        ));
        let check_address = Arc::new(Ed25519WardenCheckAddress::new(
            Arc::clone(&state_store),
            token_signing_key,
            DEFAULT_CALL_TOKEN_TTL_SECS,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        ));
        let outcome_producer = Arc::new(InMemoryOutcomeReportProducer::new());
        Self {
            validator,
            state_store,
            check_address,
            outcome_producer,
        }
    }

    /// Valida a ordem em W1 e aplica ao estado W2 de forma fail-closed.
    pub fn process_order(
        &self,
        order: &SignedWardenOrder,
        now_secs: u64,
    ) -> Result<(ValidatedWardenOrder, WardenStateSnapshot), WardenError> {
        let validated = self.validator.validate_order(order, now_secs)?;
        let snapshot = match validated.payload().kind {
            WardenOrderKind::ResetLatch => self
                .state_store
                .reset_latch(&validated.payload().target_address, &validated)?,
            WardenOrderKind::LatchAndRevoke | WardenOrderKind::RevokeGrant => self
                .state_store
                .apply_validated_order(&validated, now_secs)?,
        };
        Ok((validated, snapshot))
    }
}
