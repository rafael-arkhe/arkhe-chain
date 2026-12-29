//! Subsistema central **Warden (W1–W4)** para governança fail-closed de kill-switch,
//! revogação irrevogável de grants, consulta pré-tool (`check_address`) com emissão/verificação
//! Ed25519 de `CallToken` de vida curta e rastreamento de estado de kill-hook (`OutcomeReport`).
//!
//! Fronteira epistêmica: mantém `FREEZE = NOT_AUTHORIZED` e separa estritamente a limpeza
//! operacional de latches (`reset_latch`) da revogação permanente de grants (`R-I28`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::AtomicU64;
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
        from: Option<KillHookOutcomeState>,
        to: KillHookOutcomeState,
    },

    #[error("FAIL_CLOSED: relatório de outcome corrompido ou incompleto ({reason})")]
    CorruptedOutcomeReport { reason: String },

    #[error("FAIL_CLOSED: lock interno do Warden envenenado")]
    LockPoisoned,

    #[error("FAIL_CLOSED: componente Warden ainda não implementado ({component})")]
    NotImplemented { component: &'static str },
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
    #[allow(dead_code)]
    trusted_issuers: BTreeMap<String, VerifyingKey>,
    #[allow(dead_code)]
    max_order_age_secs: u64,
    #[allow(dead_code)]
    max_clock_skew_secs: u64,
    #[allow(dead_code)]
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
        _order: &SignedWardenOrder,
        _now_secs: u64,
    ) -> Result<ValidatedWardenOrder, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W1:Ed25519WardenOrderValidator",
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
    #[allow(dead_code)]
    epoch: u64,
    #[allow(dead_code)]
    active_latches: BTreeMap<String, WardenAddressLatch>,
    #[allow(dead_code)]
    revoked_grants: BTreeSet<String>,
}

/// Implementação em memória protegida por `Mutex` (fail-closed em envenenamento) de W2.
#[derive(Debug, Default)]
pub struct InMemoryWardenStateStore {
    #[allow(dead_code)]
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
        _order: &ValidatedWardenOrder,
        _now_secs: u64,
    ) -> Result<WardenStateSnapshot, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W2:InMemoryWardenStateStore",
        })
    }

    fn active_latch(&self, _address: &str) -> Result<Option<WardenAddressLatch>, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W2:InMemoryWardenStateStore",
        })
    }

    fn is_grant_revoked(&self, _grant_id: &str) -> Result<bool, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W2:InMemoryWardenStateStore",
        })
    }

    fn reset_latch(
        &self,
        _target_address: &str,
        _order: &ValidatedWardenOrder,
    ) -> Result<WardenStateSnapshot, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W2:InMemoryWardenStateStore",
        })
    }

    fn snapshot(&self) -> Result<WardenStateSnapshot, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W2:InMemoryWardenStateStore",
        })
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
    #[allow(dead_code)]
    state_store: Arc<S>,
    #[allow(dead_code)]
    signing_key: SigningKey,
    #[allow(dead_code)]
    verifying_key: VerifyingKey,
    #[allow(dead_code)]
    token_ttl_secs: u64,
    #[allow(dead_code)]
    max_clock_skew_secs: u64,
    #[allow(dead_code)]
    nonce_counter: AtomicU64,
    #[allow(dead_code)]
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
            token_ttl_secs,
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
        _address: &str,
        _grant_id: &str,
        _operation_id: &str,
        _now_secs: u64,
    ) -> Result<CallToken, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W3:Ed25519WardenCheckAddress::check_address",
        })
    }

    fn verify_call_token(
        &self,
        _token: Option<&CallToken>,
        _expected_address: &str,
        _expected_operation_id: &str,
        _now_secs: u64,
    ) -> Result<CallTokenClaims, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W3:Ed25519WardenCheckAddress::verify_call_token",
        })
    }
}

// ============================================================================
// W4 — Produtor de Relatório de Outcome (`OutcomeReportProducer`)
// ============================================================================

/// Estados canônicos do ciclo de vida do kill-hook em W4 (`R-I17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KillHookOutcomeState {
    Acknowledged,
    Stopping,
    Stopped,
    Unconfirmed,
}

/// Evento individual de transição de estado no relatório de outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeStateTransition {
    pub state: KillHookOutcomeState,
    pub recorded_at: u64,
    pub detail: String,
}

/// Relatório consolidado de outcome de kill-hook produzido por W4 (`R-I17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillHookOutcomeReport {
    pub order_id: String,
    pub target_address: String,
    pub current_state: KillHookOutcomeState,
    pub transitions: Vec<OutcomeStateTransition>,
    pub freeze_status: String,
}

/// Contrato W4: rastreia e valida todos os estados `ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`.
pub trait OutcomeReportProducer: Send + Sync {
    fn record_transition(
        &self,
        order_id: &str,
        target_address: &str,
        next_state: KillHookOutcomeState,
        recorded_at: u64,
        detail: &str,
    ) -> Result<KillHookOutcomeReport, WardenError>;

    fn get_report(&self, order_id: &str) -> Result<Option<KillHookOutcomeReport>, WardenError>;

    fn validate_report(&self, report: &KillHookOutcomeReport) -> Result<(), WardenError>;
}

/// Implementação em memória de W4 (`OutcomeReportProducer`).
#[derive(Debug, Default)]
pub struct InMemoryOutcomeReportProducer {
    #[allow(dead_code)]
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
        _order_id: &str,
        _target_address: &str,
        _next_state: KillHookOutcomeState,
        _recorded_at: u64,
        _detail: &str,
    ) -> Result<KillHookOutcomeReport, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W4:InMemoryOutcomeReportProducer",
        })
    }

    fn get_report(&self, _order_id: &str) -> Result<Option<KillHookOutcomeReport>, WardenError> {
        Err(WardenError::NotImplemented {
            component: "W4:InMemoryOutcomeReportProducer",
        })
    }

    fn validate_report(&self, _report: &KillHookOutcomeReport) -> Result<(), WardenError> {
        Err(WardenError::NotImplemented {
            component: "W4:InMemoryOutcomeReportProducer",
        })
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
