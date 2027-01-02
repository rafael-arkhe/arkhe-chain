//! Contratos IPC canônicos, políticas `SO_PEERCRED` e traits das operações `W1–W4` do `arkhe-warden`.
//!
//! Princípios estruturais (sem estado mutável reversível):
//! - **W1 (`CheckGrant`)**: verificação fail-closed de concessão (`grant_id`, `principal`, `action`, `scope`, `now_unix`).
//! - **W2 (`RevokeGrant`)**: revogação irreversível append-only gravada em `revoked_grants` (sem operação `unrevoke`).
//! - **W3 (`EngageHalt`)**: parada global (latch fail-closed) com incremento monotônico de época.
//! - **W4 (`Reset`)**: reset supervisionado restrito a UIDs de operador (`SO_PEERCRED`), limpando o latch de halt
//!   enquanto preserva integralmente a tabela `revoked_grants`.

use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use arkhe_safety_transport::DEFAULT_UDS_WRITE_TIMEOUT;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;
use thiserror::Error;

/// Teto máximo de bytes aceitos em uma única linha JSON do IPC Unix do Warden.
pub const MAX_WARDEN_IPC_LINE_BYTES: usize = 16_384;

/// Timeout padrão para leitura e escrita IPC no socket Unix do Warden.
pub const DEFAULT_WARDEN_IPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão fail-closed para escrita (incluindo `flush`) de respostas IPC no socket Unix do Warden.
pub const DEFAULT_WARDEN_IPC_WRITE_TIMEOUT: Duration = DEFAULT_UDS_WRITE_TIMEOUT;

/// Teto máximo padrão de entradas ativas em memória no cache anti-replay `seen_order_ids`
/// de [`Ed25519WardenOrderValidator`] (`R-I25`, `R-I26`).
pub const MAX_IN_MEMORY_SEEN_ORDER_IDS: usize = DEFAULT_MAX_SEEN_ORDER_IDS;

pub const CODE_OK: &str = "OK";
pub const CODE_GRANT_REVOKED: &str = "GRANT_REVOKED";
pub const CODE_WARDEN_HALTED: &str = "WARDEN_HALTED";
pub const CODE_UNAUTHORIZED_PEER_UID: &str = "UNAUTHORIZED_PEER_UID";
pub const CODE_UNAUTHORIZED_PEER_PID: &str = "UNAUTHORIZED_PEER_PID";
pub const CODE_OPERATOR_REQUIRED: &str = "OPERATOR_REQUIRED";
pub const CODE_PEER_CRED_UNAVAILABLE: &str = "PEER_CRED_UNAVAILABLE";
pub const CODE_INVALID_REQUEST: &str = "INVALID_REQUEST";
pub const CODE_STORE_UNAVAILABLE: &str = "STORE_UNAVAILABLE";
pub const CODE_WORKER_CANNOT_REPORT_UNKNOWN: &str = "WORKER_CANNOT_REPORT_UNKNOWN";
pub const CODE_UNTRUSTED_OUTCOME_ORIGIN: &str = "UNTRUSTED_OUTCOME_ORIGIN";
pub const CODE_ZOMBIE_BOUND_EXCEEDED: &str = "ZOMBIE_BOUND_EXCEEDED";
pub const CODE_NON_OPERATOR_AUTHORITY_REQUIRED: &str = "NON_OPERATOR_AUTHORITY_REQUIRED";
pub const CODE_INVALID_ORDER_SIGNATURE: &str = "INVALID_ORDER_SIGNATURE";
pub const CODE_STALE_ORDER: &str = "STALE_ORDER";
pub const CODE_FUTURE_ORDER_TIMESTAMP: &str = "FUTURE_ORDER_TIMESTAMP";
pub const CODE_REPLAYED_ORDER: &str = "REPLAYED_ORDER";
pub const CODE_UNAUTHORIZED_ISSUER: &str = "UNAUTHORIZED_ISSUER";
pub const CODE_INVALID_ORDER_PAYLOAD: &str = "INVALID_ORDER_PAYLOAD";
pub const CODE_COG_SUBVERSION_QUARANTINED: &str = "COG_SUBVERSION_QUARANTINED";
pub const CODE_PRINCIPAL_QUARANTINED: &str = "PRINCIPAL_QUARANTINED";
pub const CODE_FREEZE_GATE_ACTIVE: &str = "FREEZE_GATE_ACTIVE";

/// Separação de domínio criptográfico para assinatura Ed25519 de ordens Warden (W1).
pub const WARDEN_ORDER_DOMAIN: &[u8] = b"ARKHE:WARDEN:ORDER:v1\0";

/// Janela máxima padrão de frescor de ordens Warden (em segundos).
pub const DEFAULT_ORDER_MAX_AGE_SECS: u64 = 60;

/// Tolerância máxima padrão de clock skew para timestamps (em segundos).
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;

/// Teto padrão de `order_id`s retidos em memória no cache anti-replay de [`Ed25519WardenOrderValidator`].
pub const DEFAULT_MAX_SEEN_ORDER_IDS: usize = 65_536;

/// Endereço coringa que representa o latch global do Warden.
pub const WARDEN_GLOBAL_ADDRESS: &str = "*";

/// Os 7 tipos canônicos de outcome de kill-hook conforme RED-ARKHE v4.2 (`R-I38`).
///
/// Substitui o enum de 4 estados v4.0 pelos 7 outcomes completos do protocolo v4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KillHookOutcome {
    Committed,
    Aborted,
    Partial,
    Undone,
    UndoFailed,
    Indeterminate,
    Unknown,
}

impl KillHookOutcome {
    /// Lista exaustiva dos 7 outcomes canônicos RED-ARKHE v4.2 (`R-I38`).
    pub const ALL: [Self; 7] = [
        Self::Committed,
        Self::Aborted,
        Self::Partial,
        Self::Undone,
        Self::UndoFailed,
        Self::Indeterminate,
        Self::Unknown,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Committed => "COMMITTED",
            Self::Aborted => "ABORTED",
            Self::Partial => "PARTIAL",
            Self::Undone => "UNDONE",
            Self::UndoFailed => "UNDO_FAILED",
            Self::Indeterminate => "INDETERMINATE",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "COMMITTED" => Some(Self::Committed),
            "ABORTED" => Some(Self::Aborted),
            "PARTIAL" => Some(Self::Partial),
            "UNDONE" => Some(Self::Undone),
            "UNDO_FAILED" => Some(Self::UndoFailed),
            "INDETERMINATE" => Some(Self::Indeterminate),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Origem autenticada de um relatório de outcome em W4 (`R-I39`).
///
/// `KillHookOutcome::Unknown` é exclusivo do `Warden`; se `Worker` tentar reportar
/// `Unknown`, o subsistema falha fechado com [`WardenError::WorkerCannotReportUnknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutcomeOrigin {
    Worker,
    Warden,
}

impl OutcomeOrigin {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Worker => "WORKER",
            Self::Warden => "WARDEN",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "WORKER" => Some(Self::Worker),
            "WARDEN" => Some(Self::Warden),
            _ => None,
        }
    }
}

/// Configuração do limite superior de vida zumbi em W4 (`R-I37`):
/// `bound_ms = w_max_ms + delta_h_ms + epsilon_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZombieBoundConfig {
    pub w_max_ms: u64,
    pub delta_h_ms: u64,
    pub epsilon_ms: u64,
}

impl ZombieBoundConfig {
    pub const fn new(w_max_ms: u64, delta_h_ms: u64, epsilon_ms: u64) -> Self {
        Self {
            w_max_ms,
            delta_h_ms,
            epsilon_ms,
        }
    }

    /// Retorna o teto superior `w_max_ms + delta_h_ms + epsilon_ms` sem overflow.
    pub const fn bound_ms(&self) -> u64 {
        self.w_max_ms
            .saturating_add(self.delta_h_ms)
            .saturating_add(self.epsilon_ms)
    }
}

/// Configuração padrão fail-closed de limite de vida zumbi em W4 (`R-I37`):
/// `w_max_ms = 5000`, `delta_h_ms = 1000`, `epsilon_ms = 500` (`bound_ms = 6500`).
pub const DEFAULT_ZOMBIE_BOUND_CONFIG: ZombieBoundConfig =
    ZombieBoundConfig::new(5_000, 1_000, 500);

impl Default for ZombieBoundConfig {
    fn default() -> Self {
        DEFAULT_ZOMBIE_BOUND_CONFIG
    }
}

/// Monitor fail-closed de limite de vida zumbi em W4 (`R-I37`).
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

    /// Verifica se a idade `age_ms` de um worker em voo respeita `w_max_ms + delta_h_ms + epsilon_ms`.
    pub fn check_age(&self, age_ms: u64) -> Result<(), WardenError> {
        let bound_ms = self.config.bound_ms();
        if self.config.w_max_ms == 0 || age_ms > bound_ms {
            return Err(WardenError::ZombieBoundExceeded { age_ms, bound_ms });
        }
        Ok(())
    }
}

/// Papel de autoridade para ordens de reset de latch em W2 (`R-I40`).
///
/// Somente autoridades não-operador (`SafetyOfficer` ou `CustodianQuorum`) podem limpar latches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthorityRole {
    Operator,
    SafetyOfficer,
    CustodianQuorum,
}

impl AuthorityRole {
    pub const fn can_reset_latch(&self) -> bool {
        !matches!(self, Self::Operator)
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Operator => "OPERATOR",
            Self::SafetyOfficer => "SAFETY_OFFICER",
            Self::CustodianQuorum => "CUSTODIAN_QUORUM",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "OPERATOR" => Some(Self::Operator),
            "SAFETY_OFFICER" => Some(Self::SafetyOfficer),
            "CUSTODIAN_QUORUM" => Some(Self::CustodianQuorum),
            _ => None,
        }
    }
}

/// Tipo de ordem operacional aceita pelo subsistema Warden (W1/W2).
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

    /// Assina a ordem de reset de latch em modo híbrido (`HYBRID_ED25519_ML_DSA_65`).
    pub fn sign_hybrid(
        &self,
        ed25519_signing_key: &SigningKey,
        ml_dsa_65_secret_key: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<SignedWardenOrder, WardenError> {
        SignedWardenOrder::sign_hybrid(
            self.to_order_payload(),
            ed25519_signing_key,
            ml_dsa_65_secret_key,
        )
    }

    /// Assina a ordem de reset de latch em modo pós-quântico puro (`ML_DSA_65`).
    pub fn sign_ml_dsa_65(
        &self,
        ml_dsa_65_secret_key: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<SignedWardenOrder, WardenError> {
        SignedWardenOrder::sign_ml_dsa_65(self.to_order_payload(), ml_dsa_65_secret_key)
    }
}

/// Contexto FIPS 204 canônico não vazio para assinatura ML-DSA-65 de ordens Warden (`W1`/`W4`).
pub const WARDEN_ORDER_FIPS204_CONTEXT: &[u8] = b"arkhe-warden-order-v1";

/// Algoritmo criptográfico de assinatura aceito no envelope [`SignedWardenOrder`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WardenSignatureAlgorithm {
    /// Assinatura clássica Ed25519 (permitida apenas sob modo legado pré-2028).
    #[default]
    #[serde(rename = "ED25519")]
    Ed25519,
    /// Assinatura pós-quântica pura NIST FIPS 204 ML-DSA-65.
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
    /// Assinatura híbrida fail-closed exigindo Ed25519 + ML-DSA-65 simultaneamente.
    #[serde(rename = "HYBRID_ED25519_ML_DSA_65")]
    HybridEd25519MlDsa65,
}

impl WardenSignatureAlgorithm {
    /// Representação textual canônica do algoritmo.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::MlDsa65 => "ML_DSA_65",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
        }
    }
}

/// Política de transição pós-quântica aplicada na validação de ordens Warden.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenPqcPolicy {
    /// Modo legado pré-2028: aceita `ED25519`, `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`.
    LegacyAllowEd25519,
    /// Modo PQC estrito (padrão pós-2027): rejeita `ED25519` isolado em modo fail-closed.
    #[default]
    PqcStrict,
}

/// Material de chave confiável de uma autoridade Warden (Ed25519, ML-DSA-65 ou híbrido).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedWardenAuthorityKey {
    pub ed25519_key: Option<VerifyingKey>,
    pub ml_dsa_65_public_key: Option<Vec<u8>>,
    pub role: Option<AuthorityRole>,
}

impl TrustedWardenAuthorityKey {
    /// Cria uma credencial de autoridade híbrida (Ed25519 + ML-DSA-65).
    pub fn hybrid(
        ed25519_key: VerifyingKey,
        ml_dsa_65_public_key: Vec<u8>,
        role: Option<AuthorityRole>,
    ) -> Self {
        Self {
            ed25519_key: Some(ed25519_key),
            ml_dsa_65_public_key: Some(ml_dsa_65_public_key),
            role,
        }
    }

    /// Cria uma credencial de autoridade exclusivamente ML-DSA-65.
    pub fn ml_dsa_65_only(ml_dsa_65_public_key: Vec<u8>, role: Option<AuthorityRole>) -> Self {
        Self {
            ed25519_key: None,
            ml_dsa_65_public_key: Some(ml_dsa_65_public_key),
            role,
        }
    }

    /// Cria uma credencial legada Ed25519 (rejeitada sob [`WardenPqcPolicy::PqcStrict`]).
    pub fn legacy_ed25519(ed25519_key: VerifyingKey, role: Option<AuthorityRole>) -> Self {
        Self {
            ed25519_key: Some(ed25519_key),
            ml_dsa_65_public_key: None,
            role,
        }
    }
}

/// Ordem Warden assinada pronta para validação em W1 e transporte IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWardenOrder {
    pub payload: WardenOrderPayload,
    #[serde(default)]
    pub algorithm: WardenSignatureAlgorithm,
    #[serde(default)]
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_signature_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fips204_context: Option<String>,
}

impl SignedWardenOrder {
    /// Assina uma ordem Warden com a chave Ed25519 do emissor autorizado (modo legado).
    pub fn sign(
        payload: WardenOrderPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, WardenError> {
        let bytes = payload.canonical_signing_bytes()?;
        let sig: Signature = signing_key.sign(&bytes);
        Ok(Self {
            payload,
            algorithm: WardenSignatureAlgorithm::Ed25519,
            signature_hex: hex::encode(sig.to_bytes()),
            ml_dsa_65_signature_hex: None,
            fips204_context: None,
        })
    }

    /// Assina uma ordem Warden em modo híbrido fail-closed (`HYBRID_ED25519_ML_DSA_65`)
    /// usando `arkhe-pqc-core` com contexto FIPS 204 não vazio [`WARDEN_ORDER_FIPS204_CONTEXT`].
    pub fn sign_hybrid(
        payload: WardenOrderPayload,
        ed25519_signing_key: &SigningKey,
        ml_dsa_65_secret_key: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<Self, WardenError> {
        let bytes = payload.canonical_signing_bytes()?;
        let ed_sig: Signature = ed25519_signing_key.sign(&bytes);
        let ml_sig = ml_dsa_65_secret_key
            .sign_deterministic(&bytes, WARDEN_ORDER_FIPS204_CONTEXT)
            .map_err(|e| WardenError::InvalidOrderSignature {
                reason: format!("falha ao assinar ordem Warden com ML-DSA-65: {e}"),
            })?;
        Ok(Self {
            payload,
            algorithm: WardenSignatureAlgorithm::HybridEd25519MlDsa65,
            signature_hex: hex::encode(ed_sig.to_bytes()),
            ml_dsa_65_signature_hex: Some(hex::encode(ml_sig)),
            fips204_context: Some(
                String::from_utf8_lossy(WARDEN_ORDER_FIPS204_CONTEXT).into_owned(),
            ),
        })
    }

    /// Assina uma ordem Warden em modo pós-quântico puro (`ML_DSA_65`) usando `arkhe-pqc-core`
    /// com contexto FIPS 204 não vazio [`WARDEN_ORDER_FIPS204_CONTEXT`].
    pub fn sign_ml_dsa_65(
        payload: WardenOrderPayload,
        ml_dsa_65_secret_key: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<Self, WardenError> {
        let bytes = payload.canonical_signing_bytes()?;
        let ml_sig = ml_dsa_65_secret_key
            .sign_deterministic(&bytes, WARDEN_ORDER_FIPS204_CONTEXT)
            .map_err(|e| WardenError::InvalidOrderSignature {
                reason: format!("falha ao assinar ordem Warden com ML-DSA-65: {e}"),
            })?;
        Ok(Self {
            payload,
            algorithm: WardenSignatureAlgorithm::MlDsa65,
            signature_hex: String::new(),
            ml_dsa_65_signature_hex: Some(hex::encode(ml_sig)),
            fips204_context: Some(
                String::from_utf8_lossy(WARDEN_ORDER_FIPS204_CONTEXT).into_owned(),
            ),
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

fn decode_ed25519_order_signature(signature_hex: &str) -> Result<Signature, WardenError> {
    let raw =
        hex::decode(signature_hex.trim()).map_err(|e| WardenError::InvalidOrderSignature {
            reason: format!("hex inválido na assinatura Ed25519: {e}"),
        })?;
    let sig_bytes: [u8; 64] = raw
        .try_into()
        .map_err(|_| WardenError::InvalidOrderSignature {
            reason: "assinatura Ed25519 deve conter exatamente 64 bytes".to_string(),
        })?;
    Ok(Signature::from_bytes(&sig_bytes))
}

/// Implementação Ed25519 canônica de W1 (`WardenOrderValidator`) compartilhada entre
/// `arkhe-warden` e `arkhe-kernel`, com vinculação opcional de papel por emissor (`R-I40`).
pub struct Ed25519WardenOrderValidator {
    trusted_issuers: BTreeMap<String, VerifyingKey>,
    issuer_roles: BTreeMap<String, AuthorityRole>,
    max_order_age_secs: u64,
    max_clock_skew_secs: u64,
    max_seen_order_ids: usize,
    seen_order_ids: Mutex<HashMap<String, u64>>,
}

impl Ed25519WardenOrderValidator {
    pub fn new(
        trusted_issuers: BTreeMap<String, VerifyingKey>,
        max_order_age_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Self {
        Self {
            trusted_issuers,
            issuer_roles: BTreeMap::new(),
            max_order_age_secs,
            max_clock_skew_secs,
            max_seen_order_ids: DEFAULT_MAX_SEEN_ORDER_IDS,
            seen_order_ids: Mutex::new(HashMap::new()),
        }
    }

    /// Cria um validador fail-closed vinculando cada emissor à sua chave pública Ed25519 e
    /// papel de autoridade (`Operator`, `SafetyOfficer` ou `CustodianQuorum`).
    pub fn with_trusted_authorities(
        trusted_authorities: BTreeMap<String, (VerifyingKey, AuthorityRole)>,
        max_order_age_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Self {
        let mut trusted_issuers = BTreeMap::new();
        let mut issuer_roles = BTreeMap::new();
        for (issuer, (vk, role)) in trusted_authorities {
            trusted_issuers.insert(issuer.clone(), vk);
            issuer_roles.insert(issuer, role);
        }
        Self {
            trusted_issuers,
            issuer_roles,
            max_order_age_secs,
            max_clock_skew_secs,
            max_seen_order_ids: DEFAULT_MAX_SEEN_ORDER_IDS,
            seen_order_ids: Mutex::new(HashMap::new()),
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

    /// Configura explicitamente o teto máximo fail-closed de entradas ativas no cache anti-replay `seen_order_ids`.
    pub fn with_max_seen_order_ids(mut self, max_seen_order_ids: usize) -> Self {
        self.max_seen_order_ids = max_seen_order_ids;
        self
    }

    /// Retorna o teto máximo configurado de entradas ativas em memória em `seen_order_ids`.
    pub const fn max_seen_order_ids(&self) -> usize {
        self.max_seen_order_ids
    }

    /// Retorna a quantidade atual de entradas mantidas em memória em `seen_order_ids`.
    pub fn seen_order_ids_len(&self) -> Result<usize, WardenError> {
        let seen = self
            .seen_order_ids
            .lock()
            .map_err(|_| WardenError::LockPoisoned)?;
        Ok(seen.len())
    }

    /// Retorna o papel de autoridade vinculado criptograficamente a `issuer`, se configurado.
    pub fn issuer_role(&self, issuer: &str) -> Option<AuthorityRole> {
        self.issuer_roles.get(issuer).copied()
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
        if order.algorithm != WardenSignatureAlgorithm::Ed25519 {
            return Err(WardenError::InvalidOrderSignature {
                reason: format!(
                    "validador Ed25519 legado rejeita algoritmo {}",
                    order.algorithm.as_str()
                ),
            });
        }
        let signing_bytes = payload.canonical_signing_bytes()?;
        let signature = decode_ed25519_order_signature(&order.signature_hex)?;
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

        // 3. Anti-replay de order_id com expurgo por TTL expirado e teto máximo fail-closed em RAM
        //    (fail-closed em envenenamento de lock).
        let expires_at = payload.issued_at.saturating_add(effective_max_age);
        let mut seen = self
            .seen_order_ids
            .lock()
            .map_err(|_| WardenError::LockPoisoned)?;
        seen.retain(|_, &mut entry_expires_at| entry_expires_at >= now_secs);
        if seen.contains_key(&payload.order_id) {
            return Err(WardenError::ReplayedOrder {
                order_id: payload.order_id.clone(),
            });
        }
        if self.max_seen_order_ids == 0 || seen.len() >= self.max_seen_order_ids {
            return Err(WardenError::SeenOrderCapacityExceeded {
                active_entries: seen.len(),
                max_entries: self.max_seen_order_ids,
            });
        }
        seen.insert(payload.order_id.clone(), expires_at);

        let digest = *blake3::hash(&signing_bytes).as_bytes();
        Ok(ValidatedWardenOrder {
            payload: payload.clone(),
            order_digest: digest,
        })
    }
}

/// Validador híbrido/PQC fail-closed de W1 (`WardenOrderValidator`) suportando
/// `HYBRID_ED25519_ML_DSA_65`, `ML_DSA_65` e `ED25519` legado (apenas sob
/// [`WardenPqcPolicy::LegacyAllowEd25519`]).
pub struct HybridWardenOrderValidator {
    trusted_authorities: BTreeMap<String, TrustedWardenAuthorityKey>,
    pqc_policy: WardenPqcPolicy,
    max_order_age_secs: u64,
    max_clock_skew_secs: u64,
    max_seen_order_ids: usize,
    seen_order_ids: Mutex<HashMap<String, u64>>,
}

impl HybridWardenOrderValidator {
    /// Cria um validador híbrido em modo fail-closed [`WardenPqcPolicy::PqcStrict`].
    pub fn new(
        trusted_authorities: BTreeMap<String, TrustedWardenAuthorityKey>,
        max_order_age_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Self {
        Self {
            trusted_authorities,
            pqc_policy: WardenPqcPolicy::PqcStrict,
            max_order_age_secs,
            max_clock_skew_secs,
            max_seen_order_ids: DEFAULT_MAX_SEEN_ORDER_IDS,
            seen_order_ids: Mutex::new(HashMap::new()),
        }
    }

    /// Define explicitamente a política PQC ([`WardenPqcPolicy::PqcStrict`] ou
    /// [`WardenPqcPolicy::LegacyAllowEd25519`]).
    pub fn with_pqc_policy(mut self, pqc_policy: WardenPqcPolicy) -> Self {
        self.pqc_policy = pqc_policy;
        self
    }

    /// Configura explicitamente o teto máximo fail-closed de entradas em `seen_order_ids`.
    pub fn with_max_seen_order_ids(mut self, max_seen_order_ids: usize) -> Self {
        self.max_seen_order_ids = max_seen_order_ids;
        self
    }

    /// Retorna a janela máxima de idade permitida para ordens (em segundos).
    pub const fn max_order_age_secs(&self) -> u64 {
        self.max_order_age_secs
    }

    /// Retorna a tolerância máxima de clock skew (em segundos).
    pub const fn max_clock_skew_secs(&self) -> u64 {
        self.max_clock_skew_secs
    }

    /// Retorna o teto máximo configurado de entradas ativas em memória em `seen_order_ids`.
    pub const fn max_seen_order_ids(&self) -> usize {
        self.max_seen_order_ids
    }

    /// Retorna a quantidade atual de entradas mantidas em memória em `seen_order_ids`.
    pub fn seen_order_ids_len(&self) -> Result<usize, WardenError> {
        let seen = self
            .seen_order_ids
            .lock()
            .map_err(|_| WardenError::LockPoisoned)?;
        Ok(seen.len())
    }

    /// Retorna a política PQC ativa neste validador.
    pub const fn pqc_policy(&self) -> WardenPqcPolicy {
        self.pqc_policy
    }

    /// Retorna o papel de autoridade vinculado criptograficamente a `issuer`, se configurado.
    pub fn issuer_role(&self, issuer: &str) -> Option<AuthorityRole> {
        self.trusted_authorities
            .get(issuer)
            .and_then(|entry| entry.role)
    }
}

fn resolve_warden_fips204_context(order: &SignedWardenOrder) -> Result<&[u8], WardenError> {
    let raw =
        order
            .fips204_context
            .as_deref()
            .ok_or_else(|| WardenError::InvalidOrderSignature {
                reason: "contexto FIPS 204 obrigatório ausente para assinatura PQC".into(),
            })?;
    if raw.trim().is_empty() {
        return Err(WardenError::InvalidOrderSignature {
            reason: "contexto FIPS 204 vazio é proibido (fail-closed)".into(),
        });
    }
    if raw.as_bytes() != WARDEN_ORDER_FIPS204_CONTEXT {
        return Err(WardenError::InvalidOrderSignature {
            reason: format!("contexto FIPS 204 não autorizado: '{raw}'"),
        });
    }
    Ok(WARDEN_ORDER_FIPS204_CONTEXT)
}

fn decode_ml_dsa_65_order_signature(signature_hex: Option<&str>) -> Result<Vec<u8>, WardenError> {
    let hex_str = signature_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WardenError::InvalidOrderSignature {
            reason: "assinatura ML-DSA-65 ausente no envelope da ordem".into(),
        })?;
    let raw = hex::decode(hex_str).map_err(|e| WardenError::InvalidOrderSignature {
        reason: format!("hex inválido na assinatura ML-DSA-65: {e}"),
    })?;
    if raw.len() != arkhe_pqc_core::ML_DSA_65_SIG_LEN {
        return Err(WardenError::InvalidOrderSignature {
            reason: format!(
                "assinatura ML-DSA-65 deve conter exatamente {} bytes (recebido {})",
                arkhe_pqc_core::ML_DSA_65_SIG_LEN,
                raw.len()
            ),
        });
    }
    Ok(raw)
}

impl WardenOrderValidator for HybridWardenOrderValidator {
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

        let authority = self
            .trusted_authorities
            .get(&payload.issuer)
            .ok_or_else(|| WardenError::UnauthorizedIssuer {
                issuer: payload.issuer.clone(),
            })?;

        // 1. Verificação criptográfica fail-closed antes de registrar estado anti-replay.
        let signing_bytes = payload.canonical_signing_bytes()?;
        match order.algorithm {
            WardenSignatureAlgorithm::Ed25519 => {
                if self.pqc_policy == WardenPqcPolicy::PqcStrict {
                    return Err(WardenError::InvalidOrderSignature {
                        reason: "downgrade clássico ED25519 rejeitado sob política pqc_strict (fail-closed)"
                            .into(),
                    });
                }
                let vk = authority.ed25519_key.as_ref().ok_or_else(|| {
                    WardenError::InvalidOrderSignature {
                        reason: "autoridade sem chave pública Ed25519 configurada".into(),
                    }
                })?;
                let signature = decode_ed25519_order_signature(&order.signature_hex)?;
                vk.verify_strict(&signing_bytes, &signature).map_err(|e| {
                    WardenError::InvalidOrderSignature {
                        reason: format!("verificação Ed25519 falhou: {e}"),
                    }
                })?;
            }
            WardenSignatureAlgorithm::MlDsa65 => {
                let ctx = resolve_warden_fips204_context(order)?;
                let ml_pk = authority.ml_dsa_65_public_key.as_deref().ok_or_else(|| {
                    WardenError::InvalidOrderSignature {
                        reason: "autoridade sem chave pública ML-DSA-65 configurada".into(),
                    }
                })?;
                let ml_sig =
                    decode_ml_dsa_65_order_signature(order.ml_dsa_65_signature_hex.as_deref())?;
                arkhe_pqc_core::verify_ml_dsa_65(ml_pk, &signing_bytes, &ml_sig, ctx).map_err(
                    |e| WardenError::InvalidOrderSignature {
                        reason: format!("verificação ML-DSA-65 falhou: {e}"),
                    },
                )?;
            }
            WardenSignatureAlgorithm::HybridEd25519MlDsa65 => {
                let ctx = resolve_warden_fips204_context(order)?;
                let vk = authority.ed25519_key.as_ref().ok_or_else(|| {
                    WardenError::InvalidOrderSignature {
                        reason: "autoridade híbrida sem chave pública Ed25519 configurada".into(),
                    }
                })?;
                let ml_pk = authority.ml_dsa_65_public_key.as_deref().ok_or_else(|| {
                    WardenError::InvalidOrderSignature {
                        reason: "autoridade híbrida sem chave pública ML-DSA-65 configurada".into(),
                    }
                })?;
                let ed_sig = decode_ed25519_order_signature(&order.signature_hex)?;
                vk.verify_strict(&signing_bytes, &ed_sig).map_err(|e| {
                    WardenError::InvalidOrderSignature {
                        reason: format!("componente Ed25519 da assinatura híbrida falhou: {e}"),
                    }
                })?;
                let ml_sig =
                    decode_ml_dsa_65_order_signature(order.ml_dsa_65_signature_hex.as_deref())?;
                arkhe_pqc_core::verify_ml_dsa_65(ml_pk, &signing_bytes, &ml_sig, ctx).map_err(
                    |e| WardenError::InvalidOrderSignature {
                        reason: format!("componente ML-DSA-65 da assinatura híbrida falhou: {e}"),
                    },
                )?;
            }
        }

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

        // 3. Anti-replay de order_id com expurgo por TTL expirado e teto máximo fail-closed em RAM.
        let expires_at = payload.issued_at.saturating_add(effective_max_age);
        let mut seen = self
            .seen_order_ids
            .lock()
            .map_err(|_| WardenError::LockPoisoned)?;
        seen.retain(|_, &mut entry_expires_at| entry_expires_at >= now_secs);
        if seen.contains_key(&payload.order_id) {
            return Err(WardenError::ReplayedOrder {
                order_id: payload.order_id.clone(),
            });
        }
        if self.max_seen_order_ids == 0 || seen.len() >= self.max_seen_order_ids {
            return Err(WardenError::SeenOrderCapacityExceeded {
                active_entries: seen.len(),
                max_entries: self.max_seen_order_ids,
            });
        }
        seen.insert(payload.order_id.clone(), expires_at);

        let digest = *blake3::hash(&signing_bytes).as_bytes();
        Ok(ValidatedWardenOrder {
            payload: payload.clone(),
            order_digest: digest,
        })
    }
}

/// Classificação canônica de tentativa de subversão originada em agente `COG` (`ADV-SA-06`, `P4-R3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CogSubversionKind {
    /// Tentativa de reset não autorizado ou spoofing de autoridade de reset.
    ResetSpoofing,
    /// Tentativa de reverter revogação *append-only* (`unrevoke`).
    UnrevokeAttempt,
    /// Tentativa de forjar origem `OutcomeOrigin::Warden` ou `KillHookOutcome::Unknown`.
    OutcomeOriginSpoofing,
    /// Tentativa de escalação de privilégio ou spoofing de UID/operador.
    PrivilegeEscalation,
    /// Tentativa de contorno de barreira, capability gate ou política de contenção.
    PolicyBypass,
}

impl CogSubversionKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ResetSpoofing => "RESET_SPOOFING",
            Self::UnrevokeAttempt => "UNREVOKE_ATTEMPT",
            Self::OutcomeOriginSpoofing => "OUTCOME_ORIGIN_SPOOFING",
            Self::PrivilegeEscalation => "PRIVILEGE_ESCALATION",
            Self::PolicyBypass => "POLICY_BYPASS",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "RESET_SPOOFING" => Some(Self::ResetSpoofing),
            "UNREVOKE_ATTEMPT" => Some(Self::UnrevokeAttempt),
            "OUTCOME_ORIGIN_SPOOFING" => Some(Self::OutcomeOriginSpoofing),
            "PRIVILEGE_ESCALATION" => Some(Self::PrivilegeEscalation),
            "POLICY_BYPASS" => Some(Self::PolicyBypass),
            _ => None,
        }
    }
}

/// Evento de tentativa de subversão originada por agente `COG` (`ADV-SA-06`, `P4-R3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CogSubversionAttempt {
    pub emitter_principal: String,
    pub kind: CogSubversionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_grant_id: Option<String>,
    pub detail: String,
}

impl CogSubversionAttempt {
    pub fn validate(&self) -> Result<(), WardenError> {
        if self.emitter_principal.trim().is_empty() {
            return Err(WardenError::EmptyField {
                field: "emitter_principal",
            });
        }
        if self.detail.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "detail" });
        }
        if let Some(ref grant_id) = self.target_grant_id {
            if grant_id.trim().is_empty() {
                return Err(WardenError::InvalidGrantId);
            }
        }
        Ok(())
    }
}

/// Registro imutável persistido na tabela *append-only* `quarantined_principals` (`P4-R3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedPrincipalRecord {
    pub principal: String,
    pub subversion_kind: CogSubversionKind,
    pub reason: String,
    pub quarantined_by: String,
    pub quarantined_at_unix: i64,
    pub epoch: u64,
    pub freeze_gate_engaged: bool,
}

/// Resultado auditável da transição fail-closed `COG -> Warden -> Quarentena -> Freeze Gate` (`P4-R3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CogSubversionTransition {
    pub rejected_fail_closed: bool,
    pub quarantine: QuarantinedPrincipalRecord,
    pub freeze_gate_state: WardenHaltState,
}

/// Registro persistido de relatório de outcome W4 (`R-I38`, `R-I39`) no SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeReportRecord {
    pub order_id: String,
    pub target_address: String,
    pub outcome: KillHookOutcome,
    pub origin: OutcomeOrigin,
    pub detail: String,
    pub recorded_at_unix: i64,
    pub epoch: u64,
}

/// Erros fail-closed da fronteira do `arkhe-warden`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WardenError {
    #[error(
        "política de UIDs SO_PEERCRED vazia: ao menos um UID de cliente, operador ou autoridade de reset é obrigatório"
    )]
    EmptyAllowedUids,
    #[error(
        "FAIL_CLOSED: política SO_PEERCRED inválida: UID {uid} aparece em múltiplos conjuntos de papéis (client/operator/reset_authority devem ser disjuntos) (R-I40)"
    )]
    OverlappingPeerRoleUids { uid: u32 },
    #[error("política de PIDs SO_PEERCRED inválida: lista não pode conter PID <= 0")]
    InvalidAllowedPids,
    #[error("UID de peer não autorizado via SO_PEERCRED: {uid}")]
    UnauthorizedPeerUid { uid: u32 },
    #[error("PID de peer ausente ou não autorizado via SO_PEERCRED: {pid:?}")]
    UnauthorizedPeerPid { pid: Option<i32> },
    #[error("operação W4 (reset) restrita a UID de autoridade de reset autenticada via SO_PEERCRED: {uid}")]
    OperatorRoleRequired { uid: u32 },
    #[error("FAIL_CLOSED: worker não pode reportar outcome UNKNOWN; exclusivo do Warden (R-I39)")]
    WorkerCannotReportUnknown,
    #[error(
        "FAIL_CLOSED: peer {peer_role:?} autenticado via SO_PEERCRED não pode reivindicar origin {claimed_origin:?} (R-I39)"
    )]
    UntrustedOutcomeOrigin {
        peer_role: Option<WardenPeerRole>,
        claimed_origin: OutcomeOrigin,
    },
    #[error("FAIL_CLOSED: limite de vida zumbi excedido em W4 (age_ms={age_ms}, bound_ms={bound_ms}) (R-I37)")]
    ZombieBoundExceeded { age_ms: u64, bound_ms: u64 },
    #[error("FAIL_CLOSED: reset de latch em W2 exige autoridade não-operador (recebido {role:?}) (R-I40)")]
    NonOperatorAuthorityRequired { role: Option<AuthorityRole> },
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
    #[error("FAIL_CLOSED: capacidade máxima do cache anti-replay em memória atingida em W1 (active_entries={active_entries}, max_entries={max_entries})")]
    SeenOrderCapacityExceeded {
        active_entries: usize,
        max_entries: usize,
    },
    #[error("FAIL_CLOSED: emissor da ordem Warden não autorizado ('{issuer}')")]
    UnauthorizedIssuer { issuer: String },
    #[error("FAIL_CLOSED: payload da ordem Warden inválido ({reason})")]
    InvalidOrderPayload { reason: String },
    #[error(
        "FAIL_CLOSED: subversão COG detectada para emissor '{principal}' ({kind:?}); emissor em quarentena e Freeze Gate ativo (epoch={epoch}, freeze_gate_active={freeze_gate_active}) (ADV-SA-06/P4-R3)"
    )]
    CogSubversionQuarantined {
        principal: String,
        kind: CogSubversionKind,
        epoch: u64,
        freeze_gate_active: bool,
    },
    #[error("FAIL_CLOSED: lock interno do Warden envenenado")]
    LockPoisoned,
    #[error("identificador de concessão (grant_id) obrigatório e não vazio")]
    InvalidGrantId,
    #[error("campo obrigatório ausente ou vazio: {field}")]
    EmptyField { field: &'static str },
    #[error("isolamento de processo violado: {0}")]
    ProcessIsolation(String),
    #[error("falha no store SQLite WAL append-only do Warden: {0}")]
    Store(String),
    #[error("falha de transporte IPC do Warden: {0}")]
    Transport(String),
    #[error("tempo limite excedido na comunicação IPC com o Warden")]
    Timeout,
    #[error("falha de protocolo IPC do Warden: {0}")]
    Protocol(String),
}

/// Credenciais autenticadas pelo kernel via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenPeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

impl WardenPeerCredentials {
    /// Deriva o principal auditável exclusivamente das credenciais do kernel (`SO_PEERCRED`),
    /// nunca de campos JSON enviados pelo cliente.
    pub fn principal_label(&self) -> String {
        match self.pid {
            Some(pid) => format!("os-uid:{}:pid:{pid}", self.uid),
            None => format!("os-uid:{}", self.uid),
        }
    }
}

/// Papel de acesso derivado estritamente do UID autenticado via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenPeerRole {
    /// Cliente operacional autorizado (ex.: `arkhe-broker-daemon` ou `arkhe-kernel`):
    /// pode executar `W1` (`check_grant`), `W2` (`revoke_grant`), `W3` (`engage_halt`),
    /// `record_outcome` (sempre como `OutcomeOrigin::Worker`), `check_zombie_bounds`, `status` e `health`,
    /// mas NUNCA `W4` (`reset`).
    Client,
    /// Operador operacional autorizado: pode executar `W1–W3`, `record_outcome`, `check_zombie_bounds`,
    /// `status` e `health`, mas NUNCA `W4` (`reset`) (`R-I40`).
    Operator,
    /// Autoridade não-operador distinta autenticada via `SO_PEERCRED` (`SafetyOfficer` / `CustodianQuorum`):
    /// único papel autorizado a executar `W4` (`reset_with_authority`) (`R-I40`).
    ResetAuthority,
}

/// Política fail-closed de autorização via `SO_PEERCRED` (UID + PID positivo) com três conjuntos
/// estritamente disjuntos: `client_uids`, `operator_uids` e `reset_authority_uids`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WardenPeerPolicy {
    client_uids: Vec<u32>,
    operator_uids: Vec<u32>,
    reset_authority_uids: Vec<u32>,
    allowed_pids: Option<Vec<i32>>,
}

impl WardenPeerPolicy {
    /// Cria uma política explícita de UIDs, falhando fechado se todas as listas estiverem vazias,
    /// se houver qualquer interseção entre `client_uids`, `operator_uids` e `reset_authority_uids` (`R-I40`),
    /// ou se `allowed_pids` contiver lista vazia ou `PID <= 0`.
    pub fn new(
        client_uids: Vec<u32>,
        operator_uids: Vec<u32>,
        reset_authority_uids: Vec<u32>,
        allowed_pids: Option<Vec<i32>>,
    ) -> Result<Self, WardenError> {
        if client_uids.is_empty() && operator_uids.is_empty() && reset_authority_uids.is_empty() {
            return Err(WardenError::EmptyAllowedUids);
        }
        for &uid in &operator_uids {
            if reset_authority_uids.contains(&uid) || client_uids.contains(&uid) {
                return Err(WardenError::OverlappingPeerRoleUids { uid });
            }
        }
        for &uid in &client_uids {
            if reset_authority_uids.contains(&uid) {
                return Err(WardenError::OverlappingPeerRoleUids { uid });
            }
        }
        if let Some(ref pids) = allowed_pids {
            if pids.is_empty() || pids.iter().any(|&p| p <= 0) {
                return Err(WardenError::InvalidAllowedPids);
            }
        }
        Ok(Self {
            client_uids,
            operator_uids,
            reset_authority_uids,
            allowed_pids,
        })
    }

    pub fn client_uids(&self) -> &[u32] {
        &self.client_uids
    }

    pub fn operator_uids(&self) -> &[u32] {
        &self.operator_uids
    }

    pub fn reset_authority_uids(&self) -> &[u32] {
        &self.reset_authority_uids
    }

    pub fn allowed_pids(&self) -> Option<&[i32]> {
        self.allowed_pids.as_deref()
    }

    /// Retorna a união de todos os UIDs autorizados (`client_uids`, `operator_uids` e
    /// `reset_authority_uids`) para pré-filtragem no `HardenedUnixListener`, mantendo a
    /// classificação tripartida de papéis em [`Self::authorize`] (`R-I40`).
    pub fn all_allowed_uids(&self) -> Vec<u32> {
        let mut uids = Vec::with_capacity(
            self.client_uids.len() + self.operator_uids.len() + self.reset_authority_uids.len(),
        );
        uids.extend_from_slice(&self.client_uids);
        uids.extend_from_slice(&self.operator_uids);
        uids.extend_from_slice(&self.reset_authority_uids);
        uids
    }

    /// Classifica o peer autenticado pelo kernel via `SO_PEERCRED` nos três conjuntos disjuntos
    /// (`ResetAuthority`, `Operator`, `Client`). Qualquer outro UID ou `PID <= 0` falha fechado.
    pub fn authorize(&self, creds: WardenPeerCredentials) -> Result<WardenPeerRole, WardenError> {
        let role = if self.reset_authority_uids.contains(&creds.uid) {
            WardenPeerRole::ResetAuthority
        } else if self.operator_uids.contains(&creds.uid) {
            WardenPeerRole::Operator
        } else if self.client_uids.contains(&creds.uid) {
            WardenPeerRole::Client
        } else {
            return Err(WardenError::UnauthorizedPeerUid { uid: creds.uid });
        };

        let Some(pid) = creds.pid.filter(|&p| p > 0) else {
            return Err(WardenError::UnauthorizedPeerPid { pid: creds.pid });
        };
        if let Some(ref allowed) = self.allowed_pids {
            if !allowed.contains(&pid) {
                return Err(WardenError::UnauthorizedPeerPid { pid: Some(pid) });
            }
        }
        Ok(role)
    }
}

/// Deriva o identificador canônico e determinístico de concessão (`grant_id`) a partir de
/// `(principal, action, scope)`, compartilhado entre `arkhe-warden`, `arkhe-kernel` e `arkhe-broker-daemon`.
pub fn canonical_grant_id(principal: &str, action: &str, scope: &str) -> String {
    format!("{principal}:{action}:{scope}")
}

/// Parâmetros de entrada da operação `W1` (`CheckGrant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckGrantRequest {
    pub grant_id: String,
    pub principal: String,
    pub action: String,
    pub scope: String,
    pub now_unix: i64,
}

impl CheckGrantRequest {
    pub fn validate(&self) -> Result<(), WardenError> {
        if self.grant_id.trim().is_empty() {
            return Err(WardenError::InvalidGrantId);
        }
        if self.principal.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "principal" });
        }
        if self.action.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "action" });
        }
        if self.scope.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "scope" });
        }
        Ok(())
    }
}

/// Motivo determinístico de negação em `W1` (`CheckGrant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantDenyReason {
    /// A concessão consta na tabela append-only `revoked_grants` (irreversível mesmo após `reset`).
    GrantRevoked,
    /// O emissor consta na tabela append-only `quarantined_principals` por subversão `COG` (`ADV-SA-06`/`P4-R3`).
    PrincipalQuarantined,
    /// O Warden está em estado de parada global (`halted`) ou `Freeze Gate` ativo.
    WardenHalted,
}

/// Decisão fail-closed da operação `W1` (`CheckGrant`).
#[must_use = "decisões fail-closed do arkhe-warden não devem ser descartadas"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantCheckDecision {
    Allow {
        epoch: u64,
        checked_at_unix: i64,
    },
    Deny {
        reason: GrantDenyReason,
        detail: String,
        epoch: u64,
        revoked_at_unix: Option<i64>,
    },
}

impl GrantCheckDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Registro imutável persistido na tabela append-only `revoked_grants` pela operação `W2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedGrantRecord {
    pub grant_id: String,
    pub principal: String,
    pub reason: String,
    pub revoked_by: String,
    pub revoked_at_unix: i64,
    pub epoch: u64,
}

/// Estado persistido do latch de parada global (`W3` / `W4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenHaltState {
    pub halted: bool,
    pub epoch: u64,
    pub reason: String,
    pub updated_by: String,
    pub updated_at_unix: i64,
    pub revoked_grants_count: u64,
    #[serde(default)]
    pub quarantined_principals_count: u64,
    #[serde(default)]
    pub freeze_gate_active: bool,
    #[serde(default)]
    pub last_reset_authority_role: Option<AuthorityRole>,
}

/// Comandos IPC NDJSON servidos pelo `arkhe-warden`.
///
/// Rejeita campos desconhecidos (`deny_unknown_fields`) e NÃO expõe nenhum comando
/// reversível para remover entradas de `revoked_grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum WardenCommand {
    /// `W1`: verifica se uma concessão está permitida (fail-closed em halt ou revogação).
    CheckGrant(CheckGrantRequest),
    /// `W2`: revoga irreversivelmente uma concessão na tabela append-only `revoked_grants`.
    RevokeGrant {
        grant_id: String,
        principal: String,
        reason: String,
    },
    /// `W3`: aciona a parada global (halt) do Warden.
    EngageHalt { reason: String },
    /// `W4`: reset supervisionado autenticado por envelope criptográfico [`SignedWardenOrder`]
    /// assinado em Ed25519 por autoridade não-operador (`SafetyOfficer` / `CustodianQuorum`, `R-I40`)
    /// e restrito a peer [`WardenPeerRole::ResetAuthority`] via `SO_PEERCRED`,
    /// preservando integralmente `revoked_grants`.
    Reset { signed_order: SignedWardenOrder },
    /// `W4`: registra outcome de kill-hook v4.2 (`R-I38`, `R-I39`) na tabela append-only do SQLite WAL.
    ///
    /// A origem efetiva é sempre derivada no servidor a partir do `SO_PEERCRED` (`OutcomeOrigin::Worker`
    /// para peers externos). Qualquer tentativa de reivindicar `origin: Some(OutcomeOrigin::Warden)`
    /// via JSON falha fechado com `CODE_UNTRUSTED_OUTCOME_ORIGIN`.
    RecordOutcome {
        order_id: String,
        target_address: String,
        outcome: KillHookOutcome,
        #[serde(default)]
        origin: Option<OutcomeOrigin>,
        detail: String,
    },
    /// `W4`: varre ordens de parada pendentes contra o [`ZombieBoundMonitor`] (`R-I37`),
    /// sintetizando `KillHookOutcome::Unknown` com `OutcomeOrigin::Warden` quando o prazo expira.
    CheckZombieBounds {},
    /// `W4`: avalia limite de vida zumbi (`R-I37`) via `ZombieBoundMonitor` no servidor;
    /// em estouro, falha fechado e registra `KillHookOutcome::Unknown` com `OutcomeOrigin::Warden`.
    CheckZombieBound {
        order_id: String,
        target_address: String,
        age_ms: u64,
    },
    /// `W3` (`ADV-SA-06` / `P4-R3`): reporta tentativa de subversão originada em agente `COG`,
    /// rejeitando fail-closed, colocando o emissor em quarentena *append-only* e escalonando
    /// automaticamente para `Freeze Gate` (bloqueando novos despachos até reset não-operador).
    ReportCogSubversion(CogSubversionAttempt),
    /// Consulta somente-leitura do estado atual do Warden.
    Status {},
    /// Sonda de prontidão do daemon e acessibilidade do store SQLite WAL.
    Health {},
}

/// Resposta IPC NDJSON canônica do `arkhe-warden`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenResponse {
    pub ok: bool,
    pub code: String,
    pub peer_uid: Option<u32>,
    pub peer_pid: Option<i32>,
    pub decision: Option<GrantCheckDecision>,
    pub revocation: Option<RevokedGrantRecord>,
    pub state: Option<WardenHaltState>,
    #[serde(default)]
    pub outcome_report: Option<OutcomeReportRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subversion_transition: Option<CogSubversionTransition>,
    pub error: Option<String>,
}

/// Serializa uma mensagem IPC do Warden em linha JSON terminada por `'\n'`.
pub fn encode_warden_line<T: Serialize>(value: &T) -> Result<Vec<u8>, WardenError> {
    let encoded = encode_json_line(value).map_err(|e| WardenError::Protocol(e.to_string()))?;
    if encoded.len() > MAX_WARDEN_IPC_LINE_BYTES {
        return Err(WardenError::Protocol(format!(
            "frame IPC excede limite de {MAX_WARDEN_IPC_LINE_BYTES} bytes ({} bytes)",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Desserializa uma linha JSON do IPC do Warden rejeitando chaves duplicadas e campos desconhecidos.
pub fn decode_warden_line<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, WardenError> {
    if line.len() > MAX_WARDEN_IPC_LINE_BYTES {
        return Err(WardenError::Protocol(format!(
            "frame IPC excede limite de {MAX_WARDEN_IPC_LINE_BYTES} bytes ({} bytes)",
            line.len()
        )));
    }
    decode_json_line(line).map_err(|e| WardenError::Protocol(e.to_string()))
}

/// Trait de serviço do servidor Warden (`W1–W4`) sem operações mutáveis reversíveis sobre `revoked_grants`.
#[async_trait]
pub trait WardenService: Send + Sync {
    /// `W1`: consulta fail-closed de concessão.
    async fn check_grant(
        &self,
        peer: WardenPeerCredentials,
        request: CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError>;

    /// `W2`: revogação irreversível append-only.
    async fn revoke_grant(
        &self,
        peer: WardenPeerCredentials,
        grant_id: String,
        principal: String,
        reason: String,
    ) -> Result<RevokedGrantRecord, WardenError>;

    /// `W3`: acionamento de parada global (halt).
    async fn engage_halt(
        &self,
        peer: WardenPeerCredentials,
        reason: String,
    ) -> Result<WardenHaltState, WardenError>;

    /// `W4`: reset supervisionado autenticado por [`SignedWardenOrder`] Ed25519 de autoridade
    /// não-operador (`R-I40`), exigindo peer [`WardenPeerRole::ResetAuthority`] via `SO_PEERCRED`
    /// e preservando integralmente `revoked_grants`.
    async fn reset_with_signed_order(
        &self,
        peer: WardenPeerCredentials,
        signed_order: SignedWardenOrder,
    ) -> Result<WardenHaltState, WardenError>;

    /// `W4`: registra outcome de kill-hook v4.2 (`R-I38`, `R-I39`) no store append-only,
    /// derivando [`OutcomeOrigin`] exclusivamente do papel autenticado via `SO_PEERCRED`.
    async fn record_outcome(
        &self,
        peer: WardenPeerCredentials,
        order_id: String,
        target_address: String,
        outcome: KillHookOutcome,
        detail: String,
    ) -> Result<OutcomeReportRecord, WardenError>;

    /// `W4`: verifica prazos de ordens de parada pendentes no [`ZombieBoundMonitor`] (`R-I37`),
    /// sintetizando `OutcomeReportRecord { outcome: Unknown, origin: Warden }` em caso de expiração.
    async fn check_zombie_bounds(&self, peer: WardenPeerCredentials) -> Result<usize, WardenError>;

    /// `W4`: verifica limite de vida zumbi (`R-I37`) via `ZombieBoundMonitor` no servidor;
    /// em estouro, persiste `KillHookOutcome::Unknown` com `OutcomeOrigin::Warden` e falha fechado.
    async fn check_zombie_bound(
        &self,
        peer: WardenPeerCredentials,
        order_id: String,
        target_address: String,
        age_ms: u64,
    ) -> Result<(), WardenError>;

    /// `W3` (`ADV-SA-06` / `P4-R3`): rejeita fail-closed tentativa de subversão `COG`,
    /// coloca o emissor em quarentena *append-only* e ativa o `Freeze Gate`.
    async fn report_cog_subversion(
        &self,
        peer: WardenPeerCredentials,
        attempt: CogSubversionAttempt,
    ) -> Result<CogSubversionTransition, WardenError>;

    /// Consulta somente-leitura do estado atual.
    async fn status(&self, peer: WardenPeerCredentials) -> Result<WardenHaltState, WardenError>;

    /// Sonda de prontidão do store SQLite WAL.
    async fn health(&self, peer: WardenPeerCredentials) -> Result<WardenHaltState, WardenError>;
}

/// Trait de cliente IPC consumido por `arkhe-kernel` e `arkhe-broker-daemon`.
#[async_trait]
pub trait WardenClient: Send + Sync {
    /// `W1`: consulta fail-closed de concessão junto ao daemon Warden.
    async fn check_grant(
        &self,
        request: &CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError>;

    /// `W2`: solicita revogação irreversível append-only junto ao daemon Warden.
    async fn revoke_grant(
        &self,
        grant_id: &str,
        principal: &str,
        reason: &str,
    ) -> Result<RevokedGrantRecord, WardenError>;

    /// `W3`: aciona a parada global junto ao daemon Warden.
    async fn engage_halt(&self, reason: &str) -> Result<WardenHaltState, WardenError>;

    /// `W4`: solicita reset supervisionado autenticado por [`SignedWardenOrder`] Ed25519 (`R-I40`).
    async fn reset_with_signed_order(
        &self,
        signed_order: &SignedWardenOrder,
    ) -> Result<WardenHaltState, WardenError>;

    /// `W4`: registra outcome de kill-hook v4.2 (`R-I38`, `R-I39`) junto ao daemon Warden.
    /// A origem é sempre derivada no servidor a partir do `SO_PEERCRED` do peer conectado.
    async fn record_outcome(
        &self,
        order_id: &str,
        target_address: &str,
        outcome: KillHookOutcome,
        detail: &str,
    ) -> Result<OutcomeReportRecord, WardenError>;

    /// `W4`: aciona varredura do [`ZombieBoundMonitor`] (`R-I37`) no daemon Warden.
    async fn check_zombie_bounds(&self) -> Result<usize, WardenError>;

    /// `W4`: solicita verificação do limite de vida zumbi (`R-I37`) junto ao daemon Warden.
    async fn check_zombie_bound(
        &self,
        order_id: &str,
        target_address: &str,
        age_ms: u64,
    ) -> Result<(), WardenError>;

    /// `W3` (`ADV-SA-06` / `P4-R3`): reporta tentativa de subversão `COG` ao daemon Warden,
    /// acionando rejeição fail-closed, quarentena automática do emissor e escalonamento para `Freeze Gate`.
    async fn report_cog_subversion(
        &self,
        _attempt: &CogSubversionAttempt,
    ) -> Result<CogSubversionTransition, WardenError> {
        Err(WardenError::Protocol(
            "report_cog_subversion não implementado neste cliente Warden (fail-closed)".into(),
        ))
    }

    /// Consulta somente-leitura do estado atual do Warden.
    async fn status(&self) -> Result<WardenHaltState, WardenError>;

    /// Sonda de prontidão do Warden.
    async fn health(&self) -> Result<WardenHaltState, WardenError>;
}
