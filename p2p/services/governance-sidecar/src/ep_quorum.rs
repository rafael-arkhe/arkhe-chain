//! Interface e verificador fail-closed **P10 `EP-QUORUM`** (`R-I04..R-I06`, `R-I22..R-I24`).
//!
//! Define o contrato de concessões de quórum para operações de risco elevado (`HIGH` e `CRITICAL`)
//! integradas ao fluxo de autorização de `quorum.rs` e consumidas por `Warden W1` /
//! `CapabilityBroker`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Prefixo de separação de domínio para assinaturas Ed25519 do protocolo P10 `EP-QUORUM`.
pub const EP_QUORUM_DOMAIN: &str = "ARKHE:P10:EP_QUORUM:v1:";

/// Duração mínima estrita de validade de uma concessão `EP-QUORUM` (24 horas em segundos, `R-I06`).
pub const MIN_GRANT_DURATION_SECS: u64 = 24 * 3600;

/// Duração máxima estrita de validade de uma concessão `EP-QUORUM` (72 horas em segundos, `R-I06`).
pub const MAX_GRANT_DURATION_SECS: u64 = 72 * 3600;

/// Limite padrão de amplitude para `ApprovalWindow` limitada (24 horas em segundos, `R-I23`).
pub const DEFAULT_MAX_APPROVAL_WINDOW_SECS: u64 = 24 * 3600;

/// Nível de risco da operação protegida por `EP-QUORUM` (`R-I05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    /// Risco elevado: exige quórum estrito `>= 2` signatários distintos vinculados a dispositivo.
    High,
    /// Risco crítico: exige quórum estrito `>= 3` signatários distintos vinculados a dispositivo.
    Critical,
}

impl RiskTier {
    /// Retorna o limiar mínimo estrito de aprovações para o nível de risco (`High => 2`, `Critical => 3`).
    pub const fn required_threshold(self) -> usize {
        match self {
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

/// Janela temporal limitada dentro da qual todas as assinaturas devem ser produzidas (`R-I23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalWindow {
    /// Timestamp Unix (segundos) de abertura inclusiva da janela de aprovação.
    pub opens_at_unix: u64,
    /// Timestamp Unix (segundos) de fechamento inclusivo da janela de aprovação.
    pub closes_at_unix: u64,
}

impl ApprovalWindow {
    /// Retorna a duração da janela em segundos quando `opens_at_unix > 0` e `closes_at_unix > opens_at_unix`.
    pub const fn duration_secs(&self) -> Option<u64> {
        if self.opens_at_unix == 0 || self.closes_at_unix <= self.opens_at_unix {
            return None;
        }
        Some(self.closes_at_unix - self.opens_at_unix)
    }

    /// Verifica se `timestamp_unix` está contido no intervalo fechado `[opens_at_unix, closes_at_unix]`.
    pub const fn contains(&self, timestamp_unix: u64) -> bool {
        self.opens_at_unix > 0
            && self.closes_at_unix > self.opens_at_unix
            && timestamp_unix >= self.opens_at_unix
            && timestamp_unix <= self.closes_at_unix
    }
}

/// Política de ordenação de aprovações por papel e monotonicidade temporal/sequencial (`R-I24`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedApprovalPolicy {
    /// Quando `true`, exige ordem declarada de papéis e monotonicidade de sequência e timestamp.
    pub requires_order: bool,
    /// Sequência declarada de papéis obrigatórios quando `requires_order == true`.
    #[serde(default)]
    pub required_role_order: Vec<String>,
}

impl OrderedApprovalPolicy {
    /// Cria uma política sem exigência de ordem entre signatários.
    pub fn unordered() -> Self {
        Self {
            requires_order: false,
            required_role_order: Vec::new(),
        }
    }

    /// Cria uma política ordenada vinculada à sequência declarada de papéis.
    pub fn ordered(required_role_order: Vec<String>) -> Self {
        Self {
            requires_order: true,
            required_role_order,
        }
    }
}

/// Identidade de um signatário humano/guardião vinculado a chave *device-bound* (`R-I22`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceBoundSigner {
    /// Identificador único do signatário.
    pub signer_id: String,
    /// Papel operacional declarado do signatário (ex.: `warden_w1`, `security_officer`).
    pub role: String,
    /// Chave pública Ed25519 em hexadecimal minúsculo estrito (64 caracteres / 32 bytes).
    pub public_key: String,
    /// Identificador da atestação de hardware/dispositivo vinculada à chave.
    pub device_attestation_id: String,
    /// Marcação obrigatória de chave *device-bound* (não exportável).
    pub device_bound: bool,
}

/// Carga canônica de autorização protegida pelas assinaturas de quórum `EP-QUORUM` (`R-I04..R-I06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpQuorumPayload {
    /// Identificador único da concessão.
    pub grant_id: String,
    /// Identificador da ação ou capacidade autorizada.
    pub action_id: String,
    /// Recurso alvo escopado pela concessão.
    pub target_resource: String,
    /// Nível de risco (`High` ou `Critical`).
    pub risk_tier: RiskTier,
    /// Timestamp Unix (segundos) de emissão da concessão.
    pub issued_at_unix: u64,
    /// Timestamp Unix (segundos) de expiração. `None` indica validade ilimitada (rejeitada em `R-I06`).
    pub expires_at_unix: Option<u64>,
    /// Janela temporal limitada para coleta das assinaturas (`R-I23`).
    pub approval_window: ApprovalWindow,
    /// Política de ordenação de aprovações (`R-I24`).
    pub ordered_policy: OrderedApprovalPolicy,
    /// Metadados adicionais estruturados incluídos na serialização canônica RFC 8785 JCS.
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Aprovação individual assinada por um `DeviceBoundSigner` dentro de `EpQuorumGrant`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpQuorumApproval {
    /// Metadados e chave *device-bound* do signatário.
    pub signer: DeviceBoundSigner,
    /// Timestamp Unix (segundos) em que a assinatura foi emitida.
    pub signed_at_unix: u64,
    /// Número de sequência monotônico da aprovação no fluxo ordenado.
    pub sequence: u64,
    /// Assinatura Ed25519 em hexadecimal minúsculo estrito (128 caracteres / 64 bytes).
    pub signature_hex: String,
}

/// Concessão completa de quórum `EP-QUORUM` submetida para verificação fail-closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpQuorumGrant {
    /// Payload de autorização canonicamente assinado.
    pub payload: EpQuorumPayload,
    /// Lista de aprovações individuais submetidas.
    pub approvals: Vec<EpQuorumApproval>,
}

/// Resultado autenticado produzido por [`EpQuorumVerifier::verify_grant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEpQuorumGrant {
    pub grant_id: String,
    pub action_id: String,
    pub target_resource: String,
    pub risk_tier: RiskTier,
    pub canonical_payload_bytes: Vec<u8>,
    pub canonical_digest_hex: String,
    pub verified_signer_ids: Vec<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Erros fail-closed do verificador P10 `EP-QUORUM`.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum EpQuorumError {
    #[error("Erro de serialização canônica RFC 8785 JCS: {0}")]
    Canonicalization(String),
    #[error("Payload JSON não-canônico rejeitado (R-I04): {0}")]
    NonCanonicalPayload(String),
    #[error("Campo obrigatório inválido ou vazio na concessão EP-QUORUM: {0}")]
    InvalidGrantField(String),
    #[error(
        "Quórum insuficiente para risco {risk_tier:?} (R-I05): requer >= {required}, obtido {actual}"
    )]
    InsufficientQuorum {
        risk_tier: RiskTier,
        required: usize,
        actual: usize,
    },
    #[error("Validade ilimitada rejeitada para concessão EP-QUORUM (R-I06)")]
    UnboundedGrantValidity,
    #[error(
        "Duração de concessão fora do intervalo estrito [24h, 72h] (R-I06): {duration_secs}s (mín={min_secs}s, máx={max_secs}s)"
    )]
    InvalidGrantDuration {
        duration_secs: u64,
        min_secs: u64,
        max_secs: u64,
    },
    #[error("Concessão EP-QUORUM expirada (expires_at={expires_at_unix}, now={now_unix})")]
    GrantExpired { expires_at_unix: u64, now_unix: u64 },
    #[error("Concessão EP-QUORUM ainda não vigente (issued_at={issued_at_unix}, now={now_unix})")]
    GrantNotYetValid { issued_at_unix: u64, now_unix: u64 },
    #[error("Signatário '{signer_id}' sem marcação obrigatória device-bound (R-I22)")]
    NonDeviceBoundSigner { signer_id: String },
    #[error(
        "Signatário '{signer_id}' não registrado ou divergente da raiz confiável (R-I22): {reason}"
    )]
    UntrustedSigner { signer_id: String, reason: String },
    #[error("signer_id duplicado na concessão EP-QUORUM (R-I22): {0}")]
    DuplicateSignerId(String),
    #[error("public_key duplicada na concessão EP-QUORUM (R-I22): {0}")]
    DuplicatePublicKey(String),
    #[error("device_attestation_id duplicado na concessão EP-QUORUM (R-I22): {0}")]
    DuplicateDeviceAttestationId(String),
    #[error("Chave pública Ed25519 inválida para '{signer_id}': {reason}")]
    InvalidPublicKey { signer_id: String, reason: String },
    #[error("Assinatura Ed25519 malformada para '{signer_id}': {reason}")]
    MalformedSignature { signer_id: String, reason: String },
    #[error(
        "Assinatura Ed25519 inválida para '{signer_id}' sobre payload canônico RFC 8785 (R-I04)"
    )]
    InvalidSignature { signer_id: String },
    #[error("Janela de aprovação inválida ou ilimitada (R-I23): {reason}")]
    InvalidApprovalWindow { reason: String },
    #[error(
        "Assinatura de '{signer_id}' fora da approval_window [{opens_at_unix}, {closes_at_unix}] (signed_at={signed_at_unix}) (R-I23)"
    )]
    SignatureOutsideApprovalWindow {
        signer_id: String,
        signed_at_unix: u64,
        opens_at_unix: u64,
        closes_at_unix: u64,
    },
    #[error("Violação da política de aprovação ordenada (R-I24): {reason}")]
    ApprovalOrderViolation { reason: String },
    #[error(
        "Concessão EP-QUORUM ausente para despacho protegido pelo Warden W1 / CapabilityBroker"
    )]
    MissingGrant,
    #[error("Escopo de capacidade ou nível de risco divergente no consumidor Warden W1 / CapabilityBroker: {reason}")]
    ConsumerScopeMismatch { reason: String },
}

/// Trait de verificação fail-closed do protocolo **P10 `EP-QUORUM`**.
pub trait EpQuorumVerifier: Send + Sync {
    /// Verifica uma `EpQuorumGrant` contra todos os invariantes `R-I04..R-I06` e `R-I22..R-I24`
    /// no instante `now_unix`.
    fn verify_grant(
        &self,
        grant: &EpQuorumGrant,
        now_unix: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError>;
}
