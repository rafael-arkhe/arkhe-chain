//! Contrato canônico do `GovernanceAuthoritySnapshot` da Camada 0 (SSOT Rust ↔ Python).
//!
//! Define a interface imutável de autoridade emitida a partir de `Constitution` + `Mandate` +
//! `SignedPolicyBundle` e do estado do `GlobalKillSwitch` via [`KillSwitchStateProvider`].

use arkhe_core::workload_identity::{SessionIdentityBinding, WorkloadIdentityError};
use serde::{Deserialize, Serialize};

use crate::mandate::{Ceilings, MandateError};
use crate::policy_bundle::PolicyBundleError;

/// Schema canônico do snapshot de autoridade da Camada 0.
pub const GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA: &str = "arkhe.governance.authority_snapshot/1";

/// Domínio criptográfico canônico usado na assinatura Ed25519 do [`GovernanceAuthoritySnapshot`].
pub const GOVERNANCE_AUTHORITY_SNAPSHOT_DOMAIN: &[u8] = b"AKG:GOVERNANCE:AUTHORITY-SNAPSHOT:v1\0";

/// Domínio criptográfico para derivação do `policy_digest` canônico do snapshot.
pub const GOVERNANCE_AUTHORITY_POLICY_DIGEST_DOMAIN: &[u8] =
    b"AKG:GOVERNANCE:AUTHORITY-POLICY-DIGEST:v1\0";

/// Estado observado do `GlobalKillSwitch` utilizado na emissão/verificação de autoridade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchStatus {
    /// Indica se o kill switch global está engajado (`true` = bloqueio imediato fail-closed).
    pub engaged: bool,
    /// Época monotônica persistida do kill switch global.
    pub epoch: u64,
}

/// Contrato de leitura do estado do `GlobalKillSwitch` (fail-closed quando indisponível).
pub trait KillSwitchStateProvider: Send + Sync {
    /// Consulta o estado atual e a época persistida do kill switch global.
    fn kill_switch_status(&self) -> Result<KillSwitchStatus, String>;
}

/// Erros determinísticos fail-closed na emissão e verificação de [`GovernanceAuthoritySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthoritySnapshotError {
    /// Falha na autenticação do `SignedPolicyBundle` constitucional.
    ConstitutionBundle(PolicyBundleError),
    /// Falha na autenticação do `SignedPolicyBundle` do mandato.
    MandateBundle(PolicyBundleError),
    /// Falha ao interpretar o payload da `Constitution`.
    ConstitutionSchema(String),
    /// Falha ao interpretar o payload do `Mandate`.
    MandateSchema(String),
    /// Violação de contenção entre `Mandate` e `Constitution` (ex.: alargamento de escopo/teto).
    MandateContainment(MandateError),
    /// Estado do `GlobalKillSwitch` indisponível ou corrompido (fail-closed).
    KillSwitchUnavailable(String),
    /// `GlobalKillSwitch` engajado na época informada.
    KillSwitchEngaged { epoch: u64 },
    /// Vínculo de identidade de workload/sessão inválido ou divergente.
    InvalidWorkloadIdentity(WorkloadIdentityError),
    /// Schema do snapshot incompatível com [`GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA`].
    SchemaMismatch {
        expected: &'static str,
        found: String,
    },
    /// `policy_digest` divergente do valor recomputado deterministicamente.
    PolicyDigestMismatch { expected: String, found: String },
    /// Janela temporal malformada (`issued_at >= expires_at`).
    MalformedWindow,
    /// Snapshot ainda não válido (`now < issued_at`).
    NotYetValid,
    /// Snapshot expirado (`now >= expires_at`).
    Expired,
    /// Política exige trust store não vazio.
    TrustStoreRequired,
    /// Chave de desenvolvimento proibida em produção.
    DevKeyForbiddenInProduction,
    /// Snapshot sem assinatura Ed25519 sob postura `SignaturePolicy::Required`.
    UnsignedSnapshot,
    /// `key_id` não encontrado no `TrustStore`.
    UnknownSignerKey(String),
    /// Assinatura Ed25519 inválida ou malformada.
    InvalidSignature,
}

/// Snapshot canônico e assinado da autoridade raiz da Camada 0 (SSOT Rust ↔ Python).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceAuthoritySnapshot {
    pub schema: String,
    pub policy_id: String,
    pub version: u64,
    /// Digest canônico `blake3:<64hex>` da política efetiva derivada de Constitution + Mandate.
    pub policy_digest: String,
    /// Digest canônico `blake3:<64hex>` do payload da `Constitution`.
    pub constitution_digest: String,
    /// Digest canônico `blake3:<64hex>` do payload do `Mandate`.
    pub mandate_digest: String,
    /// Efeitos efetivamente permitidos (sempre subconjunto da `Constitution` e disjunto de `reserved_decisions`).
    pub allowed_effects: Vec<String>,
    /// Decisões reservadas ao fundador que nunca podem ser delegadas.
    pub reserved_decisions: Vec<String>,
    /// Tetos financeiros efetivos (nunca superiores aos da `Constitution`).
    pub ceilings: Ceilings,
    /// Época monotônica persistida do `GlobalKillSwitch` no instante da emissão.
    pub kill_switch_epoch: u64,
    /// Estado do `GlobalKillSwitch` no instante da emissão.
    pub kill_switch_engaged: bool,
    pub issuer: String,
    pub key_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    /// Vínculo imutável opcional de identidade da sessão/workload (`agent_id`, `run_id`, `model_version`, `workload_commit_digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_identity: Option<SessionIdentityBinding>,
    /// Assinatura Ed25519 em hexadecimal minúsculo (128 caracteres) sobre os bytes canônicos do snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}
