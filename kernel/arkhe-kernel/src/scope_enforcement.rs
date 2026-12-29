//! Avaliador determinístico **P9 Scope Enforcement** (`R-I01..R-I03`, `R-I13..R-I15`,
//! `R-I19..R-I21`) para o `CapabilityBroker` do `arkhe-kernel`.
//!
//! Contratos de interface (Commit 1):
//! - [`ScopePolicy`] (`deny_list`, `allow_list`, `allowed_tiers`, `max_delegation_depth`);
//! - [`ScopeTier`];
//! - [`InverseActionSpec`];
//! - [`DecisionProvenance`] (`capability_version_hash`, `model_hash`, `playbook_version`);
//! - [`SptTxnReceipt`] (RFC 8785 JCS + SHA-256);
//! - Trait [`ScopeEnforcer`] e tipo canônico [`DeterministicScopeEnforcer`].

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão canônica do schema de recibo `SPT-Txn` (`R-I19`).
pub const SPT_TXN_SCHEMA_VERSION: &str = "SPT-Txn/v1";

/// Nível explícito de escopo/privilégio exigido para avaliação P9 (`R-I01..R-I03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeTier {
    /// Leitura pura, sem mutação de estado externo.
    ReadOnly,
    /// Operação operacional padrão reversível.
    Standard,
    /// Operação elevada (ex.: ações irreversíveis com elevação explícita).
    Elevated,
    /// Operação crítica de mais alto privilégio com elevação explícita.
    Critical,
}

impl ScopeTier {
    /// Representação textual canônica em `snake_case`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Standard => "standard",
            Self::Elevated => "elevated",
            Self::Critical => "critical",
        }
    }

    /// Indica se o nível corresponde a privilégio elevado (`Elevated` ou `Critical`).
    #[must_use]
    pub const fn is_elevated(self) -> bool {
        matches!(self, Self::Elevated | Self::Critical)
    }

    /// Converte texto explícito de `scope_tier` em [`ScopeTier`], falhando fechado
    /// para entradas vazias, com espaços ou desconhecidas (`R-I01..R-I03`).
    pub fn parse(raw: &str) -> Result<Self, ScopeDenyReason> {
        match raw {
            "read_only" => Ok(Self::ReadOnly),
            "standard" => Ok(Self::Standard),
            "elevated" => Ok(Self::Elevated),
            "critical" => Ok(Self::Critical),
            other => Err(ScopeDenyReason::InvalidScopeTier {
                raw: other.to_string(),
            }),
        }
    }
}

/// Política declarativa de escopo P9 (`R-I01..R-I03`, `R-I21`).
///
/// `deny_list` é avaliada estritamente antes de `allow_list` e nunca pode ser
/// sobreposta por regras em `allow_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopePolicy {
    /// Regras explícitas de negação (avaliadas estritamente antes de `allow_list`).
    pub deny_list: Vec<String>,
    /// Regras explícitas de permissão (default-deny para qualquer ação/escopo ausente).
    pub allow_list: Vec<String>,
    /// Conjunto explícito de [`ScopeTier`] admitidos por esta política.
    pub allowed_tiers: Vec<ScopeTier>,
    /// Profundidade máxima permitida para cadeias de delegação (`R-I21`).
    pub max_delegation_depth: u32,
}

/// Especificação obrigatória de ação inversa/compensatória para operações reversíveis
/// (`R-I13..R-I15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InverseActionSpec {
    /// Identificador canônico da ação compensatória/inversa.
    pub action_id: String,
    /// Escopo alvo onde a compensação será executada.
    pub target_scope: String,
    /// Digest SHA-256 hexadecimal minúsculo (64 chars) dos parâmetros da ação inversa.
    pub parameters_digest: String,
    /// Janela máxima (em segundos, `> 0`) para execução da ação compensatória.
    pub timeout_secs: u64,
}

/// Metadados obrigatórios de proveniência criptográfica da decisão (`R-I20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionProvenance {
    /// Hash SHA-256 hexadecimal minúsculo (64 chars) da versão da capacidade.
    pub capability_version_hash: String,
    /// Hash SHA-256 hexadecimal minúsculo (64 chars) do modelo avaliador/emissor.
    pub model_hash: String,
    /// Versão explícita do playbook operacional (não vazia e sem caracteres de controle).
    pub playbook_version: String,
}

/// Veredicto determinístico emitido pelo [`ScopeEnforcer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeDecisionKind {
    Allow,
    Deny,
}

/// Motivo estruturado e fail-closed para rejeição P9 (`R-I01..R-I21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeDenyReason {
    #[error("FAIL_CLOSED: R-I03: scope_tier explícito ausente")]
    MissingScopeTier,
    #[error("FAIL_CLOSED: R-I03: scope_tier inválido '{raw}'")]
    InvalidScopeTier { raw: String },
    #[error("FAIL_CLOSED: R-I03: scope_tier '{tier:?}' não permitido pela política")]
    ScopeTierNotPermitted { tier: ScopeTier },
    #[error("FAIL_CLOSED: R-I01: bloqueado por deny_list (regra '{rule}')")]
    DeniedByPolicy { rule: String },
    #[error("FAIL_CLOSED: R-I02: ação '{action}' no escopo '{scope}' ausente na allow_list")]
    NotInAllowList { action: String, scope: String },
    #[error("FAIL_CLOSED: R-I01: política de escopo inválida: {detail}")]
    InvalidPolicy { detail: String },
    #[error("FAIL_CLOSED: R-I13: ação reversível exige inverse_action válida")]
    MissingInverseAction,
    #[error("FAIL_CLOSED: R-I14: inverse_action inválida: {detail}")]
    InvalidInverseAction { detail: String },
    #[error(
        "FAIL_CLOSED: R-I15: ação irreversível bloqueada sem elevação explícita e tier elevado"
    )]
    IrreversibleWithoutElevation,
    #[error("FAIL_CLOSED: R-I20: proveniência obrigatória (DecisionProvenance) ausente")]
    MissingProvenance,
    #[error("FAIL_CLOSED: R-I20: proveniência inválida no campo '{field}': {detail}")]
    InvalidProvenance { field: String, detail: String },
    #[error(
        "FAIL_CLOSED: R-I21: profundidade de delegação {depth} excede max_delegation_depth {max_depth}"
    )]
    DelegationDepthExceeded { depth: u32, max_depth: u32 },
    #[error("FAIL_CLOSED: R-I19: recibo SPT-Txn obrigatório ausente na decisão")]
    MissingSptTxnReceipt,
    #[error("FAIL_CLOSED: R-I19: recibo SPT-Txn inválido ou adulterado: {detail}")]
    InvalidSptTxnReceipt { detail: String },
}

impl ScopeDenyReason {
    /// Código normativo conciso para registro em [`SptTxnReceipt::reason_code`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingScopeTier => "R-I03:MISSING_SCOPE_TIER",
            Self::InvalidScopeTier { .. } => "R-I03:INVALID_SCOPE_TIER",
            Self::ScopeTierNotPermitted { .. } => "R-I03:SCOPE_TIER_NOT_PERMITTED",
            Self::DeniedByPolicy { .. } => "R-I01:DENIED_BY_POLICY",
            Self::NotInAllowList { .. } => "R-I02:NOT_IN_ALLOW_LIST",
            Self::InvalidPolicy { .. } => "R-I01:INVALID_POLICY",
            Self::MissingInverseAction => "R-I13:MISSING_INVERSE_ACTION",
            Self::InvalidInverseAction { .. } => "R-I14:INVALID_INVERSE_ACTION",
            Self::IrreversibleWithoutElevation => "R-I15:IRREVERSIBLE_WITHOUT_ELEVATION",
            Self::MissingProvenance => "R-I20:MISSING_PROVENANCE",
            Self::InvalidProvenance { .. } => "R-I20:INVALID_PROVENANCE",
            Self::DelegationDepthExceeded { .. } => "R-I21:DELEGATION_DEPTH_EXCEEDED",
            Self::MissingSptTxnReceipt => "R-I19:MISSING_SPT_TXN_RECEIPT",
            Self::InvalidSptTxnReceipt { .. } => "R-I19:INVALID_SPT_TXN_RECEIPT",
        }
    }
}

/// Payload canônico serializado via RFC 8785 JCS para derivar `receipt_sha256` (`R-I19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SptTxnPayload {
    pub schema_version: String,
    pub decision: ScopeDecisionKind,
    pub reason_code: Option<String>,
    pub principal: String,
    pub action: String,
    pub target_scope: String,
    pub operation_id: String,
    pub scope_tier: Option<ScopeTier>,
    pub delegation_depth: u32,
    pub max_delegation_depth: u32,
    pub inverse_action_digest: Option<String>,
    pub provenance: DecisionProvenance,
    pub evaluated_at_unix: i64,
}

/// Recibo canônico `SPT-Txn` emitido em toda decisão (`ALLOW` e `DENY`, `R-I19`),
/// vinculado ao JSON canônico RFC 8785 (JCS) e seu digest SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SptTxnReceipt {
    pub schema_version: String,
    pub decision: ScopeDecisionKind,
    pub reason_code: Option<String>,
    pub principal: String,
    pub action: String,
    pub target_scope: String,
    pub operation_id: String,
    pub scope_tier: Option<ScopeTier>,
    pub delegation_depth: u32,
    pub max_delegation_depth: u32,
    pub inverse_action_digest: Option<String>,
    pub provenance: DecisionProvenance,
    pub evaluated_at_unix: i64,
    /// Representação JSON canônica RFC 8785 (JCS) do [`SptTxnPayload`].
    pub canonical_jcs: String,
    /// Digest SHA-256 hexadecimal minúsculo (64 chars) sobre `canonical_jcs.as_bytes()`.
    pub receipt_sha256: String,
}

/// Requisição completa submetida ao [`ScopeEnforcer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeEvaluationRequest {
    pub principal: String,
    pub action: String,
    pub target_scope: String,
    pub operation_id: String,
    pub scope_tier: Option<ScopeTier>,
    pub raw_scope_tier: Option<String>,
    pub reversible: bool,
    pub inverse_action: Option<InverseActionSpec>,
    pub explicit_elevation: bool,
    pub provenance: Option<DecisionProvenance>,
    pub delegation_depth: u32,
    pub evaluated_at_unix: i64,
}

/// Contexto P9 anexado a um despacho no `CapabilityBroker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeDispatchContext {
    pub scope_tier: Option<ScopeTier>,
    pub raw_scope_tier: Option<String>,
    pub reversible: bool,
    pub inverse_action: Option<InverseActionSpec>,
    pub explicit_elevation: bool,
    pub provenance: Option<DecisionProvenance>,
    pub delegation_depth: u32,
    pub evaluated_at_unix: i64,
}

/// Resultado de avaliação retornado por [`ScopeEnforcer::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeEvaluationOutcome {
    pub decision: ScopeDecisionKind,
    pub deny_reason: Option<ScopeDenyReason>,
    /// Recibo `SPT-Txn` obrigatório em `ALLOW` e `DENY` (`R-I19`).
    /// Consumidores devem falhar fechado se `None` ou inválido.
    pub receipt: Option<SptTxnReceipt>,
}

/// Contrato de avaliador determinístico P9 Scope Enforcement.
pub trait ScopeEnforcer: Send + Sync {
    /// Avalia deterministicamente `request` contra `policy`, emitindo veredicto
    /// e recibo `SPT-Txn` canônico em `ALLOW` e `DENY`.
    fn evaluate(
        &self,
        policy: &ScopePolicy,
        request: &ScopeEvaluationRequest,
    ) -> ScopeEvaluationOutcome;
}

/// Implementação canônica e determinística de [`ScopeEnforcer`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicScopeEnforcer;
