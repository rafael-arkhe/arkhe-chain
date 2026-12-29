//! Avaliador determinístico **P9 Scope Enforcement** (`R-I01..R-I03`, `R-I13..R-I15`,
//! `R-I19..R-I21`, `R-I34..R-I35`) para o `CapabilityBroker` do `arkhe-kernel`.
//!
//! Contratos de interface:
//! - [`ScopePolicy`] (`deny_list`, `allow_list`, `allowed_tiers`, `max_delegation_depth`);
//! - [`ScopeTier`];
//! - [`InverseActionSpec`];
//! - [`DecisionProvenance`] (`capability_version_hash`, `model_hash`, `playbook_version`);
//! - [`SptTxnReceipt`] (RFC 8785 JCS + SHA-256);
//! - Trait [`ScopeEnforcer`] e tipo canônico [`DeterministicScopeEnforcer`];
//! - [`DelegationGrant`], [`ScopeError`] e trait [`RevocationStatusList`] (`R-I34`, `R-I35`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::Mutex;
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

/// Valida que `value` possui exatamente 64 dígitos hexadecimais minúsculos (SHA-256).
#[must_use]
pub fn is_valid_sha256_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn rule_matches(rule: &str, action: &str, scope: &str, combined: &str) -> bool {
    if rule == "*" {
        return true;
    }
    if let Some(prefix) = rule.strip_suffix('*') {
        return action.starts_with(prefix)
            || scope.starts_with(prefix)
            || combined.starts_with(prefix);
    }
    rule == action || rule == scope || rule == combined
}

impl ScopePolicy {
    /// Valida a integridade estrutural da política P9 (fail-closed para regras vazias ou
    /// ausência de `allowed_tiers`).
    pub fn validate(&self) -> Result<(), ScopeDenyReason> {
        if self.allowed_tiers.is_empty() {
            return Err(ScopeDenyReason::InvalidPolicy {
                detail: "allowed_tiers não pode ser vazio".to_string(),
            });
        }
        for rule in &self.deny_list {
            if rule.is_empty() || rule.trim() != rule || rule.chars().any(char::is_control) {
                return Err(ScopeDenyReason::InvalidPolicy {
                    detail: format!("regra inválida em deny_list: '{rule}'"),
                });
            }
        }
        for rule in &self.allow_list {
            if rule.is_empty() || rule.trim() != rule || rule.chars().any(char::is_control) {
                return Err(ScopeDenyReason::InvalidPolicy {
                    detail: format!("regra inválida em allow_list: '{rule}'"),
                });
            }
        }
        Ok(())
    }

    /// Retorna a primeira regra em `deny_list` que bloqueia `(action, scope)`.
    #[must_use]
    pub fn matching_deny_rule(&self, action: &str, scope: &str) -> Option<&str> {
        let combined = format!("{scope}:{action}");
        self.deny_list
            .iter()
            .find(|rule| rule_matches(rule, action, scope, &combined))
            .map(String::as_str)
    }

    /// Verifica se `(action, scope)` é explicitamente permitido pela `allow_list`.
    #[must_use]
    pub fn matches_allow_list(&self, action: &str, scope: &str) -> bool {
        let combined = format!("{scope}:{action}");
        self.allow_list
            .iter()
            .any(|rule| rule_matches(rule, action, scope, &combined))
    }
}

impl InverseActionSpec {
    /// Valida todos os campos obrigatórios de [`InverseActionSpec`] (`R-I13..R-I14`).
    pub fn validate(&self) -> Result<(), ScopeDenyReason> {
        if self.action_id.is_empty()
            || self.action_id.trim() != self.action_id
            || self.action_id.chars().any(char::is_control)
        {
            return Err(ScopeDenyReason::InvalidInverseAction {
                detail: "action_id vazio ou com caracteres inválidos".to_string(),
            });
        }
        if self.target_scope.is_empty()
            || self.target_scope.trim() != self.target_scope
            || self.target_scope.chars().any(char::is_control)
        {
            return Err(ScopeDenyReason::InvalidInverseAction {
                detail: "target_scope vazio ou com caracteres inválidos".to_string(),
            });
        }
        if !is_valid_sha256_lower_hex(&self.parameters_digest) {
            return Err(ScopeDenyReason::InvalidInverseAction {
                detail: "parameters_digest deve ser SHA-256 hexadecimal minúsculo (64 chars)"
                    .to_string(),
            });
        }
        if self.timeout_secs == 0 {
            return Err(ScopeDenyReason::InvalidInverseAction {
                detail: "timeout_secs deve ser maior que zero".to_string(),
            });
        }
        Ok(())
    }

    /// Calcula o digest SHA-256 canônico (RFC 8785 JCS) da especificação de ação inversa.
    pub fn canonical_digest_hex(&self) -> Result<String, ScopeDenyReason> {
        let jcs = serde_jcs::to_vec(self).map_err(|err| ScopeDenyReason::InvalidInverseAction {
            detail: format!("falha na serialização JCS da inverse_action: {err}"),
        })?;
        Ok(sha256_hex(&jcs))
    }
}

impl DecisionProvenance {
    /// Valida `capability_version_hash`, `model_hash` e `playbook_version` (`R-I20`).
    pub fn validate(&self) -> Result<(), ScopeDenyReason> {
        if !is_valid_sha256_lower_hex(&self.capability_version_hash) {
            return Err(ScopeDenyReason::InvalidProvenance {
                field: "capability_version_hash".to_string(),
                detail: "exige SHA-256 hexadecimal minúsculo com 64 caracteres".to_string(),
            });
        }
        if !is_valid_sha256_lower_hex(&self.model_hash) {
            return Err(ScopeDenyReason::InvalidProvenance {
                field: "model_hash".to_string(),
                detail: "exige SHA-256 hexadecimal minúsculo com 64 caracteres".to_string(),
            });
        }
        if self.playbook_version.is_empty()
            || self.playbook_version.trim() != self.playbook_version
            || self.playbook_version.chars().any(char::is_control)
        {
            return Err(ScopeDenyReason::InvalidProvenance {
                field: "playbook_version".to_string(),
                detail: "versão do playbook ausente ou com caracteres inválidos".to_string(),
            });
        }
        Ok(())
    }

    fn empty_for_deny_receipt() -> Self {
        Self {
            capability_version_hash: String::new(),
            model_hash: String::new(),
            playbook_version: String::new(),
        }
    }
}

impl SptTxnReceipt {
    /// Constrói um recibo `SPT-Txn` canônico via RFC 8785 JCS + SHA-256 (`R-I19`).
    pub fn build(payload: SptTxnPayload) -> Result<Self, ScopeDenyReason> {
        let canonical_jcs = serde_jcs::to_string(&payload).map_err(|err| {
            ScopeDenyReason::InvalidSptTxnReceipt {
                detail: format!("falha na canonicalização RFC 8785 JCS: {err}"),
            }
        })?;
        let receipt_sha256 = sha256_hex(canonical_jcs.as_bytes());
        Ok(Self {
            schema_version: payload.schema_version,
            decision: payload.decision,
            reason_code: payload.reason_code,
            principal: payload.principal,
            action: payload.action,
            target_scope: payload.target_scope,
            operation_id: payload.operation_id,
            scope_tier: payload.scope_tier,
            delegation_depth: payload.delegation_depth,
            max_delegation_depth: payload.max_delegation_depth,
            inverse_action_digest: payload.inverse_action_digest,
            provenance: payload.provenance,
            evaluated_at_unix: payload.evaluated_at_unix,
            canonical_jcs,
            receipt_sha256,
        })
    }

    /// Extrai o [`SptTxnPayload`] correspondente aos campos deste recibo.
    #[must_use]
    pub fn payload(&self) -> SptTxnPayload {
        SptTxnPayload {
            schema_version: self.schema_version.clone(),
            decision: self.decision,
            reason_code: self.reason_code.clone(),
            principal: self.principal.clone(),
            action: self.action.clone(),
            target_scope: self.target_scope.clone(),
            operation_id: self.operation_id.clone(),
            scope_tier: self.scope_tier,
            delegation_depth: self.delegation_depth,
            max_delegation_depth: self.max_delegation_depth,
            inverse_action_digest: self.inverse_action_digest.clone(),
            provenance: self.provenance.clone(),
            evaluated_at_unix: self.evaluated_at_unix,
        }
    }

    /// Recomputa o JCS (RFC 8785) e o digest SHA-256 para detectar qualquer adulteração (`R-I19`).
    pub fn verify_integrity(&self) -> Result<(), ScopeDenyReason> {
        if self.schema_version != SPT_TXN_SCHEMA_VERSION {
            return Err(ScopeDenyReason::InvalidSptTxnReceipt {
                detail: format!("schema_version inesperado '{}'", self.schema_version),
            });
        }
        if !is_valid_sha256_lower_hex(&self.receipt_sha256) {
            return Err(ScopeDenyReason::InvalidSptTxnReceipt {
                detail: "receipt_sha256 não é um SHA-256 hex minúsculo válido".to_string(),
            });
        }
        let expected_jcs = serde_jcs::to_string(&self.payload()).map_err(|err| {
            ScopeDenyReason::InvalidSptTxnReceipt {
                detail: format!("falha ao recomputar RFC 8785 JCS: {err}"),
            }
        })?;
        if self.canonical_jcs != expected_jcs {
            return Err(ScopeDenyReason::InvalidSptTxnReceipt {
                detail: "canonical_jcs diverge dos campos do recibo SPT-Txn".to_string(),
            });
        }
        let expected_sha256 = sha256_hex(self.canonical_jcs.as_bytes());
        if self.receipt_sha256 != expected_sha256 {
            return Err(ScopeDenyReason::InvalidSptTxnReceipt {
                detail: "receipt_sha256 diverge do SHA-256 de canonical_jcs".to_string(),
            });
        }
        if self.decision == ScopeDecisionKind::Allow {
            if self.scope_tier.is_none() {
                return Err(ScopeDenyReason::MissingScopeTier);
            }
            self.provenance.validate()?;
        }
        Ok(())
    }
}

fn resolve_scope_tier(request: &ScopeEvaluationRequest) -> Result<ScopeTier, ScopeDenyReason> {
    match (&request.scope_tier, &request.raw_scope_tier) {
        (Some(explicit), Some(raw)) => {
            let parsed = ScopeTier::parse(raw)?;
            if parsed != *explicit {
                return Err(ScopeDenyReason::InvalidScopeTier {
                    raw: format!("{raw} (diverge de {explicit:?})"),
                });
            }
            Ok(parsed)
        }
        (Some(explicit), None) => Ok(*explicit),
        (None, Some(raw)) => ScopeTier::parse(raw),
        (None, None) => Err(ScopeDenyReason::MissingScopeTier),
    }
}

fn evaluate_rules(
    policy: &ScopePolicy,
    request: &ScopeEvaluationRequest,
) -> (
    Result<ScopeTier, ScopeDenyReason>,
    Option<ScopeTier>,
    Option<String>,
) {
    let resolved_tier_result = resolve_scope_tier(request);
    let resolved_tier = resolved_tier_result.as_ref().ok().copied();
    let inverse_digest = request
        .inverse_action
        .as_ref()
        .and_then(|inv| inv.canonical_digest_hex().ok());

    if let Err(err) = policy.validate() {
        return (Err(err), resolved_tier, inverse_digest);
    }

    let tier = match resolved_tier_result {
        Ok(tier) => tier,
        Err(err) => return (Err(err), None, inverse_digest),
    };

    if !policy.allowed_tiers.contains(&tier) {
        return (
            Err(ScopeDenyReason::ScopeTierNotPermitted { tier }),
            Some(tier),
            inverse_digest,
        );
    }

    // R-I21: profundidade máxima de delegação.
    if request.delegation_depth > policy.max_delegation_depth {
        return (
            Err(ScopeDenyReason::DelegationDepthExceeded {
                depth: request.delegation_depth,
                max_depth: policy.max_delegation_depth,
            }),
            Some(tier),
            inverse_digest,
        );
    }

    // R-I01..R-I03: deny_list avaliada ESTRITAMENTE antes de allow_list.
    if let Some(rule) = policy.matching_deny_rule(&request.action, &request.target_scope) {
        return (
            Err(ScopeDenyReason::DeniedByPolicy {
                rule: rule.to_string(),
            }),
            Some(tier),
            inverse_digest,
        );
    }
    if !policy.matches_allow_list(&request.action, &request.target_scope) {
        return (
            Err(ScopeDenyReason::NotInAllowList {
                action: request.action.clone(),
                scope: request.target_scope.clone(),
            }),
            Some(tier),
            inverse_digest,
        );
    }

    // R-I20: proveniência criptográfica obrigatória.
    match &request.provenance {
        None => {
            return (
                Err(ScopeDenyReason::MissingProvenance),
                Some(tier),
                inverse_digest,
            )
        }
        Some(prov) => {
            if let Err(err) = prov.validate() {
                return (Err(err), Some(tier), inverse_digest);
            }
        }
    }

    // R-I13..R-I15: reversibilidade e ação inversa / elevação explícita.
    if request.reversible {
        let Some(inverse_action) = &request.inverse_action else {
            return (
                Err(ScopeDenyReason::MissingInverseAction),
                Some(tier),
                inverse_digest,
            );
        };
        if let Err(err) = inverse_action.validate() {
            return (Err(err), Some(tier), inverse_digest);
        }
    } else if !(request.explicit_elevation && tier.is_elevated()) {
        return (
            Err(ScopeDenyReason::IrreversibleWithoutElevation),
            Some(tier),
            inverse_digest,
        );
    }

    (Ok(tier), Some(tier), inverse_digest)
}

impl ScopeEnforcer for DeterministicScopeEnforcer {
    fn evaluate(
        &self,
        policy: &ScopePolicy,
        request: &ScopeEvaluationRequest,
    ) -> ScopeEvaluationOutcome {
        let (verdict, resolved_tier, inverse_action_digest) = evaluate_rules(policy, request);
        let (decision, deny_reason) = match verdict {
            Ok(_) => (ScopeDecisionKind::Allow, None),
            Err(reason) => (ScopeDecisionKind::Deny, Some(reason)),
        };

        let payload = SptTxnPayload {
            schema_version: SPT_TXN_SCHEMA_VERSION.to_string(),
            decision,
            reason_code: deny_reason.as_ref().map(|r| r.code().to_string()),
            principal: request.principal.clone(),
            action: request.action.clone(),
            target_scope: request.target_scope.clone(),
            operation_id: request.operation_id.clone(),
            scope_tier: resolved_tier,
            delegation_depth: request.delegation_depth,
            max_delegation_depth: policy.max_delegation_depth,
            inverse_action_digest,
            provenance: request
                .provenance
                .clone()
                .unwrap_or_else(DecisionProvenance::empty_for_deny_receipt),
            evaluated_at_unix: request.evaluated_at_unix,
        };

        match SptTxnReceipt::build(payload) {
            Ok(receipt) => ScopeEvaluationOutcome {
                decision,
                deny_reason,
                receipt: Some(receipt),
            },
            Err(err) => ScopeEvaluationOutcome {
                decision: ScopeDecisionKind::Deny,
                deny_reason: Some(err),
                receipt: None,
            },
        }
    }
}

/// Erros tipados *fail-closed* para delegação monotônica de TTL (`R-I34`) e
/// verificação de `status-list` de revogação no consumo/dispatch (`R-I35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeError {
    #[error(
        "FAIL_CLOSED: R-I34: TTL não-monotônico na delegação do grant '{grant_id}' (child_expires_at={child_expires_at} > parent_expires_at={parent_expires_at})"
    )]
    NonMonotonicDelegationTtl {
        grant_id: String,
        child_expires_at: u64,
        parent_expires_at: u64,
    },
    #[error(
        "FAIL_CLOSED: R-I34: grant de delegação '{grant_id}' expirado (expires_at={expires_at}, now={now_secs})"
    )]
    ExpiredDelegationGrant {
        grant_id: String,
        expires_at: u64,
        now_secs: u64,
    },
    #[error("FAIL_CLOSED: R-I34: grant de delegação inválido: {detail}")]
    InvalidDelegationGrant { detail: String },
    #[error(
        "FAIL_CLOSED: R-I35: grant '{grant_id}' revogado na status-list no ponto de consumo/dispatch"
    )]
    GrantRevoked { grant_id: String },
    #[error("FAIL_CLOSED: R-I35: status-list de revogação indisponível ({reason})")]
    StatusListUnavailable { reason: String },
    #[error(
        "FAIL_CLOSED: R-I35: status-list de revogação desatualizada/stale (updated_at={updated_at}, now={now_secs}, max_age_secs={max_age_secs})"
    )]
    StatusListStale {
        updated_at: u64,
        now_secs: u64,
        max_age_secs: u64,
    },
    #[error("FAIL_CLOSED: falha na execução do dispatch após validação de escopo ({reason})")]
    DispatchExecutionFailed { reason: String },
    #[error("FAIL_CLOSED: componente P9 ainda não implementado ({component})")]
    NotImplemented { component: String },
}

/// Grant de delegação com enforçamento de TTL monotônico (`R-I34`):
/// todo grant filho DEVE satisfazer `expires_at <= parent_expires_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrant {
    /// Identificador único do grant de delegação.
    pub grant_id: String,
    /// Expiração Unix (em segundos) do grant pai, quando este grant foi delegado.
    pub parent_expires_at: Option<u64>,
    /// Expiração Unix (em segundos) deste grant (`child.expires_at <= parent.expires_at`).
    pub expires_at: u64,
}

impl DelegationGrant {
    /// Constrói e valida um [`DelegationGrant`] sob a invariante de TTL monotônico (`R-I34`).
    pub fn new(
        grant_id: impl Into<String>,
        expires_at: u64,
        parent_expires_at: Option<u64>,
    ) -> Result<Self, ScopeError> {
        let grant = Self {
            grant_id: grant_id.into(),
            parent_expires_at,
            expires_at,
        };
        grant.validate_ttl()?;
        Ok(grant)
    }

    /// Deriva um grant filho a partir deste grant pai, rejeitando com
    /// [`ScopeError::NonMonotonicDelegationTtl`] quando `child_expires_at > self.expires_at` (`R-I34`).
    pub fn delegate(
        &self,
        child_grant_id: impl Into<String>,
        child_expires_at: u64,
    ) -> Result<Self, ScopeError> {
        self.validate_ttl()?;
        Self::new(child_grant_id, child_expires_at, Some(self.expires_at))
    }

    /// Valida a invariante de TTL monotônico (`R-I34`) deste grant.
    pub fn validate_ttl(&self) -> Result<(), ScopeError> {
        if self.grant_id.is_empty()
            || self.grant_id.trim() != self.grant_id
            || self.grant_id.chars().any(char::is_control)
        {
            return Err(ScopeError::InvalidDelegationGrant {
                detail: "grant_id vazio ou com caracteres inválidos".to_string(),
            });
        }
        if self.expires_at == 0 {
            return Err(ScopeError::InvalidDelegationGrant {
                detail: "expires_at deve ser maior que zero".to_string(),
            });
        }
        if let Some(parent_expires_at) = self.parent_expires_at {
            if self.expires_at > parent_expires_at {
                return Err(ScopeError::NonMonotonicDelegationTtl {
                    grant_id: self.grant_id.clone(),
                    child_expires_at: self.expires_at,
                    parent_expires_at,
                });
            }
        }
        Ok(())
    }

    /// Valida a invariante de TTL monotônico e expiração no instante `now_secs` (`R-I34`).
    pub fn validate_at(&self, now_secs: u64) -> Result<(), ScopeError> {
        self.validate_ttl()?;
        if now_secs > self.expires_at {
            return Err(ScopeError::ExpiredDelegationGrant {
                grant_id: self.grant_id.clone(),
                expires_at: self.expires_at,
                now_secs,
            });
        }
        Ok(())
    }
}

/// Contrato *fail-closed* para consulta de revogação (`status-list`) no ponto exato de
/// consumo/dispatch (`R-I35`).
///
/// Implementações DEVEM retornar `Err(ScopeError::StatusListUnavailable { .. })` ou
/// `Err(ScopeError::StatusListStale { .. })` quando a fonte de revogação estiver
/// indisponível ou desatualizada.
pub trait RevocationStatusList: Send + Sync {
    fn is_revoked(&self, grant_id: &str, now_secs: u64) -> Result<bool, ScopeError>;
}

#[derive(Debug)]
struct RevocationStatusListInner {
    revoked_grants: BTreeSet<String>,
    updated_at: u64,
    max_staleness_secs: u64,
    unavailable_reason: Option<String>,
}

/// Implementação canônica em memória de [`RevocationStatusList`] com semântica *fail-closed*
/// para indisponibilidade, *staleness* e envenenamento de lock (`R-I35`).
#[derive(Debug)]
pub struct InMemoryRevocationStatusList {
    inner: Mutex<RevocationStatusListInner>,
}

impl InMemoryRevocationStatusList {
    /// Cria uma `status-list` vazia, fresca em `updated_at` e com janela máxima `max_staleness_secs`.
    #[must_use]
    pub fn new(updated_at: u64, max_staleness_secs: u64) -> Self {
        Self {
            inner: Mutex::new(RevocationStatusListInner {
                revoked_grants: BTreeSet::new(),
                updated_at,
                max_staleness_secs,
                unavailable_reason: None,
            }),
        }
    }

    /// Registra a revogação de `grant_id` e atualiza o carimbo de frescor `updated_at`.
    pub fn revoke(&self, grant_id: impl Into<String>, updated_at: u64) -> Result<(), ScopeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeError::StatusListUnavailable {
                reason: "lock interno da status-list envenenado".to_string(),
            })?;
        guard.revoked_grants.insert(grant_id.into());
        guard.updated_at = guard.updated_at.max(updated_at);
        Ok(())
    }

    /// Atualiza o timestamp de frescor da `status-list`.
    pub fn refresh(&self, updated_at: u64) -> Result<(), ScopeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeError::StatusListUnavailable {
                reason: "lock interno da status-list envenenado".to_string(),
            })?;
        guard.updated_at = guard.updated_at.max(updated_at);
        guard.unavailable_reason = None;
        Ok(())
    }

    /// Marca a `status-list` como indisponível (fail-closed) com motivo explícito.
    pub fn set_unavailable(&self, reason: impl Into<String>) -> Result<(), ScopeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ScopeError::StatusListUnavailable {
                reason: "lock interno da status-list envenenado".to_string(),
            })?;
        guard.unavailable_reason = Some(reason.into());
        Ok(())
    }
}

impl RevocationStatusList for InMemoryRevocationStatusList {
    fn is_revoked(&self, grant_id: &str, now_secs: u64) -> Result<bool, ScopeError> {
        if grant_id.is_empty()
            || grant_id.trim() != grant_id
            || grant_id.chars().any(char::is_control)
        {
            return Err(ScopeError::InvalidDelegationGrant {
                detail: "grant_id vazio ou com caracteres inválidos".to_string(),
            });
        }
        let guard = self
            .inner
            .lock()
            .map_err(|_| ScopeError::StatusListUnavailable {
                reason: "lock interno da status-list envenenado".to_string(),
            })?;
        if let Some(reason) = &guard.unavailable_reason {
            return Err(ScopeError::StatusListUnavailable {
                reason: reason.clone(),
            });
        }
        if guard.max_staleness_secs == 0
            || now_secs.saturating_sub(guard.updated_at) > guard.max_staleness_secs
        {
            return Err(ScopeError::StatusListStale {
                updated_at: guard.updated_at,
                now_secs,
                max_age_secs: guard.max_staleness_secs,
            });
        }
        Ok(guard.revoked_grants.contains(grant_id))
    }
}

/// Resultado validado no consumidor (`CapabilityBroker`) após verificação de integridade
/// do recibo `SPT-Txn` (`R-I19`) e do teto de delegação (`R-I21`).
pub(crate) enum ConsumerScopeVerdict {
    Allow(SptTxnReceipt),
    Deny {
        reason: ScopeDenyReason,
        receipt: Option<SptTxnReceipt>,
    },
}

/// Valida o resultado de um [`ScopeEnforcer`] no consumidor (`CapabilityBroker`),
/// exigindo recibo `SPT-Txn` íntegro em **ambas** decisões (`ALLOW` e `DENY`, `R-I19`),
/// vínculo com a requisição avaliada e teto de delegação (`R-I21`).
pub(crate) fn verify_consumer_scope_outcome(
    policy: &ScopePolicy,
    request: &ScopeEvaluationRequest,
    outcome: ScopeEvaluationOutcome,
) -> ConsumerScopeVerdict {
    // R-I19: ausência de recibo SPT-Txn (inclusive em DENY) falha o consumidor fechado.
    let Some(receipt) = outcome.receipt else {
        return ConsumerScopeVerdict::Deny {
            reason: ScopeDenyReason::MissingSptTxnReceipt,
            receipt: None,
        };
    };

    if let Err(reason) = receipt.verify_integrity() {
        return ConsumerScopeVerdict::Deny {
            reason,
            receipt: None,
        };
    }

    if receipt.decision != outcome.decision
        || receipt.operation_id != request.operation_id
        || receipt.principal != request.principal
        || receipt.action != request.action
        || receipt.target_scope != request.target_scope
    {
        return ConsumerScopeVerdict::Deny {
            reason: ScopeDenyReason::InvalidSptTxnReceipt {
                detail: "recibo SPT-Txn não corresponde à requisição avaliada".to_string(),
            },
            receipt: None,
        };
    }

    // R-I21: defesa em profundidade diretamente no consumidor/broker.
    if request.delegation_depth > policy.max_delegation_depth {
        return ConsumerScopeVerdict::Deny {
            reason: ScopeDenyReason::DelegationDepthExceeded {
                depth: request.delegation_depth,
                max_depth: policy.max_delegation_depth,
            },
            receipt: Some(receipt),
        };
    }

    match outcome.decision {
        ScopeDecisionKind::Allow => {
            if let Err(reason) = receipt.provenance.validate() {
                return ConsumerScopeVerdict::Deny {
                    reason,
                    receipt: Some(receipt),
                };
            }
            ConsumerScopeVerdict::Allow(receipt)
        }
        ScopeDecisionKind::Deny => {
            let reason =
                outcome
                    .deny_reason
                    .unwrap_or_else(|| ScopeDenyReason::InvalidSptTxnReceipt {
                        detail: "decisão DENY sem motivo explícito".to_string(),
                    });
            ConsumerScopeVerdict::Deny {
                reason,
                receipt: Some(receipt),
            }
        }
    }
}
