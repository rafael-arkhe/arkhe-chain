use arkhe_core::{work::WorkIntent, Digest32};
use std::fmt;
pub mod activation;
pub mod authenticated;
pub mod authority_snapshot;
pub mod compliance_card;
pub mod license_policy;
pub mod mandate;
pub mod policy_bundle;
pub mod tee_spdx_worker;

/// Código canônico P2 para tentativa de contorno (bypass) de portão fail-closed.
pub const P2_CODE_BYPASS_ATTEMPT_DENIED: &str = "BYPASS_ATTEMPT_DENIED";
/// Código canônico P2 para rejeição na autorização do lado do alvo (target-side auth).
pub const P2_CODE_TARGET_AUTH_REJECTED: &str = "TARGET_AUTH_REJECTED";
/// Código canônico P2 para credencial, mandato, concessão ou estado revogado/expirado no uso.
pub const P2_CODE_REVOKED_AT_USE: &str = "REVOKED_AT_USE";
/// Código canônico P2 para violação de isolamento econômico (`ECON -.-> V4`).
pub const P2_CODE_ECON_ISOLATION_VIOLATION: &str = "ECON_ISOLATION_VIOLATION";
/// Código canônico P2 para falha de persistência ou integridade de ledger de auditoria.
pub const P2_CODE_LEDGER_PERSISTENCE_FAILURE: &str = "LEDGER_PERSISTENCE_FAILURE";

/// Lista completa e ordenada dos 5 códigos canônicos literais de P2.
pub const P2_CANONICAL_ERROR_CODES: [&str; 5] = [
    P2_CODE_BYPASS_ATTEMPT_DENIED,
    P2_CODE_TARGET_AUTH_REJECTED,
    P2_CODE_REVOKED_AT_USE,
    P2_CODE_ECON_ISOLATION_VIOLATION,
    P2_CODE_LEDGER_PERSISTENCE_FAILURE,
];

/// Enum canônico de códigos de erro fail-closed de P2 (`P4-R5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum P2CanonicalErrorCode {
    /// Tentativa de contorno (bypass) de portão ou contenção negada em modo fail-closed.
    BypassAttemptDenied,
    /// Autorização do lado do alvo (target-side auth) rejeitada em modo fail-closed.
    TargetAuthRejected,
    /// Credencial, mandato, concessão ou snapshot revogado/expirado no momento do uso.
    RevokedAtUse,
    /// Violação da fronteira de isolamento econômico (`ECON -.-> V4`, peso de voto deve ser 0).
    EconIsolationViolation,
    /// Falha de persistência durável ou integridade de cadeia no ledger de auditoria.
    LedgerPersistenceFailure,
}

impl P2CanonicalErrorCode {
    /// Retorna a representação literal canônica exigida pelo contrato P2.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BypassAttemptDenied => P2_CODE_BYPASS_ATTEMPT_DENIED,
            Self::TargetAuthRejected => P2_CODE_TARGET_AUTH_REJECTED,
            Self::RevokedAtUse => P2_CODE_REVOKED_AT_USE,
            Self::EconIsolationViolation => P2_CODE_ECON_ISOLATION_VIOLATION,
            Self::LedgerPersistenceFailure => P2_CODE_LEDGER_PERSISTENCE_FAILURE,
        }
    }

    /// Converte um código literal P2 conhecido em `P2CanonicalErrorCode`.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            P2_CODE_BYPASS_ATTEMPT_DENIED => Some(Self::BypassAttemptDenied),
            P2_CODE_TARGET_AUTH_REJECTED => Some(Self::TargetAuthRejected),
            P2_CODE_REVOKED_AT_USE => Some(Self::RevokedAtUse),
            P2_CODE_ECON_ISOLATION_VIOLATION => Some(Self::EconIsolationViolation),
            P2_CODE_LEDGER_PERSISTENCE_FAILURE => Some(Self::LedgerPersistenceFailure),
            _ => None,
        }
    }
}

impl fmt::Display for P2CanonicalErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Contrato de erro de runtime que projeta qualquer falha fail-closed em um código canônico P2.
pub trait P2CanonicalError {
    /// Retorna o código canônico P2 associado ao erro de runtime.
    fn p2_canonical_code(&self) -> P2CanonicalErrorCode;

    /// Retorna a representação literal canônica do código P2.
    fn p2_code_str(&self) -> &'static str {
        self.p2_canonical_code().as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBinding {
    pub policy_id: String,
    pub version: u64,
    pub policy_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow,
    Deny(String),
    Inconclusive(String),
}

#[derive(Debug, Clone)]
pub struct EvidenceKindRequirement {
    pub allowed_modules: Vec<String>,
    pub allowed_operations: Vec<arkhe_core::worker::CognitiveOperation>,
}

pub trait PolicyResolver: Send + Sync {
    /// Host-owned migration profile. Required proofs fail closed when unavailable.
    fn authenticated_context(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<arkhe_verify_core::policy::Context> {
        None
    }
    fn required_formal_predicate(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<arkhe_core::formal_proof::FormalPredicate> {
        None
    }
    /// Trusted, opt-in decidable output predicate. Legacy policies are unchanged.
    fn required_budget_proof(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<arkhe_core::output_proof::BudgetSpec> {
        None
    }
    fn review_routing_required(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> bool {
        false
    }
    fn human_review_modules(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> Vec<String> {
        vec![]
    }
    fn automatic_review_approved(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> bool {
        false
    }
    /// A trusted profile can require typed classification evidence for triage.
    fn required_classification_policy(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<Digest32> {
        None
    }
    /// No default authority for external triage. Governance must opt in.
    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        None
    }
    /// Requisito opcional de atestado de deliberação plural (`P-04`) para
    /// contratos de licenciamento comunitário e tesouraria (`P-06`).
    fn required_plural_deliberation(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<plural_deliberation::PluralDeliberationRequirement> {
        None
    }

    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict;
}

/// Development policy: only explicitly unprotected intents may pass.
/// Protected-transition policy must be supplied by a real governance profile.
pub struct DevPolicyResolver;

impl PolicyResolver for DevPolicyResolver {
    fn resolve(&self, intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        use arkhe_core::work::WorkIntentType::*;
        match intent.intent_type {
            DraftDocument | QueryKnowledgeBase | Simulate => PolicyVerdict::Allow,
            _ => PolicyVerdict::Deny("no protected-transition rule in dev profile".into()),
        }
    }
}

pub mod constitution_graph;
pub mod er_backend;
pub mod event_policy;
pub mod fellegi_sunter;
pub mod invariant_resolver;
pub mod ontology_snapshot;
pub mod plural_deliberation;
pub mod political_economy;
pub mod resolution_binding;

pub use political_economy::{
    EconomicIsolationError, EconomicIsolationGuard, EconomicIsolationVerdict,
    EconomicPayloadOrigin, EconomicProvisioningPayload, FailClosedEconomicIsolationGuard,
    GovernanceTargetSurface, ECON_BILLING_ORIGIN_LOOP, ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
    ECON_ISOLATION_TAG, ECON_ISOLATION_VIOLATION_CODE,
};
