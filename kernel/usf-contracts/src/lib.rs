#![forbid(unsafe_code)]
#![deny(unused_must_use)]
//! Contratos normativos **F1** da **Universal Systems Foundry (USF v0.1)**.
//!
//! Este crate define as estruturas fortemente tipadas de contrato com
//! `#[serde(deny_unknown_fields)]`, o perfil de canonicalização determinística
//! `USF-CANON-1` (RFC 8785 + validação estrita de entrada), o modelo de identidade
//! (`ADR-XCF-001`), as máquinas de estado de ciclo de vida e observação (`ADR-XCF-002`,
//! `ADR-XCF-005`) e o validador de grafo canônico de dependências (`ADR-XCF-009`).

pub mod canon;
pub mod contracts;
pub mod dependency;
pub mod error;
pub mod identity;
pub mod lifecycle;

pub use canon::{
    canonical_jcs_bytes, canonical_jcs_string, from_strict_json, parse_strict_json_value,
    sha256_bytes_hex, sha256_jcs_hex, validate_canon_value, validate_nfc, validate_sha256_hex,
    JSON_SAFE_INT_MAX, JSON_SAFE_INT_MIN, JSON_SAFE_UINT_MAX,
};
pub use contracts::{
    ArtifactDescriptor, ComponentDeclaration, DeclarationKind, DigestAlgorithm, EvidenceRecord,
    EvidenceResult, EvidenceSubject, EvidenceType, PolicyDecision, PolicyDecisionOutcome,
    ResourceScope, USF_SCHEMA_VERSION_V1,
};
pub use dependency::{
    validate_dependency_graph, DependencyEdge, DependencyFailureBehavior, DependencyType,
};
pub use error::UsfContractError;
pub use identity::{
    is_canonical_lab_id, validate_component_id_syntax, validate_trust_domain, PrincipalId,
    PrincipalRole, PrincipalType, CANONICAL_LAB_IDS,
};
pub use lifecycle::{
    ComponentLifecycleState, ExecutionLifecycleState, ExecutionObservationState,
    MutationOperationState,
};
