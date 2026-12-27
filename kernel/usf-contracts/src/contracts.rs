//! Contratos normativos centrais F1 da Universal Systems Foundry (`FX-001`..`FX-004`).
//!
//! Todas as estruturas utilizam `#[serde(deny_unknown_fields)]` em modo fail-closed e
//! suportam canonicalização determinística `USF-CANON-1` (RFC 8785 + SHA-256).

use crate::canon::{
    canonical_jcs_bytes, canonical_jcs_string, from_strict_json, sha256_jcs_hex, validate_nfc,
    validate_sha256_hex, JSON_SAFE_UINT_MAX,
};
use crate::dependency::DependencyEdge;
use crate::error::UsfContractError;
use crate::identity::{
    validate_component_id_syntax, validate_trust_domain, PrincipalId, PrincipalType,
};
use crate::lifecycle::ExecutionObservationState;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Versão normativa atual do esquema F1 (`schema_version`).
pub const USF_SCHEMA_VERSION_V1: &str = "1";

/// Discriminador semântico de declaração de componente (`FX-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeclarationKind {
    ComponentDeclaration,
}

/// Algoritmo de digest suportado pelo contrato F1 (`FX-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DigestAlgorithm {
    #[serde(rename = "SHA-256")]
    Sha256,
}

/// Decisões autorizativas permitidas no UCC-P (`UCC §3.3` e `FX-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyDecisionOutcome {
    Allow,
    Deny,
    ConditionalAllow,
}

/// Resultados tipados de evidência no UCC-E (`UCC §4.3` e `FX-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceResult {
    Pass,
    Fail,
    Inconclusive,
    NotRun,
    Blocked,
    Invalid,
    Expired,
    Revoked,
}

/// Tipos de evidência previstos em `UCC §4.4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceType {
    BuildEvidence,
    TestEvidence,
    StaticAnalysisEvidence,
    DynamicAnalysisEvidence,
    SecurityEvidence,
    PerformanceEvidence,
    ReproducibilityEvidence,
    ProvenanceEvidence,
    ConformanceEvidence,
    IndependentVerificationEvidence,
}

/// Contrato F1 `ComponentDeclaration` (`UCC-D` / `FX-001`).
///
/// Declara identidade, versão e domínio de confiança do componente.
/// Por regra semântica (`XCI-02`), uma declaração nunca concede autorização nem prova verificação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentDeclaration {
    pub schema_version: String,
    pub kind: DeclarationKind,
    pub component_id: String,
    pub component_version: String,
    pub trust_domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer_principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities_declared: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<DependencyEdge>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl ComponentDeclaration {
    /// Desserializa e valida fail-closed a partir de JSON estrito `USF-CANON-1`.
    pub fn from_strict_json(raw: &str) -> Result<Self, UsfContractError> {
        let parsed: Self = from_strict_json(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Valida as invariantes semânticas e de entrada `USF-CANON-1` da declaração.
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_schema_version(&self.schema_version)?;
        validate_component_id_syntax(&self.component_id)?;
        validate_non_empty_nfc(&self.component_version, "component_version")?;
        validate_trust_domain(&self.trust_domain)?;

        if let Some(ref id) = self.declaration_id {
            validate_non_empty_nfc(id, "declaration_id")?;
        }
        if let Some(ref desc) = self.description {
            validate_non_empty_nfc(desc, "description")?;
        }
        if let Some(ref maintainer) = self.maintainer_principal {
            PrincipalId::parse(maintainer)?;
        }
        if let Some(ref caps) = self.capabilities_declared {
            validate_capabilities(caps, false)?;
        }
        if let Some(ref deps) = self.dependencies {
            for dep in deps {
                dep.validate()?;
            }
        }
        if let Some(ref ts) = self.created_at {
            validate_non_empty_nfc(ts, "created_at")?;
        }
        Ok(())
    }

    /// Produz os bytes UTF-8 canônicos sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, UsfContractError> {
        self.validate()?;
        canonical_jcs_bytes(self)
    }

    /// Produz a string UTF-8 canônica sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_json(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        canonical_jcs_string(self)
    }

    /// Calcula o digest SHA-256 (64 hex minúsculos) sobre a projeção canônica `USF-CANON-1`.
    pub fn digest_sha256(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        sha256_jcs_hex(self)
    }
}

/// Contrato F1 `ArtifactDescriptor` (`AC` / `FX-002`).
///
/// Descreve um artefato imutável identificado por hash e seu tamanho em bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDescriptor {
    pub schema_version: String,
    pub artifact_id: String,
    pub component_id: String,
    pub digest_algorithm: DigestAlgorithm,
    pub media_type: String,
    pub size_bytes: u64,
}

impl ArtifactDescriptor {
    /// Desserializa e valida fail-closed a partir de JSON estrito `USF-CANON-1`.
    pub fn from_strict_json(raw: &str) -> Result<Self, UsfContractError> {
        let parsed: Self = from_strict_json(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Valida as invariantes semânticas e numéricas do descritor de artefato.
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_schema_version(&self.schema_version)?;
        validate_artifact_id(&self.artifact_id)?;
        validate_component_id_syntax(&self.component_id)?;
        validate_non_empty_nfc(&self.media_type, "media_type")?;

        if self.size_bytes > JSON_SAFE_UINT_MAX {
            return Err(UsfContractError::UnsafeInteger {
                path: "$.size_bytes".to_string(),
                value: self.size_bytes.to_string(),
            });
        }
        Ok(())
    }

    /// Produz os bytes UTF-8 canônicos sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, UsfContractError> {
        self.validate()?;
        canonical_jcs_bytes(self)
    }

    /// Produz a string UTF-8 canônica sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_json(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        canonical_jcs_string(self)
    }

    /// Calcula o digest SHA-256 (64 hex minúsculos) sobre a projeção canônica `USF-CANON-1`.
    pub fn digest_sha256(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        sha256_jcs_hex(self)
    }
}

/// Escopo de recursos autorizado em uma [`PolicyDecision`] (`FX-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceScope {
    pub project_id: String,
    pub artifact_id: String,
}

impl ResourceScope {
    /// Valida os campos do escopo de recursos.
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_non_empty_nfc(&self.project_id, "resource_scope.project_id")?;
        validate_non_empty_nfc(&self.artifact_id, "resource_scope.artifact_id")?;
        Ok(())
    }
}

/// Contrato F1 `PolicyDecision` (`UCC-P` / `FX-003`).
///
/// Representa a decisão explícita emitida pela autoridade de política para um principal e escopo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecision {
    pub schema_version: String,
    pub policy_id: String,
    pub principal_id: String,
    pub decision: PolicyDecisionOutcome,
    pub capabilities: Vec<String>,
    pub resource_scope: ResourceScope,
}

impl PolicyDecision {
    /// Desserializa e valida fail-closed a partir de JSON estrito `USF-CANON-1`.
    pub fn from_strict_json(raw: &str) -> Result<Self, UsfContractError> {
        let parsed: Self = from_strict_json(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Valida a decisão de política (principal canônico, capabilities ordenadas e sem duplicatas, escopo).
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty_nfc(&self.policy_id, "policy_id")?;
        PrincipalId::parse(&self.principal_id)?;
        let require_non_empty = self.decision != PolicyDecisionOutcome::Deny;
        validate_capabilities(&self.capabilities, require_non_empty)?;
        self.resource_scope.validate()?;
        Ok(())
    }

    /// Produz os bytes UTF-8 canônicos sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, UsfContractError> {
        self.validate()?;
        canonical_jcs_bytes(self)
    }

    /// Produz a string UTF-8 canônica sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_json(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        canonical_jcs_string(self)
    }

    /// Calcula o digest SHA-256 (64 hex minúsculos) sobre a projeção canônica `USF-CANON-1`.
    pub fn digest_sha256(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        sha256_jcs_hex(self)
    }
}

/// Objeto avaliado em um [`EvidenceRecord`] (`FX-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSubject {
    pub artifact_id: String,
    pub artifact_digest: String,
}

impl EvidenceSubject {
    /// Valida o identificador e o digest SHA-256 (64 hex minúsculos) do artefato avaliado.
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_non_empty_nfc(&self.artifact_id, "subject.artifact_id")?;
        validate_sha256_hex(&self.artifact_digest, "subject.artifact_digest")?;
        Ok(())
    }
}

/// Contrato F1 `EvidenceRecord` (`UCC-E` / `FX-004`).
///
/// Registra observações e resultados tipados vinculados a artefato, execução e verificador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub schema_version: String,
    pub evidence_id: String,
    pub execution_id: String,
    pub result: EvidenceResult,
    pub subject: EvidenceSubject,
    pub verifier_principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_type: Option<EvidenceType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_state: Option<ExecutionObservationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor_principal_id: Option<String>,
}

impl EvidenceRecord {
    /// Desserializa e valida fail-closed a partir de JSON estrito `USF-CANON-1`.
    pub fn from_strict_json(raw: &str) -> Result<Self, UsfContractError> {
        let parsed: Self = from_strict_json(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Valida a evidência sob as invariantes `XCI-04`, `XCI-07`, `XCI-08` e `ADR-XCF-002`.
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_schema_version(&self.schema_version)?;
        validate_non_empty_nfc(&self.evidence_id, "evidence_id")?;
        validate_non_empty_nfc(&self.execution_id, "execution_id")?;
        self.subject.validate()?;

        let verifier = PrincipalId::parse(&self.verifier_principal_id)?;
        if self.evidence_type == Some(EvidenceType::IndependentVerificationEvidence)
            && verifier.principal_type() != PrincipalType::Verifier
        {
            return Err(UsfContractError::InvalidPrincipalId(format!(
                "verificação independente exige principal do tipo VERIFIER: '{}'",
                self.verifier_principal_id
            )));
        }

        // ADR-XCF-002: evidência positiva de conclusão é proibida em UNKNOWN, RECONCILING ou UNRESOLVED.
        if let Some(obs) = self.observation_state {
            if self.result == EvidenceResult::Pass && !obs.allows_positive_completion_evidence() {
                return Err(UsfContractError::PositiveEvidenceForbidden {
                    observation_state: obs.as_str().to_string(),
                });
            }
        }

        // XCI-08: um executor nunca pode atestar sua própria independência.
        if let Some(ref executor_id) = self.executor_principal_id {
            PrincipalId::parse(executor_id)?;
            if self.evidence_type == Some(EvidenceType::IndependentVerificationEvidence)
                && executor_id == &self.verifier_principal_id
            {
                return Err(UsfContractError::SelfVerificationForbidden {
                    principal_id: executor_id.clone(),
                });
            }
        }

        Ok(())
    }

    /// Produz os bytes UTF-8 canônicos sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, UsfContractError> {
        self.validate()?;
        canonical_jcs_bytes(self)
    }

    /// Produz a string UTF-8 canônica sob `USF-CANON-1` (JCS RFC 8785).
    pub fn canonical_json(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        canonical_jcs_string(self)
    }

    /// Calcula o digest SHA-256 (64 hex minúsculos) sobre a projeção canônica `USF-CANON-1`.
    pub fn digest_sha256(&self) -> Result<String, UsfContractError> {
        self.validate()?;
        sha256_jcs_hex(self)
    }
}

fn validate_schema_version(version: &str) -> Result<(), UsfContractError> {
    validate_nfc(version, "schema_version")?;
    if version != USF_SCHEMA_VERSION_V1 {
        return Err(UsfContractError::InvalidSchemaVersion {
            expected: USF_SCHEMA_VERSION_V1.to_string(),
            actual: version.to_string(),
        });
    }
    Ok(())
}

fn validate_non_empty_nfc(value: &str, field: &str) -> Result<(), UsfContractError> {
    validate_nfc(value, field)?;
    if value.trim().is_empty() {
        return Err(UsfContractError::EmptyRequiredField {
            field: field.to_string(),
        });
    }
    Ok(())
}

fn validate_artifact_id(artifact_id: &str) -> Result<(), UsfContractError> {
    validate_non_empty_nfc(artifact_id, "artifact_id")?;
    let Some(rest) = artifact_id.strip_prefix("usf://project/") else {
        return Err(UsfContractError::InvalidArtifactId(artifact_id.to_string()));
    };
    let Some((project, tail)) = rest.split_once("/artifact/sha256:") else {
        return Err(UsfContractError::InvalidArtifactId(artifact_id.to_string()));
    };
    if project.is_empty()
        || !project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(UsfContractError::InvalidArtifactId(artifact_id.to_string()));
    }
    validate_sha256_hex(tail, "artifact_id.sha256")
        .map_err(|_| UsfContractError::InvalidArtifactId(artifact_id.to_string()))?;
    Ok(())
}

fn validate_capabilities(
    capabilities: &[String],
    require_non_empty: bool,
) -> Result<(), UsfContractError> {
    if require_non_empty && capabilities.is_empty() {
        return Err(UsfContractError::InvalidCapabilities(
            "decisão autorizativa exige ao menos uma capability".to_string(),
        ));
    }

    let mut seen = BTreeSet::new();
    let mut prev: Option<&str> = None;
    for (idx, cap) in capabilities.iter().enumerate() {
        validate_nfc(cap, &format!("capabilities[{idx}]"))?;
        if cap.is_empty()
            || !cap.contains('.')
            || !cap.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(UsfContractError::InvalidCapabilities(format!(
                "capability com formato inválido: '{cap}'"
            )));
        }
        if !seen.insert(cap.as_str()) {
            return Err(UsfContractError::InvalidCapabilities(format!(
                "capability duplicada: '{cap}'"
            )));
        }
        if let Some(previous) = prev {
            if previous > cap.as_str() {
                return Err(UsfContractError::InvalidCapabilities(format!(
                    "capabilities devem estar em ordem lexicográfica canônica ('{previous}' > '{cap}')"
                )));
            }
        }
        prev = Some(cap.as_str());
    }
    Ok(())
}
