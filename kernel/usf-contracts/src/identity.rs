//! Modelo de identidade, principals e catálogo canônico de laboratórios da USF (`ADR-XCF-001`).

use crate::canon::validate_nfc;
use crate::error::UsfContractError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Catálogo canônico inicial dos 25 laboratórios da Universal Systems Foundry (`USF-LAB-CATALOG-v0.1`).
pub const CANONICAL_LAB_IDS: [&str; 25] = [
    // Core
    "USF-CORE-001",
    "USF-CORE-002",
    "USF-CORE-003",
    "USF-CORE-004",
    // Systems
    "USF-SYS-001",
    "USF-SYS-002",
    "USF-SYS-003",
    "USF-SYS-004",
    "USF-SYS-005",
    // Execution
    "USF-EXEC-001",
    "USF-EXEC-002",
    "USF-EXEC-003",
    "USF-EXEC-004",
    // Toolchain
    "USF-TOOL-001",
    "USF-TOOL-002",
    "USF-TOOL-003",
    "USF-TOOL-004",
    "USF-TOOL-005",
    // Applications
    "USF-APP-001",
    "USF-APP-002",
    "USF-APP-003",
    "USF-APP-004",
    // Foundry Services
    "USF-FND-001",
    "USF-FND-002",
    "USF-FND-003",
];

/// Verifica se `component_id` pertence ao catálogo canônico de 25 laboratórios da USF.
#[must_use]
pub fn is_canonical_lab_id(component_id: &str) -> bool {
    CANONICAL_LAB_IDS.contains(&component_id)
}

/// Valida o formato sintático de um `component_id` USF (ex.: `USF-CORE-001`).
pub fn validate_component_id_syntax(component_id: &str) -> Result<(), UsfContractError> {
    validate_nfc(component_id, "component_id")?;
    let mut parts = component_id.split('-');
    let prefix = parts.next();
    let family = parts.next();
    let number = parts.next();
    let extra = parts.next();

    let valid = prefix == Some("USF")
        && extra.is_none()
        && family.is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_uppercase()))
        && number.is_some_and(|n| n.len() >= 3 && n.bytes().all(|b| b.is_ascii_digit()));

    if !valid {
        return Err(UsfContractError::InvalidComponentId(
            component_id.to_string(),
        ));
    }
    Ok(())
}

/// Valida um `trust_domain` canônico no formato `usf://<domínio>` (ex.: `usf://execution`).
pub fn validate_trust_domain(trust_domain: &str) -> Result<(), UsfContractError> {
    validate_nfc(trust_domain, "trust_domain")?;
    let Some(domain) = trust_domain.strip_prefix("usf://") else {
        return Err(UsfContractError::InvalidTrustDomain(
            trust_domain.to_string(),
        ));
    };
    if domain.is_empty()
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return Err(UsfContractError::InvalidTrustDomain(
            trust_domain.to_string(),
        ));
    }
    Ok(())
}

/// Tipos de principal reconhecidos pela especificação `UCC §5.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalType {
    HumanUser,
    Service,
    Component,
    Executor,
    Verifier,
    PolicyAuthority,
    TrustAdministrator,
}

impl PrincipalType {
    /// Retorna a representação canônica em caixa alta usada em URIs `usf://`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanUser => "HUMAN_USER",
            Self::Service => "SERVICE",
            Self::Component => "COMPONENT",
            Self::Executor => "EXECUTOR",
            Self::Verifier => "VERIFIER",
            Self::PolicyAuthority => "POLICY_AUTHORITY",
            Self::TrustAdministrator => "TRUST_ADMINISTRATOR",
        }
    }
}

impl fmt::Display for PrincipalType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PrincipalType {
    type Err = UsfContractError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "HUMAN_USER" => Ok(Self::HumanUser),
            "SERVICE" => Ok(Self::Service),
            "COMPONENT" => Ok(Self::Component),
            "EXECUTOR" => Ok(Self::Executor),
            "VERIFIER" => Ok(Self::Verifier),
            "POLICY_AUTHORITY" => Ok(Self::PolicyAuthority),
            "TRUST_ADMINISTRATOR" => Ok(Self::TrustAdministrator),
            other => Err(UsfContractError::InvalidPrincipalId(format!(
                "tipo de principal desconhecido: '{other}'"
            ))),
        }
    }
}

/// Papéis de autoridade previstos em `UCC §5.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalRole {
    Submitter,
    Maintainer,
    PolicyReviewer,
    PolicyAuthority,
    Executor,
    Verifier,
    TrustAdmin,
    Auditor,
}

/// Identidade canônica de principal no formato `usf://<trust-domain>/<principal-type>/<principal-id>` (`ADR-XCF-001`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId {
    trust_domain: String,
    principal_type: PrincipalType,
    principal_id: String,
    canonical: String,
}

impl PrincipalId {
    /// Faz o parsing e a validação estrita de uma URI de principal canônica.
    pub fn parse(raw: &str) -> Result<Self, UsfContractError> {
        validate_nfc(raw, "principal_id")?;
        let Some(rest) = raw.strip_prefix("usf://") else {
            return Err(UsfContractError::InvalidPrincipalId(raw.to_string()));
        };
        let mut parts = rest.split('/');
        let domain = parts.next();
        let kind_str = parts.next();
        let id = parts.next();
        let extra = parts.next();

        let (Some(domain), Some(kind_str), Some(id), None) = (domain, kind_str, id, extra) else {
            return Err(UsfContractError::InvalidPrincipalId(raw.to_string()));
        };

        if domain.is_empty()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        {
            return Err(UsfContractError::InvalidPrincipalId(raw.to_string()));
        }

        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(UsfContractError::InvalidPrincipalId(raw.to_string()));
        }

        let principal_type = PrincipalType::from_str(kind_str)?;

        // ADR-XCF-001: para principals `COMPONENT`, `principal-id` deve seguir o formato de `component_id`.
        if principal_type == PrincipalType::Component {
            validate_component_id_syntax(id)
                .map_err(|_| UsfContractError::InvalidPrincipalId(raw.to_string()))?;
        }

        Ok(Self {
            trust_domain: domain.to_string(),
            principal_type,
            principal_id: id.to_string(),
            canonical: raw.to_string(),
        })
    }

    /// Domínio de confiança sem o prefixo `usf://` (ex.: `execution`).
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Tipo semântico do principal.
    #[must_use]
    pub const fn principal_type(&self) -> PrincipalType {
        self.principal_type
    }

    /// Segmento final `<principal-id>`.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Representação URI completa.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Valida o vínculo `ADR-XCF-001` para principals `COMPONENT`: exige que o componente
    /// esteja registrado no catálogo informado e corresponda exatamente a `expected_component_id`.
    pub fn validate_component_binding(
        &self,
        expected_component_id: &str,
        require_canonical_catalog: bool,
    ) -> Result<(), UsfContractError> {
        if self.principal_type != PrincipalType::Component {
            return Err(UsfContractError::PrincipalComponentMismatch {
                principal_id: self.canonical.clone(),
                component_id: expected_component_id.to_string(),
            });
        }
        if self.principal_id != expected_component_id {
            return Err(UsfContractError::PrincipalComponentMismatch {
                principal_id: self.canonical.clone(),
                component_id: expected_component_id.to_string(),
            });
        }
        if require_canonical_catalog && !is_canonical_lab_id(expected_component_id) {
            return Err(UsfContractError::InvalidComponentId(
                expected_component_id.to_string(),
            ));
        }
        Ok(())
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}
