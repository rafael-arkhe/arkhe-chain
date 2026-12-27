//! Grafo canônico de dependências tipadas da USF (`UCC §1.4` e `ADR-XCF-009`).

use crate::canon::validate_nfc;
use crate::error::UsfContractError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Tipos permitidos de dependência entre componentes (`ADR-XCF-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DependencyType {
    BuildDependency,
    RuntimeDependency,
    DevelopmentDependency,
    VerificationDependency,
}

/// Comportamento declarado na indisponibilidade de uma dependência (`ADR-XCF-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DependencyFailureBehavior {
    FailClosed,
    DegradeExplicitly,
    BlockAuthorization,
}

/// Aresta canônica do grafo de dependências (`ADR-XCF-009`), fail-closed contra campos desconhecidos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyEdge {
    pub source_component_id: String,
    pub target_component_id: String,
    pub dependency_type: DependencyType,
    pub version_constraint: String,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    pub failure_behavior: DependencyFailureBehavior,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_exception_reference: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

impl DependencyEdge {
    /// Valida os campos individuais da aresta de dependência (`XCT-DEP-002`).
    pub fn validate(&self) -> Result<(), UsfContractError> {
        validate_nfc(&self.source_component_id, "source_component_id")?;
        validate_nfc(&self.target_component_id, "target_component_id")?;
        validate_nfc(&self.version_constraint, "version_constraint")?;

        if self.source_component_id.trim().is_empty() {
            return Err(UsfContractError::EmptyRequiredField {
                field: "source_component_id".to_string(),
            });
        }
        if self.target_component_id.trim().is_empty() {
            return Err(UsfContractError::EmptyRequiredField {
                field: "target_component_id".to_string(),
            });
        }
        if self.version_constraint.trim().is_empty() {
            return Err(UsfContractError::MissingDependencyVersion {
                source_id: self.source_component_id.clone(),
                target_id: self.target_component_id.clone(),
            });
        }
        for (idx, cap) in self.required_capabilities.iter().enumerate() {
            validate_nfc(cap, &format!("required_capabilities[{idx}]"))?;
            if cap.trim().is_empty() {
                return Err(UsfContractError::InvalidCapabilities(
                    "required_capabilities não pode conter string vazia".to_string(),
                ));
            }
        }
        if let Some(ref boot_ref) = self.bootstrap_exception_reference {
            validate_nfc(boot_ref, "bootstrap_exception_reference")?;
            if boot_ref.trim().is_empty() {
                return Err(UsfContractError::EmptyRequiredField {
                    field: "bootstrap_exception_reference".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Valida o grafo canônico de dependências segundo `ADR-XCF-009` e `ADR-XCF-004`:
/// - `XCT-DEP-001`: `source_component_id` e `target_component_id` devem existir em `known_components`;
/// - `XCT-DEP-002`: toda aresta deve declarar `version_constraint` não vazia;
/// - `XCT-DEP-004` / `NEG-017-A`: ciclos em `BUILD_DEPENDENCY` são bloqueados, salvo se todas as
///   arestas participantes possuírem `bootstrap_exception_reference` explícito e não vazio.
pub fn validate_dependency_graph(
    edges: &[DependencyEdge],
    known_components: &BTreeSet<&str>,
) -> Result<(), UsfContractError> {
    let mut build_adj_unexempt: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for edge in edges {
        edge.validate()?;
        if !known_components.contains(edge.source_component_id.as_str()) {
            return Err(UsfContractError::UnknownDependencyComponent {
                component_id: edge.source_component_id.clone(),
            });
        }
        if !known_components.contains(edge.target_component_id.as_str()) {
            return Err(UsfContractError::UnknownDependencyComponent {
                component_id: edge.target_component_id.clone(),
            });
        }

        if edge.dependency_type == DependencyType::BuildDependency
            && edge.bootstrap_exception_reference.is_none()
        {
            build_adj_unexempt
                .entry(edge.source_component_id.as_str())
                .or_default()
                .push(edge.target_component_id.as_str());
        }
    }

    // Detecção determinística de ciclos (DFS em 3 cores: 0=não visitado, 1=em visita, 2=concluído).
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let nodes: Vec<&str> = build_adj_unexempt.keys().copied().collect();
    for node in nodes {
        if color.get(node).copied().unwrap_or(0) == 0 {
            dfs_detect_cycle(node, &build_adj_unexempt, &mut color)?;
        }
    }

    Ok(())
}

fn dfs_detect_cycle<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    color: &mut BTreeMap<&'a str, u8>,
) -> Result<(), UsfContractError> {
    color.insert(node, 1);
    if let Some(neighbors) = adj.get(node) {
        for &next in neighbors {
            match color.get(next).copied().unwrap_or(0) {
                1 => {
                    return Err(UsfContractError::BuildDependencyCycle {
                        component_id: next.to_string(),
                    });
                }
                0 => dfs_detect_cycle(next, adj, color)?,
                _ => {}
            }
        }
    }
    color.insert(node, 2);
    Ok(())
}
