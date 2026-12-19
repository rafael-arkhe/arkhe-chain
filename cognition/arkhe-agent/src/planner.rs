//! Typed `Planner` trait and deterministic topological DAG planner baseline
//! for `arkhe-agent`.
//!
//! Strictly adheres to ADR-001: generated plans are proposals only and carry no
//! execution or signing authority.
use crate::{build_plan_record, Plan, PlanStep};
use arkhe_cognition_sdk::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use arkhe_metacognition::TauEpistemicStatus;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanningTask {
    pub task_id: String,
    pub nodes: Vec<String>,
    /// Directed dependency edges `(prerequisite, dependent)`.
    pub dependencies: Vec<(String, String)>,
    /// Nodes whose execution requires kernel containment authorization.
    pub protected_nodes: BTreeSet<String>,
}

/// Intervenção contrafactual (`do(X)`) sobre um nó do DAG causal de planejamento.
///
/// Aplica cirurgia de grafo substituindo as dependências de entrada de `do_node`
/// por `override_dependencies` (vazio para remover dependências de entrada e fixar
/// o nó sem pré-requisitos causais anteriores).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualIntervention {
    /// Nó alvo da intervenção `do(X)`.
    pub do_node: String,
    /// Novo conjunto de pré-requisitos diretos `(prereq -> do_node)` que substitui
    /// as arestas de entrada originais de `do_node`.
    pub override_dependencies: Vec<String>,
}

/// Relatório determinístico de verificação contrafactual (`do(X)`).
///
/// Mantém aderência estrita ao ADR-001 (plano contrafactual é estritamente uma
/// proposta, sem autoridade de execução ou assinatura) e disciplina epistemológica τ
/// (`DERIVADO` em simulação determinística em memória).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualCheckReport {
    /// Identificador da tarefa avaliada.
    pub task_id: String,
    /// Nó alvo da intervenção `do(X)`.
    pub do_node: String,
    /// Digest criptográfico do plano factual (baseline sem intervenção).
    pub baseline_plan_digest: Digest32,
    /// Digest criptográfico do plano contrafactual (pós-intervenção).
    pub counterfactual_plan_digest: Digest32,
    /// Nós ancestrais/independentes não afetados pela intervenção `do(X)`
    /// na ordem topológica do plano baseline.
    pub unaffected_ancestors: Vec<String>,
    /// Verdadeiro quando a ordem relativa de todos os nós ancestrais não afetados
    /// é preservada entre o plano baseline e o plano contrafactual.
    pub unaffected_order_preserved: bool,
    /// Verdadeiro quando todos os nós de `protected_nodes` preservam o marcador
    /// `protected = true` no plano contrafactual.
    pub protected_invariants_preserved: bool,
    /// Classificação epistemológica τ (sempre `DerivadoSimulacaoEmMemoria` em simulação).
    pub tau_status: TauEpistemicStatus,
    /// Rótulo textual canônico τ (sempre `"DERIVADO"` em simulação determinística).
    pub tau_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanningError {
    EmptyTask,
    DuplicateNode(String),
    UnknownDependencyNode(String),
    CycleDetected,
    /// Intervenção contrafactual tentou alterar ou contornar um nó protegido.
    ProtectedNodeViolation(String),
    /// Invariante estrutural do DAG causal foi violado durante a avaliação contrafactual.
    StructuralInvariantViolation(String),
    /// Planejador não implementa avaliação contrafactual (fail-closed).
    CounterfactualNotSupported,
}

impl fmt::Display for PlanningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTask => write!(f, "planning task must contain at least one node"),
            Self::DuplicateNode(node) => write!(f, "duplicate node in planning task: {node}"),
            Self::UnknownDependencyNode(node) => {
                write!(f, "dependency references unknown node: {node}")
            }
            Self::CycleDetected => write!(f, "planning dependency graph contains a cycle"),
            Self::ProtectedNodeViolation(node) => {
                write!(
                    f,
                    "intervenção contrafactual viola invariante de nó protegido: {node}"
                )
            }
            Self::StructuralInvariantViolation(reason) => {
                write!(
                    f,
                    "violação de invariante estrutural contrafactual: {reason}"
                )
            }
            Self::CounterfactualNotSupported => {
                write!(f, "planejador não suporta avaliação contrafactual")
            }
        }
    }
}

impl std::error::Error for PlanningError {}

/// Pure-Rust contract for deterministic planning engines.
pub trait Planner {
    fn planner_id(&self) -> &'static str;
    fn plan_task(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
    ) -> Result<(Plan, WorkerExecutionRecord), PlanningError>;

    /// Avalia uma intervenção contrafactual `do(X)` sobre `task`, retornando a
    /// proposta de plano contrafactual (ADR-001), o registro de execução do worker
    /// e o relatório de verificação estrutural rotulado como `DERIVADO`.
    fn evaluate_counterfactual(
        &self,
        _intent: &WorkIntent,
        _task: &PlanningTask,
        _intervention: &CounterfactualIntervention,
    ) -> Result<(Plan, WorkerExecutionRecord, CounterfactualCheckReport), PlanningError> {
        Err(PlanningError::CounterfactualNotSupported)
    }
}

/// Minimal deterministic dependency-DAG planner using lexicographical Kahn
/// topological sorting.
#[derive(Debug, Clone, Copy, Default)]
pub struct TopologicalDagPlanner;

impl Planner for TopologicalDagPlanner {
    fn planner_id(&self) -> &'static str {
        "arkhe-agent/topological-dag-planner/v1"
    }

    fn plan_task(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
    ) -> Result<(Plan, WorkerExecutionRecord), PlanningError> {
        if task.nodes.is_empty() {
            return Err(PlanningError::EmptyTask);
        }

        let mut node_set = BTreeSet::new();
        for node in &task.nodes {
            if !node_set.insert(node.clone()) {
                return Err(PlanningError::DuplicateNode(node.clone()));
            }
        }

        let mut indegree: BTreeMap<String, usize> =
            node_set.iter().map(|n| (n.clone(), 0usize)).collect();
        let mut outgoing: BTreeMap<String, BTreeSet<String>> = node_set
            .iter()
            .map(|n| (n.clone(), BTreeSet::new()))
            .collect();

        for (prereq, dep) in &task.dependencies {
            if !node_set.contains(prereq) {
                return Err(PlanningError::UnknownDependencyNode(prereq.clone()));
            }
            if !node_set.contains(dep) {
                return Err(PlanningError::UnknownDependencyNode(dep.clone()));
            }
            if prereq == dep {
                return Err(PlanningError::CycleDetected);
            }
            if outgoing
                .get_mut(prereq)
                .expect("validated prereq")
                .insert(dep.clone())
            {
                *indegree.get_mut(dep).expect("validated dep") += 1;
            }
        }

        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(node, _)| node.clone())
            .collect();
        let mut ordered = Vec::with_capacity(node_set.len());

        while let Some(node) = ready.pop_first() {
            ordered.push(node.clone());
            if let Some(children) = outgoing.get(&node) {
                for child in children {
                    let deg = indegree.get_mut(child).expect("validated child");
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }

        if ordered.len() != node_set.len() {
            return Err(PlanningError::CycleDetected);
        }

        let steps: Vec<PlanStep> = ordered
            .into_iter()
            .enumerate()
            .map(|(idx, action)| {
                let protected = task.protected_nodes.contains(&action);
                PlanStep {
                    step_id: format!("step-{}", idx + 1),
                    action,
                    protected,
                }
            })
            .collect();

        Ok(build_plan_record(intent, steps))
    }
}
