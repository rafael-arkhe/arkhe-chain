//! Typed `Planner` trait and deterministic topological DAG planner baseline
//! for `arkhe-agent`.
//!
//! Strictly adheres to ADR-001: generated plans are proposals only and carry no
//! execution or signing authority.
use crate::{build_plan_record, Plan, PlanStep};
use arkhe_cognition_sdk::{work::WorkIntent, worker::WorkerExecutionRecord};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanningError {
    EmptyTask,
    DuplicateNode(String),
    UnknownDependencyNode(String),
    CycleDetected,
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
