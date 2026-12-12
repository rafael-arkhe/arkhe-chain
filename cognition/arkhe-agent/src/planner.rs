//! Bounded deterministic constraint-aware planner over preconditions, dependencies,
//! costs, and protected-step markers (ADR-001: plans are proposals, never authorizations).

use crate::{plan, Plan, PlanStep};
use arkhe_cognition_sdk::{
    work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

pub const MAX_PLAN_DEPTH: usize = 32;
pub const MAX_SEARCH_EXPANSIONS: usize = 4_096;
pub const MAX_ACTIONS: usize = 128;

/// Declarative action specification with preconditions, add/delete effects, explicit
/// step dependencies, deterministic integer cost, and protected-transition marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub action_id: String,
    #[serde(default)]
    pub preconditions: Vec<String>,
    #[serde(default)]
    pub effects_add: Vec<String>,
    #[serde(default)]
    pub effects_del: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    pub cost: u32,
    pub protected: bool,
}

/// Bounded planning problem over discrete symbolic facts and explicit action dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanningProblem {
    #[serde(default)]
    pub initial_facts: BTreeSet<String>,
    pub goal_facts: BTreeSet<String>,
    pub actions: Vec<ActionSpec>,
    pub max_depth: usize,
    pub max_expansions: usize,
    pub allow_protected: bool,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
}

/// Summary metrics for a constraint-aware planning search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSearchSummary {
    pub total_cost: u64,
    pub protected_steps: u32,
    pub expansions: usize,
    pub satisfied_goals: usize,
}

struct PlanProjection(Value);

impl CanonicalEncode for PlanProjection {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:AGENT:CONSTRAINED-PLAN:v1\0";

    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SearchKey {
    total_cost: u64,
    protected_count: u32,
    depth: usize,
    path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchNode {
    key: SearchKey,
    facts: BTreeSet<String>,
    completed: BTreeSet<String>,
}

impl Ord for SearchNode {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key.cmp(&other.key)
    }
}

impl PartialOrd for SearchNode {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Runs deterministic bounded best-first search for a minimum-cost, constraint-valid plan
/// satisfying `problem.goal_facts` from `problem.initial_facts` while respecting preconditions,
/// explicit `depends_on` constraints, and `protected` markers.
///
/// Emits a `Plan` and `WorkerExecutionRecord` proposal; `ContainmentGate` retains all
/// authorization authority over protected steps.
pub fn plan_constrained(
    intent: &WorkIntent,
    problem: &PlanningProblem,
    evidence: &EvidenceReader,
) -> Result<(Plan, PlanSearchSummary, WorkerExecutionRecord), &'static str> {
    if problem.goal_facts.is_empty() {
        return Err("planning problem requires at least one goal fact");
    }
    if problem.actions.is_empty() || problem.actions.len() > MAX_ACTIONS {
        return Err("invalid action count");
    }
    if problem.max_depth == 0 || problem.max_depth > MAX_PLAN_DEPTH {
        return Err("invalid max_depth");
    }
    if problem.max_expansions == 0 || problem.max_expansions > MAX_SEARCH_EXPANSIONS {
        return Err("invalid max_expansions");
    }

    // Verify all declared evidence_refs exist in the immutable snapshot.
    let mut verified_refs = Vec::with_capacity(problem.evidence_refs.len());
    let mut seen_refs = BTreeSet::new();
    for &ev in &problem.evidence_refs {
        if ev == Digest32::ZERO {
            return Err("zero evidence reference in planning problem");
        }
        if evidence.get(ev).is_none() {
            return Err("missing planning evidence in snapshot");
        }
        if seen_refs.insert(ev.0) {
            verified_refs.push(ev);
        }
    }

    // Validate actions and build canonical lookup by action_id.
    let mut actions_by_id: BTreeMap<&str, &ActionSpec> = BTreeMap::new();
    for action in &problem.actions {
        let id = action.action_id.as_str();
        if id.is_empty() || id != id.trim() {
            return Err("invalid action_id");
        }
        if actions_by_id.insert(id, action).is_some() {
            return Err("duplicate action_id");
        }
        for fact in action
            .preconditions
            .iter()
            .chain(action.effects_add.iter())
            .chain(action.effects_del.iter())
        {
            if fact.is_empty() || fact.as_str() != fact.trim() {
                return Err("invalid fact identifier in action");
            }
        }
    }
    for action in &problem.actions {
        for dep in &action.depends_on {
            if dep == &action.action_id {
                return Err("action cannot depend on itself");
            }
            if !actions_by_id.contains_key(dep.as_str()) {
                return Err("action depends_on unknown action_id");
            }
        }
    }

    let mut heap: BinaryHeap<Reverse<SearchNode>> = BinaryHeap::new();
    let mut best_cost_for_state: BTreeMap<(BTreeSet<String>, BTreeSet<String>), (u64, u32)> =
        BTreeMap::new();

    let start_key = SearchKey {
        total_cost: 0,
        protected_count: 0,
        depth: 0,
        path: Vec::new(),
    };
    best_cost_for_state.insert((problem.initial_facts.clone(), BTreeSet::new()), (0, 0));
    heap.push(Reverse(SearchNode {
        key: start_key,
        facts: problem.initial_facts.clone(),
        completed: BTreeSet::new(),
    }));

    let mut expansions = 0usize;
    let mut solution: Option<SearchNode> = None;

    while let Some(Reverse(node)) = heap.pop() {
        if problem.goal_facts.is_subset(&node.facts) {
            solution = Some(node);
            break;
        }
        if expansions >= problem.max_expansions {
            break;
        }
        expansions += 1;

        if node.key.depth >= problem.max_depth {
            continue;
        }

        for (&action_id, action) in &actions_by_id {
            if action.protected && !problem.allow_protected {
                continue;
            }
            if node.completed.contains(action_id) {
                continue;
            }
            if !action.preconditions.iter().all(|p| node.facts.contains(p)) {
                continue;
            }
            if !action.depends_on.iter().all(|d| node.completed.contains(d)) {
                continue;
            }

            let mut next_facts = node.facts.clone();
            for del in &action.effects_del {
                next_facts.remove(del);
            }
            for add in &action.effects_add {
                next_facts.insert(add.clone());
            }
            let mut next_completed = node.completed.clone();
            next_completed.insert(action_id.to_owned());

            let next_cost = node.key.total_cost.saturating_add(u64::from(action.cost));
            let next_protected = node.key.protected_count + u32::from(action.protected);

            let state_sig = (next_facts.clone(), next_completed.clone());
            if let Some(&(prev_cost, prev_prot)) = best_cost_for_state.get(&state_sig) {
                if (next_cost, next_protected) >= (prev_cost, prev_prot) {
                    continue;
                }
            }
            best_cost_for_state.insert(state_sig, (next_cost, next_protected));

            let mut next_path = node.key.path.clone();
            next_path.push(action_id.to_owned());
            heap.push(Reverse(SearchNode {
                key: SearchKey {
                    total_cost: next_cost,
                    protected_count: next_protected,
                    depth: node.key.depth + 1,
                    path: next_path,
                },
                facts: next_facts,
                completed: next_completed,
            }));
        }
    }

    let Some(sol) = solution else {
        return Err("no constraint-valid plan within search bounds");
    };

    let steps: Vec<PlanStep> = sol
        .key
        .path
        .iter()
        .enumerate()
        .map(|(idx, action_id)| {
            let spec = actions_by_id[action_id.as_str()];
            PlanStep {
                step_id: format!("step-{}", idx + 1),
                action: spec.action_id.clone(),
                protected: spec.protected,
            }
        })
        .collect();

    let input_digest = intent.digest();
    let plan_digest = PlanProjection(json!({
        "schema": 1,
        "input_digest": input_digest,
        "steps": steps.iter().map(|s| json!({
            "step_id": s.step_id,
            "action": s.action,
            "protected": s.protected,
        })).collect::<Vec<_>>(),
        "total_cost": sol.key.total_cost,
        "protected_steps": sol.key.protected_count,
    }))
    .object_digest();

    let plan = Plan { steps, plan_digest };
    let summary = PlanSearchSummary {
        total_cost: sol.key.total_cost,
        protected_steps: sol.key.protected_count,
        expansions,
        satisfied_goals: problem.goal_facts.len(),
    };

    let note = format!(
        "constraint-valid plan ({} steps, cost {}, {} protected, {} expansions); plan is a proposal, not authorization",
        plan.steps.len(),
        summary.total_cost,
        summary.protected_steps,
        summary.expansions,
    );
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: verified_refs,
        confidence_bps: None,
        uncertainty_note: Some(note),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
    };

    Ok((plan, summary, record))
}

// --- Deterministic Topological DAG Planner (cognition-bench/v1) ---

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

        Ok(plan(intent, steps))
    }
}
