//! Typed `CausalSimulator` trait and deterministic linear structural causal
//! model (SCM) baseline implementation.
//!
//! Strictly adheres to ADR-001: produces only `WorkerExecutionRecord` forecasts
//! and never claims causal validity outside measured synthetic benchmarks.
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const SCM_SCENARIO_DOMAIN: &[u8] = b"AKG:WORLD:SCM-SCENARIO:v1\0";
const SCM_FORECAST_DOMAIN: &[u8] = b"AKG:WORLD:SCM-FORECAST:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityTier {
    BaselineDeterministic,
    ShadowCandidate,
    VerifiedDomain,
}

impl CapabilityTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaselineDeterministic => "baseline-deterministic",
            Self::ShadowCandidate => "shadow-candidate",
            Self::VerifiedDomain => "verified-domain",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalEdge {
    pub from: String,
    pub to: String,
    /// Linear causal weight in basis points (10_000 = 1.0x, -5_000 = -0.5x).
    pub weight_bps: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalGraph {
    pub nodes: Vec<String>,
    pub edges: Vec<CausalEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intervention {
    pub variable: String,
    pub value_bps: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalScenario {
    pub graph: CausalGraph,
    pub initial_values_bps: BTreeMap<String, i64>,
    pub interventions: Vec<Intervention>,
    pub target_variable: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationOutcome {
    pub target_variable: String,
    pub predicted_value_bps: i64,
    pub node_values_bps: BTreeMap<String, i64>,
    pub topological_order: Vec<String>,
    pub uncertainty_bps: u16,
    pub capability_tier: CapabilityTier,
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulationError {
    EmptyGraph,
    DuplicateNode(String),
    UnknownVariable(String),
    CycleDetected,
    ArithmeticOverflow,
    DuplicateIntervention(String),
}

impl fmt::Display for SimulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGraph => write!(f, "causal graph must contain at least one node"),
            Self::DuplicateNode(node) => write!(f, "duplicate node in causal graph: {node}"),
            Self::UnknownVariable(var) => write!(f, "unknown variable in causal scenario: {var}"),
            Self::CycleDetected => write!(f, "causal graph contains a cycle"),
            Self::ArithmeticOverflow => write!(f, "arithmetic overflow during SCM propagation"),
            Self::DuplicateIntervention(var) => {
                write!(f, "duplicate intervention on variable: {var}")
            }
        }
    }
}

impl std::error::Error for SimulationError {}

/// Pure-Rust contract for causal world-model engines.
pub trait CausalSimulator {
    fn engine_id(&self) -> &'static str;
    fn capability_tier(&self) -> CapabilityTier;
    fn simulate_causal(
        &self,
        scenario: &CausalScenario,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError>;
}

/// Minimal deterministic linear Structural Causal Model (SCM) baseline.
///
/// Supports `do(X = v)` interventions by severing incoming edges to intervened
/// variables and propagating additive linear effects (`weight_bps / 10_000`) in
/// deterministic lexicographical topological order.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinearScmBaselineSimulator;

impl CausalSimulator for LinearScmBaselineSimulator {
    fn engine_id(&self) -> &'static str {
        "arkhe-world-model/linear-scm-baseline/v1"
    }

    fn capability_tier(&self) -> CapabilityTier {
        CapabilityTier::BaselineDeterministic
    }

    fn simulate_causal(
        &self,
        scenario: &CausalScenario,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError> {
        if scenario.graph.nodes.is_empty() {
            return Err(SimulationError::EmptyGraph);
        }

        let mut node_set = BTreeSet::new();
        for node in &scenario.graph.nodes {
            if !node_set.insert(node.clone()) {
                return Err(SimulationError::DuplicateNode(node.clone()));
            }
        }

        if !node_set.contains(&scenario.target_variable) {
            return Err(SimulationError::UnknownVariable(
                scenario.target_variable.clone(),
            ));
        }

        for var in scenario.initial_values_bps.keys() {
            if !node_set.contains(var) {
                return Err(SimulationError::UnknownVariable(var.clone()));
            }
        }

        let mut interventions = BTreeMap::new();
        for iv in &scenario.interventions {
            if !node_set.contains(&iv.variable) {
                return Err(SimulationError::UnknownVariable(iv.variable.clone()));
            }
            if interventions
                .insert(iv.variable.clone(), iv.value_bps)
                .is_some()
            {
                return Err(SimulationError::DuplicateIntervention(iv.variable.clone()));
            }
        }

        let mut indegree: BTreeMap<String, usize> =
            node_set.iter().map(|n| (n.clone(), 0usize)).collect();
        let mut outgoing: BTreeMap<String, Vec<(String, i32)>> =
            node_set.iter().map(|n| (n.clone(), Vec::new())).collect();
        let mut incoming: BTreeMap<String, Vec<(String, i32)>> =
            node_set.iter().map(|n| (n.clone(), Vec::new())).collect();

        let mut sorted_edges = scenario.graph.edges.clone();
        sorted_edges.sort_by(|a, b| {
            a.from
                .cmp(&b.from)
                .then_with(|| a.to.cmp(&b.to))
                .then_with(|| a.weight_bps.cmp(&b.weight_bps))
        });

        for edge in &sorted_edges {
            if !node_set.contains(&edge.from) {
                return Err(SimulationError::UnknownVariable(edge.from.clone()));
            }
            if !node_set.contains(&edge.to) {
                return Err(SimulationError::UnknownVariable(edge.to.clone()));
            }
            if edge.from == edge.to {
                return Err(SimulationError::CycleDetected);
            }
            *indegree.get_mut(&edge.to).expect("validated node") += 1;
            outgoing
                .get_mut(&edge.from)
                .expect("validated node")
                .push((edge.to.clone(), edge.weight_bps));
            incoming
                .get_mut(&edge.to)
                .expect("validated node")
                .push((edge.from.clone(), edge.weight_bps));
        }

        // Deterministic Kahn topological sort with lexicographical tie-breaking.
        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(node, _)| node.clone())
            .collect();
        let mut topological_order = Vec::with_capacity(node_set.len());

        while let Some(node) = ready.pop_first() {
            topological_order.push(node.clone());
            if let Some(children) = outgoing.get(&node) {
                for (child, _) in children {
                    let deg = indegree.get_mut(child).expect("validated child");
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }

        if topological_order.len() != node_set.len() {
            return Err(SimulationError::CycleDetected);
        }

        // Propagate structural equations in topological order.
        // An intervention do(X = v) severs incoming edges and fixes X = v.
        let mut values: BTreeMap<String, i64> = BTreeMap::new();
        for node in &topological_order {
            if let Some(&forced) = interventions.get(node) {
                values.insert(node.clone(), forced);
                continue;
            }
            let base = i128::from(*scenario.initial_values_bps.get(node).unwrap_or(&0));
            let mut sum = base;
            for (parent, weight_bps) in incoming.get(node).expect("validated node") {
                let parent_val = i128::from(*values.get(parent).expect("parent computed"));
                let weighted = parent_val
                    .checked_mul(i128::from(*weight_bps))
                    .ok_or(SimulationError::ArithmeticOverflow)?;
                // Truncating integer division scaled by 10_000 bps.
                let delta = weighted / 10_000;
                sum = sum
                    .checked_add(delta)
                    .ok_or(SimulationError::ArithmeticOverflow)?;
            }
            let final_val = i64::try_from(sum).map_err(|_| SimulationError::ArithmeticOverflow)?;
            values.insert(node.clone(), final_val);
        }

        let predicted_value_bps = *values
            .get(&scenario.target_variable)
            .expect("target validated");

        let scenario_digest = hash_scenario(
            &node_set,
            &sorted_edges,
            &scenario.initial_values_bps,
            &interventions,
            &scenario.target_variable,
        );
        let forecast_digest = hash_forecast(
            self.engine_id(),
            scenario_digest,
            &scenario.target_variable,
            predicted_value_bps,
            &values,
        );

        let uncertainty_bps = 5000;
        let outcome = SimulationOutcome {
            target_variable: scenario.target_variable.clone(),
            predicted_value_bps,
            node_values_bps: values,
            topological_order,
            uncertainty_bps,
            capability_tier: self.capability_tier(),
            scenario_digest,
            forecast_digest,
        };

        let record = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-world-model".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest: scenario_digest,
            output_digest: forecast_digest,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: Some(
                "baseline linear SCM simulator; causal validity outside synthetic DAG benchmark not demonstrated"
                    .into(),
            ),
            execution_id: format!("world-scm:{}", forecast_digest.to_hex()),
        };

        Ok((outcome, record))
    }
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn hash_scenario(
    nodes: &BTreeSet<String>,
    edges: &[CausalEdge],
    initial: &BTreeMap<String, i64>,
    interventions: &BTreeMap<String, i64>,
    target: &str,
) -> Digest32 {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(nodes.len() as u32).to_be_bytes());
    for n in nodes {
        push_str(&mut buf, n);
    }
    buf.extend_from_slice(&(edges.len() as u32).to_be_bytes());
    for e in edges {
        push_str(&mut buf, &e.from);
        push_str(&mut buf, &e.to);
        buf.extend_from_slice(&e.weight_bps.to_be_bytes());
    }
    buf.extend_from_slice(&(initial.len() as u32).to_be_bytes());
    for (k, v) in initial {
        push_str(&mut buf, k);
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.extend_from_slice(&(interventions.len() as u32).to_be_bytes());
    for (k, v) in interventions {
        push_str(&mut buf, k);
        buf.extend_from_slice(&v.to_be_bytes());
    }
    push_str(&mut buf, target);
    Digest32::blake3(SCM_SCENARIO_DOMAIN, &buf)
}

fn hash_forecast(
    engine_id: &str,
    scenario_digest: Digest32,
    target: &str,
    predicted_value_bps: i64,
    values: &BTreeMap<String, i64>,
) -> Digest32 {
    let mut buf = Vec::new();
    push_str(&mut buf, engine_id);
    buf.extend_from_slice(&scenario_digest.0);
    push_str(&mut buf, target);
    buf.extend_from_slice(&predicted_value_bps.to_be_bytes());
    buf.extend_from_slice(&(values.len() as u32).to_be_bytes());
    for (k, v) in values {
        push_str(&mut buf, k);
        buf.extend_from_slice(&v.to_be_bytes());
    }
    Digest32::blake3(SCM_FORECAST_DOMAIN, &buf)
}
