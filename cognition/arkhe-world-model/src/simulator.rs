//! Deterministic structural causal graph and discrete state-transition simulator.
//! Operates strictly over immutable `EvidenceReader` snapshots with zero network,
//! filesystem, signing, or authorization capability (ADR-001).

use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_VARIABLES: usize = 128;
pub const MAX_HORIZON_STEPS: u16 = 64;
pub const MAX_SCENARIO_BYTES: usize = 65_536;
pub const MAX_RESIDUAL_SAMPLES: usize = 4_096;

/// Linear structural equation over parent variables using checked integer arithmetic:
/// `next = clamp((bias + sum(weight_i * parent_i)) / divisor, min, max)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralEquation {
    pub weights: Vec<(String, i64)>,
    pub bias: i64,
    pub divisor: i64,
}

/// A single discrete variable in a structural causal graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalVariable {
    pub name: String,
    pub baseline: i64,
    pub min: i64,
    pub max: i64,
    #[serde(default)]
    pub equation: Option<StructuralEquation>,
}

/// Pearl-style `do(variable = value)` intervention that severs incoming causal edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intervention {
    pub variable: String,
    pub value: i64,
}

/// Deterministic causal simulation scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalScenario {
    pub variables: Vec<CausalVariable>,
    #[serde(default)]
    pub interventions: Vec<Intervention>,
    pub horizon_steps: u16,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
    #[serde(default)]
    pub empirical_residuals_bps: Vec<u16>,
}

/// Deterministic outcome of simulating baseline vs. intervened discrete state trajectories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationOutcome {
    pub topological_order: Vec<String>,
    pub baseline_state: BTreeMap<String, i64>,
    pub intervened_state: BTreeMap<String, i64>,
    pub causal_effects: BTreeMap<String, i64>,
    pub steps_executed: u16,
    pub affected_nodes: u32,
    pub max_causal_depth: u32,
    pub verified_evidence_count: u32,
    pub uncertainty_bps: u16,
    pub confidence_bps: u16,
    pub scenario_digest: Digest32,
    pub outcome_digest: Digest32,
}

struct CanonicalProjection(Value);

impl CanonicalEncode for CanonicalProjection {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:WORLD:CAUSAL-PROJECTION:v1\0";

    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

/// Computes a canonical digest for a `CausalScenario`.
pub fn scenario_digest(scenario: &CausalScenario) -> Result<Digest32, &'static str> {
    let val = serde_json::to_value(scenario).map_err(|_| "scenario serialization failed")?;
    Ok(CanonicalProjection(json!({
        "schema": 1,
        "scenario": val,
    }))
    .object_digest())
}

/// Parses a scenario payload into a `CausalScenario`, rejecting empty, oversized,
/// NUL-containing, invalid-UTF-8, or malformed JSON inputs.
pub fn parse_scenario(bytes: &[u8]) -> Result<CausalScenario, &'static str> {
    if bytes.is_empty() {
        return Err("empty scenario payload");
    }
    if bytes.len() > MAX_SCENARIO_BYTES {
        return Err("scenario payload exceeds byte budget");
    }
    if bytes.contains(&0) {
        return Err("scenario payload contains NUL byte");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "scenario payload is not valid UTF-8")?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("blank scenario payload");
    }
    if trimmed.starts_with('{') {
        let scenario: CausalScenario =
            serde_json::from_str(trimmed).map_err(|_| "malformed causal scenario JSON")?;
        return Ok(scenario);
    }
    // Deterministic 3-node structural causal chain derived from a non-empty descriptor.
    // Allows structured simulation for compact text descriptors without static hashing.
    let seed = Digest32::blake3(b"AKG:WORLD:DESCRIPTOR-SEED:v1\0", trimmed.as_bytes());
    let base_input = i64::from(seed.0[0] % 40) + 10;
    let delta = i64::from((seed.0[1] % 25) + 5);
    let weight_mid = i64::from((seed.0[2] % 3) + 1);
    let weight_out = i64::from((seed.0[3] % 4) + 1);
    let horizon = u16::from((seed.0[4] % 4) + 1);
    let residual = u16::from(seed.0[5] % 20) * 100 + 400; // 400..=2300 bps
    Ok(CausalScenario {
        variables: vec![
            CausalVariable {
                name: "stimulus".into(),
                baseline: base_input,
                min: 0,
                max: 1_000,
                equation: None,
            },
            CausalVariable {
                name: "mediator".into(),
                baseline: base_input * weight_mid,
                min: 0,
                max: 10_000,
                equation: Some(StructuralEquation {
                    weights: vec![("stimulus".into(), weight_mid)],
                    bias: 5,
                    divisor: 1,
                }),
            },
            CausalVariable {
                name: "outcome".into(),
                baseline: base_input * weight_mid * weight_out,
                min: 0,
                max: 100_000,
                equation: Some(StructuralEquation {
                    weights: vec![("mediator".into(), weight_out), ("stimulus".into(), 1)],
                    bias: 0,
                    divisor: 2,
                }),
            },
        ],
        interventions: vec![Intervention {
            variable: "stimulus".into(),
            value: base_input + delta,
        }],
        horizon_steps: horizon,
        evidence_refs: vec![],
        empirical_residuals_bps: vec![residual],
    })
}

/// Validates and executes a deterministic structural causal simulation over an immutable
/// `EvidenceReader` snapshot, returning both the `SimulationOutcome` and an auditable
/// `WorkerExecutionRecord` proposal (ADR-001: no execution or signing authority).
pub fn simulate_causal(
    scenario: &CausalScenario,
    evidence: &EvidenceReader,
) -> Result<(SimulationOutcome, WorkerExecutionRecord), &'static str> {
    if scenario.variables.is_empty() || scenario.variables.len() > MAX_VARIABLES {
        return Err("invalid variable count");
    }
    if scenario.horizon_steps == 0 || scenario.horizon_steps > MAX_HORIZON_STEPS {
        return Err("invalid horizon_steps");
    }
    if scenario.empirical_residuals_bps.len() > MAX_RESIDUAL_SAMPLES {
        return Err("too many empirical residual samples");
    }
    for &r in &scenario.empirical_residuals_bps {
        if r > 10_000 {
            return Err("empirical residual out of range");
        }
    }

    // Verify all declared evidence references exist in the immutable snapshot.
    let mut seen_evidence = BTreeSet::new();
    let mut verified_refs = Vec::with_capacity(scenario.evidence_refs.len());
    for &ev_ref in &scenario.evidence_refs {
        if ev_ref == Digest32::ZERO {
            return Err("zero evidence reference");
        }
        if evidence.get(ev_ref).is_none() {
            return Err("missing scenario evidence in snapshot");
        }
        if seen_evidence.insert(ev_ref.0) {
            verified_refs.push(ev_ref);
        }
    }

    // Validate variables and build index map.
    let mut vars_by_name: BTreeMap<&str, &CausalVariable> = BTreeMap::new();
    for var in &scenario.variables {
        let name = var.name.as_str();
        if name.is_empty() || name != name.trim() {
            return Err("invalid variable name");
        }
        if var.min > var.max {
            return Err("variable min exceeds max");
        }
        if var.baseline < var.min || var.baseline > var.max {
            return Err("variable baseline out of bounds");
        }
        if vars_by_name.insert(name, var).is_some() {
            return Err("duplicate variable name");
        }
    }

    // Validate structural equations and build DAG adjacency / in-degree tables.
    let mut in_degree: BTreeMap<&str, usize> = vars_by_name.keys().map(|&k| (k, 0usize)).collect();
    let mut children: BTreeMap<&str, BTreeSet<&str>> =
        vars_by_name.keys().map(|&k| (k, BTreeSet::new())).collect();

    for (&name, var) in &vars_by_name {
        if let Some(eq) = &var.equation {
            if eq.divisor <= 0 {
                return Err("structural equation divisor must be positive");
            }
            if eq.weights.is_empty() {
                return Err("structural equation requires at least one parent weight");
            }
            let mut seen_parents = BTreeSet::new();
            for (parent, _) in &eq.weights {
                let p = parent.as_str();
                if p == name {
                    return Err("causal graph contains a self-loop");
                }
                if !vars_by_name.contains_key(p) {
                    return Err("structural equation references unknown parent");
                }
                if !seen_parents.insert(p) {
                    return Err("duplicate parent in structural equation");
                }
                children.get_mut(p).expect("parent exists").insert(name);
                *in_degree.get_mut(name).expect("node exists") += 1;
            }
        }
    }

    // Kahn's topological sort with deterministic lexicographical tie-breaking.
    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&name, &deg)| (deg == 0).then_some(name))
        .collect();
    let mut topo: Vec<&str> = Vec::with_capacity(vars_by_name.len());
    let mut depth: BTreeMap<&str, u32> = vars_by_name.keys().map(|&k| (k, 0u32)).collect();

    while let Some(&node) = ready.iter().next() {
        ready.remove(node);
        topo.push(node);
        let node_depth = depth[node];
        for &child in &children[node] {
            let entry = depth.get_mut(child).expect("child exists");
            if node_depth + 1 > *entry {
                *entry = node_depth + 1;
            }
            let deg = in_degree.get_mut(child).expect("child exists");
            *deg -= 1;
            if *deg == 0 {
                ready.insert(child);
            }
        }
    }
    if topo.len() != vars_by_name.len() {
        return Err("causal graph contains a cycle");
    }

    // Validate interventions (do-calculus overrides).
    let mut intervention_map: BTreeMap<&str, i64> = BTreeMap::new();
    for iv in &scenario.interventions {
        let name = iv.variable.as_str();
        let var = vars_by_name
            .get(name)
            .ok_or("intervention references unknown variable")?;
        if iv.value < var.min || iv.value > var.max {
            return Err("intervention value out of variable bounds");
        }
        if intervention_map.insert(name, iv.value).is_some() {
            return Err("duplicate intervention target");
        }
    }

    // Execute discrete rollouts for baseline (no intervention) and intervened worlds.
    let baseline_state = rollout(
        &topo,
        &vars_by_name,
        &BTreeMap::new(),
        scenario.horizon_steps,
    )?;
    let intervened_state = rollout(
        &topo,
        &vars_by_name,
        &intervention_map,
        scenario.horizon_steps,
    )?;

    let mut causal_effects = BTreeMap::new();
    let mut affected_nodes = 0u32;
    for &name in &topo {
        let base_val = baseline_state[name];
        let int_val = intervened_state[name];
        let delta = int_val
            .checked_sub(base_val)
            .ok_or("causal effect delta overflow")?;
        if delta != 0 {
            affected_nodes += 1;
        }
        causal_effects.insert(name.to_owned(), delta);
    }

    // Compute reachable causal depth from intervened nodes (or full graph depth if none).
    let max_causal_depth = if intervention_map.is_empty() {
        depth.values().copied().max().unwrap_or(0)
    } else {
        compute_intervention_depth(&intervention_map, &children)
    };

    let verified_evidence_count = verified_refs.len() as u32;
    let uncertainty_bps = compute_empirical_uncertainty_bps(
        &scenario.empirical_residuals_bps,
        verified_evidence_count,
        affected_nodes,
        max_causal_depth,
        scenario.horizon_steps,
    );
    let confidence_bps = 10_000u16.saturating_sub(uncertainty_bps);

    let scen_digest = scenario_digest(scenario)?;
    let topo_owned: Vec<String> = topo.iter().map(|&s| s.to_owned()).collect();
    let outcome_digest = CanonicalProjection(json!({
        "schema": 1,
        "input_digest": scen_digest,
        "topological_order": topo_owned,
        "baseline_state": baseline_state,
        "intervened_state": intervened_state,
        "causal_effects": causal_effects,
        "steps_executed": scenario.horizon_steps,
        "verified_evidence_count": verified_evidence_count,
        "uncertainty_bps": uncertainty_bps,
    }))
    .object_digest();

    let outcome = SimulationOutcome {
        topological_order: topo_owned,
        baseline_state,
        intervened_state,
        causal_effects,
        steps_executed: scenario.horizon_steps,
        affected_nodes,
        max_causal_depth,
        verified_evidence_count,
        uncertainty_bps,
        confidence_bps,
        scenario_digest: scen_digest,
        outcome_digest,
    };

    let note = format!(
        "deterministic SCM rollout ({} vars, {} steps, {} affected, {} evidence refs); empirical uncertainty {} bps; proposal only",
        scenario.variables.len(),
        scenario.horizon_steps,
        affected_nodes,
        verified_evidence_count,
        uncertainty_bps,
    );

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-world-model".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: scen_digest,
        output_digest: outcome_digest,
        evidence_refs: verified_refs,
        confidence_bps: Some(confidence_bps),
        uncertainty_note: Some(note),
        execution_id: format!("world:{}", outcome_digest.to_hex()),
    };

    Ok((outcome, record))
}

fn rollout(
    topo: &[&str],
    vars: &BTreeMap<&str, &CausalVariable>,
    interventions: &BTreeMap<&str, i64>,
    horizon_steps: u16,
) -> Result<BTreeMap<String, i64>, &'static str> {
    let mut state: BTreeMap<String, i64> = topo
        .iter()
        .map(|&name| {
            let init = interventions
                .get(name)
                .copied()
                .unwrap_or(vars[name].baseline);
            (name.to_owned(), init)
        })
        .collect();

    for _ in 0..horizon_steps {
        for &name in topo {
            if let Some(&forced) = interventions.get(name) {
                state.insert(name.to_owned(), forced);
                continue;
            }
            let var = vars[name];
            if let Some(eq) = &var.equation {
                let mut acc: i128 = i128::from(eq.bias);
                for (parent, weight) in &eq.weights {
                    let p_val = i128::from(state[parent.as_str()]);
                    let term = p_val
                        .checked_mul(i128::from(*weight))
                        .ok_or("structural equation multiplication overflow")?;
                    acc = acc
                        .checked_add(term)
                        .ok_or("structural equation addition overflow")?;
                }
                let quotient = acc / i128::from(eq.divisor);
                let clamped = quotient.clamp(i128::from(var.min), i128::from(var.max)) as i64;
                state.insert(name.to_owned(), clamped);
            }
        }
    }
    Ok(state)
}

fn compute_intervention_depth(
    interventions: &BTreeMap<&str, i64>,
    children: &BTreeMap<&str, BTreeSet<&str>>,
) -> u32 {
    let mut max_d = 0u32;
    let mut visited: BTreeMap<&str, u32> = BTreeMap::new();
    let mut queue: VecDeque<(&str, u32)> = VecDeque::new();
    for &start in interventions.keys() {
        visited.insert(start, 0);
        queue.push_back((start, 0));
    }
    while let Some((node, d)) = queue.pop_front() {
        if d > max_d {
            max_d = d;
        }
        if let Some(kids) = children.get(node) {
            for &kid in kids {
                let next_d = d + 1;
                if visited.get(kid).is_none_or(|&prev| next_d > prev) {
                    visited.insert(kid, next_d);
                    queue.push_back((kid, next_d));
                }
            }
        }
    }
    max_d
}

fn compute_empirical_uncertainty_bps(
    residuals: &[u16],
    verified_evidence_count: u32,
    affected_nodes: u32,
    max_causal_depth: u32,
    horizon_steps: u16,
) -> u16 {
    // Structural epistemic component scales with propagation depth, horizon, and affected nodes.
    let structural = u64::from(horizon_steps) * 120
        + u64::from(max_causal_depth) * 250
        + u64::from(affected_nodes) * 150;

    // Empirical residual component: mean residual + half-range dispersion.
    let empirical = if residuals.is_empty() {
        1_800u64
    } else {
        let sum: u64 = residuals.iter().map(|&r| u64::from(r)).sum();
        let mean = sum / (residuals.len() as u64);
        let min_r = residuals.iter().copied().min().unwrap_or(0);
        let max_r = residuals.iter().copied().max().unwrap_or(0);
        let half_range = u64::from(max_r - min_r) / 2;
        mean + half_range
    };

    // Verified EvidenceReader records reduce epistemic uncertainty deterministically.
    // Factor = 1000 / (1000 + 250 * evidence_count) applied to the structural component.
    let denom = 1_000u64 + u64::from(verified_evidence_count) * 250;
    let adjusted_structural = (structural * 1_000) / denom;

    let total = adjusted_structural.saturating_add(empirical);
    total.clamp(50, 9_950) as u16
}
