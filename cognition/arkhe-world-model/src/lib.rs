#![forbid(unsafe_code)]

pub mod scm;
pub mod simulator;
pub use simulator::{
    CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator, SimulationError, SimulationOutcome,
};

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceReader};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forecast {
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
    pub uncertainty_bps: u16,
    pub rejected: bool,
    pub causal_effects: BTreeMap<String, i64>,
}

/// Validates and simulates a scenario payload against a host-authenticated `EvidenceReader`.
pub fn try_simulate(
    scenario: &[u8],
    evidence: &EvidenceReader,
) -> Result<(Forecast, scm::SimulationOutcome, WorkerExecutionRecord), &'static str> {
    let parsed = scm::parse_scenario(scenario)?;
    let (outcome, record) = scm::simulate_causal(&parsed, evidence)?;
    let forecast = Forecast {
        scenario_digest: outcome.scenario_digest,
        forecast_digest: outcome.outcome_digest,
        uncertainty_bps: outcome.uncertainty_bps,
        rejected: false,
        causal_effects: outcome.causal_effects.clone(),
    };
    Ok((forecast, outcome, record))
}

/// Executes deterministic causal simulation for `scenario` without external authority.
/// Malformed inputs fail closed with `rejected = true` and `uncertainty_bps = 10_000`.
pub fn simulate(scenario: &[u8]) -> (Forecast, WorkerExecutionRecord) {
    let empty_reader =
        EvidenceReader::from_snapshot(Vec::new()).expect("empty snapshot is always valid");
    match try_simulate(scenario, &empty_reader) {
        Ok((forecast, _outcome, record)) => (forecast, record),
        Err(reason) => {
            let scenario_digest = Digest32::blake3(b"AKG:WORLD:SCENARIO-REJECTED:v1\0", scenario);
            let mut rejected_preimage = scenario_digest.0.to_vec();
            rejected_preimage.extend_from_slice(reason.as_bytes());
            let forecast_digest =
                Digest32::blake3(b"AKG:WORLD:FORECAST-REJECTED:v1\0", &rejected_preimage);
            let forecast = Forecast {
                scenario_digest,
                forecast_digest,
                uncertainty_bps: 10_000,
                rejected: true,
                causal_effects: BTreeMap::new(),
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
                uncertainty_note: Some(format!("rejected malformed scenario: {reason}")),
                execution_id: format!("world:{}", forecast_digest.to_hex()),
            };
            (forecast, record)
        }
    }
}
