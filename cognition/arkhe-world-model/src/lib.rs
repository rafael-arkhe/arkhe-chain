#![forbid(unsafe_code)]

use arkhe_cognition_sdk::Digest32;

pub mod simulator;
pub use simulator::{
    CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator, SimulationError, SimulationOutcome, DEFAULT_MINIMUM_SAMPLES,
};

#[derive(Debug)]
pub struct Forecast {
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
    pub uncertainty_bps: u16,
}
