#![forbid(unsafe_code)]

use arkhe_cognition_sdk::Digest32;

pub mod simulator;
pub use simulator::{
    is_d_separated, verify_backdoor_adjustment, BackdoorCheckResult, CapabilityTier,
    CausalAlgorithmCardMetadata, CausalEdge, CausalGraph, CausalScenario, CausalSimulator,
    DerivedEpistemicState, EpistemicTier, Intervention, LinearScmBaselineSimulator,
    SimulationError, SimulationOutcome, AACA_CAUSAL_ALGORITHM_ID, DEFAULT_MINIMUM_SAMPLES,
};

#[derive(Debug)]
pub struct Forecast {
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
    pub uncertainty_bps: u16,
}
