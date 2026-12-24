#![forbid(unsafe_code)]

use arkhe_cognition_sdk::Digest32;

pub mod simulator;
pub use simulator::{
    is_d_separated, verify_backdoor_adjustment, BackdoorCheckResult, CapabilityTier,
    CausalAlgorithmCardMetadata, CausalEdge, CausalGraph, CausalMechanismSignature, CausalScenario,
    CausalSimulator, CausalTaskEmbedding, DerivedEpistemicState, DistributionDistance,
    EpistemicTier, Intervention, LinearScmBaselineSimulator, SimulationError, SimulationOutcome,
    TrainingTaskDistribution, AACA_CAUSAL_ALGORITHM_ID, CAUSAL_TASK_EMBEDDING_DOMAIN,
    CAUSAL_TASK_GRAPH_DOMAIN, DEFAULT_MINIMUM_SAMPLES, TRAINING_TASK_DISTRIBUTION_DOMAIN,
};

#[derive(Debug)]
pub struct Forecast {
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
    pub uncertainty_bps: u16,
}
