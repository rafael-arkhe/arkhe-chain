pub mod bft;
pub mod gate;
pub mod proposal;
pub mod reputation;

pub use bft::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftRoundState, BftVote, EquivocationProof,
    QuorumCertificate, ValidatorSet,
};
pub use gate::{
    GovernanceExecutionGate, GovernanceExecutionPermit, GovernanceGateError,
    HumanQuorumAttestation, HumanQuorumRegistry, ProposalScope, ScopeClassificationPolicy,
    SignedGovernanceEnvelope, DEFAULT_ATTESTATION_MAX_AGE_SECS,
    DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS, DEFAULT_MAX_ATTESTATION_AGE_SECS,
};
pub use proposal::{ProposalVerdict, SelfImprovementProposal};
pub use reputation::{
    AgentReputation, AgentReputationTracker, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
    GENESIS_VALIDATOR_INITIAL_INFERENCES, MAX_REPUTATION_BPS, REPUTATION_PRIOR_WEIGHT,
};
