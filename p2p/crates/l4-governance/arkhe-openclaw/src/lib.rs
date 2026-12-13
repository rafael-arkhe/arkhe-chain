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
    HumanQuorumAttestation, HumanQuorumRegistry, ProposalScope, SignedGovernanceEnvelope,
    DEFAULT_MAX_ATTESTATION_AGE_SECS, HUMAN_QUORUM_ATTESTATION_DOMAIN,
    HUMAN_QUORUM_REGISTRY_DOMAIN, SIGNED_GOVERNANCE_ENVELOPE_DOMAIN,
    SIGNED_GOVERNANCE_ENVELOPE_VERSION,
};
pub use proposal::{ProposalVerdict, SelfImprovementProposal};
pub use reputation::{
    AgentReputation, AgentReputationTracker, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
    MAX_REPUTATION_BPS,
};
