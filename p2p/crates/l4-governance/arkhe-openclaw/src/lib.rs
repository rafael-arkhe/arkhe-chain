pub mod bft;
pub mod gate;
pub mod pipeline;
pub mod proposal;
pub mod reputation;
pub mod rsi;

pub use arkhe_ann_spec;
pub use arkhe_consensus_core;
pub use arkhe_core as arkhe_p2p_core;
pub use arkhe_crypto;
pub use arkhe_crypto::{GatewayTrustPolicy, GatewayTrustRoot};
pub use arkhe_rsi_verifier;
pub use arkhe_rsi_verifier::{
    CanonicalRsiVerifier, EnvelopeAttestation, RsiEvidenceVerifier, RsiVerifierError,
    SignedRsiEvidenceEnvelope,
};
pub use bft::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftOperationalEnvelope, BftRoundState,
    BftVote, EquivocationProof, QuorumCertificate, ValidatorSet, DEFAULT_MAX_ROUND_LATENCY_MS,
};
pub use gate::{
    GovernanceExecutionGate, GovernanceExecutionPermit, GovernanceGateError,
    GovernanceVerificationContext, HumanQuorumAttestation, HumanQuorumRegistry,
    InMemoryReplayStore, ProposalScope, ReplayProtectionStore, SignedGovernanceEnvelope,
    DEFAULT_ATTESTATION_MAX_AGE_SECS, DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
    DEFAULT_MAX_ATTESTATION_AGE_SECS, SIGNED_GOVERNANCE_ENVELOPE_DOMAIN,
    SIGNED_GOVERNANCE_ENVELOPE_RECEIPT_DOMAIN, SIGNED_GOVERNANCE_ENVELOPE_VERSION,
};
pub use pipeline::{
    L4GovernancePipeline, L4PipelineError, PipelineMemoryLimits,
    DEFAULT_MAX_ADMITTED_PROPOSALS_PER_EPOCH, DEFAULT_MAX_APPLIED_REPUTATION_PROOFS_PER_EPOCH,
    DEFAULT_MAX_PEER_TELEMETRY_SAMPLES, MAX_ALLOWED_ADMITTED_PROPOSALS_PER_EPOCH,
    MAX_ALLOWED_APPLIED_REPUTATION_PROOFS_PER_EPOCH, MAX_ALLOWED_PEER_TELEMETRY_SAMPLES,
    MAX_PEER_TELEMETRY_SAMPLES,
};
pub use proposal::{ProposalVerdict, SelfImprovementProposal};
pub use reputation::{
    compute_reputation_bps, AgentReputation, AgentReputationTracker, PeerTelemetrySample,
    ReputationError, ReputationProofKind, ReputationSnapshot, SignedReputationClaim,
    ValidatorPubkey, VerifiedReputationProof, DEFAULT_MIN_VALIDATOR_BOND,
    DEFAULT_MIN_VALIDATOR_REPUTATION_BPS, DEFAULT_PROBATION_EPOCHS, MAX_REPUTATION_BPS,
    REPUTATION_PROOF_DOMAIN, REPUTATION_SNAPSHOT_DOMAIN,
};
