//! CometBFT-style canonical votes, round-keyed quorum aggregation (C2),
//! view-change driver, and canonical `QuorumCertificate` verification backed
//! by `arkhe-consensus-core`.

pub mod bft_commit;
pub mod canonical_vote;
pub mod precommit_bridge;

pub use arkhe_consensus_core::{
    CertifiedVote, ConsensusCoreError, EquivocationEvidence, QuorumCertificate, SlashRecord,
    ValidatorRegistry, ValidatorSet, ViewChangeConfig, ViewChangeDriver,
};
pub use bft_commit::{bft_commit, total_validator_power, CommitVerdict};
pub use canonical_vote::{CanonicalVote, VoteType, CANONICAL_CHAIN_ID};
pub use precommit_bridge::{commit_verdict_from_precommits, precommit_to_canonical_vote};
