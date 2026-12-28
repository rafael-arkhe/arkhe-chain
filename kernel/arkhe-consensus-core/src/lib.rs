//! Camada compartilhada de certificação de consenso (`arkhe-consensus-core`).
//!
//! Unifica votos canônicos indexados por rodada, apuração `bft_commit` por
//! `(height, round, block_id)`, motorista de troca de visão (`ViewChangeDriver`),
//! verificação canônica de `QuorumCertificate` e `ValidatorRegistry` com
//! onboarding caucionado e slashing de época.

pub mod bft_commit;
pub mod canonical_vote;
pub mod quorum_cert;
pub mod registry;
pub mod view_change;

pub use bft_commit::{bft_commit, total_validator_power, CommitVerdict};
pub use canonical_vote::{CanonicalVote, VoteType, CANONICAL_CHAIN_ID};
pub use quorum_cert::{
    bft_quorum_threshold, CertifiedVote, ConsensusCoreError, QuorumCertificate, ValidatorSet,
};
pub use registry::{
    BondedValidator, EquivocationEvidence, SlashRecord, ValidatorRegistry,
    CONSERVATIVE_INITIAL_REPUTATION_BPS, MAX_REPUTATION_BPS,
};
pub use view_change::{ViewChangeConfig, ViewChangeDriver};
