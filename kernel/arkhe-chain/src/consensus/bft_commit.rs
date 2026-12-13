//! Round-keyed finality verdict `(height, round, block_id)` from signed canonical
//! precommits, delegated to `arkhe-consensus-core`.

pub use arkhe_consensus_core::bft_commit::{bft_commit, total_validator_power, CommitVerdict};
