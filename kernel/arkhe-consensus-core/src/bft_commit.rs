//! Veredito de finalidade indexado por `(height, round, block_id)` a partir de
//! um lote de precommits canônicos assinados.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::canonical_vote::{CanonicalVote, VoteType, CANONICAL_CHAIN_ID};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitVerdict {
    Commit {
        height: u64,
        round: u32,
        block_id: [u8; 32],
        voting_power: u64,
    },
    QuorumAbsent {
        height: u64,
        max_power: u64,
        needed: u64,
    },
    /// Dois `block_id` distintos atingiram estritamente mais de 2/3 do poder total
    /// de validadores na mesma tupla `(height, round)`.
    Equivocation {
        height: u64,
        round: u32,
        conflicting: Vec<[u8; 32]>,
    },
    InvalidVote {
        reason: String,
    },
}

pub fn total_validator_power(validator_power: &HashMap<String, u64>) -> u64 {
    validator_power.values().copied().sum()
}

fn strictly_more_than_two_thirds(power: u64, total: u64) -> bool {
    total > 0 && power.saturating_mul(3) > total.saturating_mul(2)
}

fn needed_power(total: u64) -> u64 {
    total
        .saturating_mul(2)
        .checked_div(3)
        .unwrap_or(0)
        .saturating_add(1)
}

/// Verifica assinaturas e agrega poder de voto por `(height, round, block_id)` para precommits.
///
/// A deduplicação ocorre por `(height, round, part)`, permitindo que validadores avancem
/// de rodada após um split em rodada 0 sem colisão com votos de rodadas anteriores.
pub fn bft_commit<F>(
    votes: &[CanonicalVote],
    signatures: &[Vec<u8>],
    validator_power: &HashMap<String, u64>,
    verify_sig: F,
) -> CommitVerdict
where
    F: Fn(&CanonicalVote, &[u8]) -> bool,
{
    if votes.len() != signatures.len() {
        return CommitVerdict::InvalidVote {
            reason: "votes/signatures length mismatch".into(),
        };
    }

    let total_network = total_validator_power(validator_power);
    if total_network == 0 {
        return CommitVerdict::InvalidVote {
            reason: "empty validator set".into(),
        };
    }

    let mut seen_parts: HashSet<(u64, u32, String)> = HashSet::new();
    // height -> round -> block_id -> voting_power
    let mut by_height_round: BTreeMap<u64, BTreeMap<u32, HashMap<[u8; 32], u64>>> = BTreeMap::new();
    let mut max_height = 0u64;
    let mut any_precommit = false;

    for (vote, sig) in votes.iter().zip(signatures.iter()) {
        if vote.chain_id != CANONICAL_CHAIN_ID {
            return CommitVerdict::InvalidVote {
                reason: "wrong chain_id".into(),
            };
        }
        if vote.part.is_empty() {
            return CommitVerdict::InvalidVote {
                reason: "missing part".into(),
            };
        }
        if !verify_sig(vote, sig) {
            return CommitVerdict::InvalidVote {
                reason: "bad signature".into(),
            };
        }
        if vote.vote_type != VoteType::Precommit {
            continue;
        }
        any_precommit = true;
        let power = *validator_power.get(&vote.part).unwrap_or(&0);
        if power == 0 {
            return CommitVerdict::InvalidVote {
                reason: format!("non-validator part: {}", vote.part),
            };
        }
        let key = (vote.height, vote.round, vote.part.clone());
        if !seen_parts.insert(key) {
            return CommitVerdict::InvalidVote {
                reason: format!(
                    "duplicate part at height {} round {}: {}",
                    vote.height, vote.round, vote.part
                ),
            };
        }
        max_height = max_height.max(vote.height);
        let Some(block_id) = vote.block_id else {
            continue;
        };
        *by_height_round
            .entry(vote.height)
            .or_default()
            .entry(vote.round)
            .or_default()
            .entry(block_id)
            .or_insert(0) += power;
    }

    if !any_precommit {
        return CommitVerdict::QuorumAbsent {
            height: max_height,
            max_power: 0,
            needed: needed_power(total_network),
        };
    }

    let Some((&height, rounds)) = by_height_round.iter().next_back() else {
        return CommitVerdict::QuorumAbsent {
            height: max_height,
            max_power: 0,
            needed: needed_power(total_network),
        };
    };

    let mut best_commit: Option<(u32, [u8; 32], u64)> = None;
    let mut max_power = 0u64;

    for (&round, blocks) in rounds {
        let mut quorum_hits: Vec<([u8; 32], u64)> = blocks
            .iter()
            .filter(|(_, stake)| strictly_more_than_two_thirds(**stake, total_network))
            .map(|(id, stake)| (*id, *stake))
            .collect();

        if quorum_hits.len() > 1 {
            quorum_hits.sort_by_key(|(id, _)| *id);
            return CommitVerdict::Equivocation {
                height,
                round,
                conflicting: quorum_hits.iter().map(|(id, _)| *id).collect(),
            };
        }

        if let Some((block_id, voting_power)) = quorum_hits.pop() {
            best_commit = Some((round, block_id, voting_power));
        }

        if let Some(round_max) = blocks.values().copied().max() {
            max_power = max_power.max(round_max);
        }
    }

    if let Some((round, block_id, voting_power)) = best_commit {
        return CommitVerdict::Commit {
            height,
            round,
            block_id,
            voting_power,
        };
    }

    CommitVerdict::QuorumAbsent {
        height,
        max_power,
        needed: needed_power(total_network),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_vote(part: &str, h: u64, r: u32, bid: [u8; 32]) -> CanonicalVote {
        CanonicalVote::new(part, h, r, Some(bid), 1_000, VoteType::Precommit)
    }

    fn power_4() -> HashMap<String, u64> {
        [
            ("v1".into(), 1),
            ("v2".into(), 1),
            ("v3".into(), 1),
            ("v4".into(), 1),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn round_zero_split_recovers_in_round_one() {
        let block_a = [0xAA; 32];
        let block_b = [0xBB; 32];
        let votes = vec![
            // Round 0 split: 2 for A, 2 for B -> no quorum
            mk_vote("v1", 5, 0, block_a),
            mk_vote("v2", 5, 0, block_a),
            mk_vote("v3", 5, 0, block_b),
            mk_vote("v4", 5, 0, block_b),
            // Round 1 view-change: 3 for A -> quorum achieved!
            mk_vote("v1", 5, 1, block_a),
            mk_vote("v2", 5, 1, block_a),
            mk_vote("v3", 5, 1, block_a),
        ];
        let sigs = vec![b"ok".to_vec(); votes.len()];
        let verdict = bft_commit(&votes, &sigs, &power_4(), |_, s| s == b"ok");
        assert_eq!(
            verdict,
            CommitVerdict::Commit {
                height: 5,
                round: 1,
                block_id: block_a,
                voting_power: 3,
            }
        );
    }

    #[test]
    fn cross_round_votes_do_not_combine_into_false_quorum() {
        let block_a = [0xAA; 32];
        let votes = vec![
            mk_vote("v1", 5, 0, block_a),
            mk_vote("v2", 5, 0, block_a),
            mk_vote("v3", 5, 1, block_a),
        ];
        let sigs = vec![b"ok".to_vec(); votes.len()];
        let verdict = bft_commit(&votes, &sigs, &power_4(), |_, s| s == b"ok");
        assert_eq!(
            verdict,
            CommitVerdict::QuorumAbsent {
                height: 5,
                max_power: 2,
                needed: 3,
            }
        );
    }
}
