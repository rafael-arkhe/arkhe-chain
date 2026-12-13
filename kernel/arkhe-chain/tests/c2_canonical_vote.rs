//! Falsifiers for C2 canonical votes, quorum commit and attestation rotation.

mod common;

use std::collections::HashMap;

use arkhe_chain::{
    bft_commit, check_rotation, encode_block, sign_precommit, ArkheNode, CanonicalVote, ChainError,
    CommitVerdict, Precommit, RotationOutcome, Validator, VoteType, CHAIN_ID, GENESIS_ACCOUNT,
    MAX_LEAVES,
};

fn mk_vote(part: &str, h: u64, bid: [u8; 32], vt: VoteType) -> CanonicalVote {
    CanonicalVote::new(part, h, 1, Some(bid), 1_000_000, vt)
}

fn accepts_sig(_v: &CanonicalVote, sig: &[u8]) -> bool {
    sig == b"ok"
}

fn power_1_1_1() -> HashMap<String, u64> {
    [("a".into(), 1), ("b".into(), 1), ("c".into(), 1)]
        .into_iter()
        .collect()
}

#[test]
fn c2_quorum_two_thirds_commits() {
    let bid = [7u8; 32];
    let votes = vec![
        mk_vote("a", 10, bid, VoteType::Precommit),
        mk_vote("b", 10, bid, VoteType::Precommit),
        mk_vote("c", 10, bid, VoteType::Precommit),
    ];
    let sigs = vec![b"ok".to_vec(); 3];
    let verdict = bft_commit(&votes, &sigs, &power_1_1_1(), accepts_sig);
    assert!(matches!(verdict, CommitVerdict::Commit { height: 10, .. }));
}

#[test]
fn c2_below_quorum_returns_absent_not_commitgap() {
    let bid = [7u8; 32];
    let votes = vec![mk_vote("a", 10, bid, VoteType::Precommit)];
    let sigs = vec![b"ok".to_vec()];
    let verdict = bft_commit(&votes, &sigs, &power_1_1_1(), accepts_sig);
    assert!(matches!(
        verdict,
        CommitVerdict::QuorumAbsent { height: 10, .. }
    ));
}

#[test]
fn c2_duplicate_part_conflicting_precommits_are_invalid() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    let power = [("a".into(), 2u64), ("b".into(), 2u64)]
        .into_iter()
        .collect();
    let votes = vec![
        mk_vote("a", 10, a, VoteType::Precommit),
        mk_vote("a", 10, b, VoteType::Precommit),
        mk_vote("b", 10, a, VoteType::Precommit),
        mk_vote("b", 10, b, VoteType::Precommit),
    ];
    let sigs = vec![b"ok".to_vec(); 4];
    let verdict = bft_commit(&votes, &sigs, &power, accepts_sig);
    assert!(matches!(verdict, CommitVerdict::InvalidVote { .. }));
}

#[test]
fn c2_wrong_chain_id_invalidates() {
    let mut v = mk_vote("a", 10, [7u8; 32], VoteType::Precommit);
    v.chain_id = "other-chain".into();
    let verdict = bft_commit(&[v], &[b"ok".to_vec()], &power_1_1_1(), accepts_sig);
    assert!(matches!(verdict, CommitVerdict::InvalidVote { .. }));
}

#[test]
fn c2_missing_part_invalidates() {
    let v = mk_vote("", 10, [7u8; 32], VoteType::Precommit);
    let verdict = bft_commit(&[v], &[b"ok".to_vec()], &power_1_1_1(), accepts_sig);
    assert!(matches!(verdict, CommitVerdict::InvalidVote { .. }));
}

#[test]
fn c2_non_validator_part_invalidates() {
    let v = mk_vote("z", 10, [7u8; 32], VoteType::Precommit);
    let verdict = bft_commit(&[v], &[b"ok".to_vec()], &power_1_1_1(), accepts_sig);
    assert!(matches!(verdict, CommitVerdict::InvalidVote { .. }));
}

#[test]
fn c2_prevote_does_not_commit() {
    let bid = [7u8; 32];
    let votes = vec![
        mk_vote("a", 10, bid, VoteType::Prevote),
        mk_vote("b", 10, bid, VoteType::Prevote),
        mk_vote("c", 10, bid, VoteType::Prevote),
    ];
    let sigs = vec![b"ok".to_vec(); 3];
    let verdict = bft_commit(&votes, &sigs, &power_1_1_1(), accepts_sig);
    assert!(matches!(verdict, CommitVerdict::QuorumAbsent { .. }));
}

#[test]
fn c2_rotation_below_limit_no_proof_needed() {
    let r = check_rotation(100, None, |_| Err("never".into())).unwrap();
    assert!(matches!(r, RotationOutcome::BelowLimit));
}

#[test]
fn c2_rotation_at_limit_without_proof_rejected() {
    let r = check_rotation(MAX_LEAVES, None, |_| Err("never".into())).unwrap();
    assert!(matches!(r, RotationOutcome::AtLimitRequiresProof));
}

#[test]
fn c2_rotation_at_limit_with_valid_proof_accepted() {
    let r = check_rotation(MAX_LEAVES, Some(b"proof"), |_| Ok([9u8; 32])).unwrap();
    match r {
        RotationOutcome::Rotated { new_segment_root } => {
            assert_eq!(new_segment_root, [9u8; 32]);
        }
        _ => panic!("expected Rotated"),
    }
}

#[test]
fn c2_registry_admits_after_rotation_with_block_proof() {
    use arkhe_chain::{
        build_rotation_proof, sign_attestation, AttestPolicy, AttestRegistry, Attestation, Claim,
        ATTEST_AUDIENCE, ATTEST_SCHEME_ED25519, ATTEST_SIGNER_QUOTA, ATTEST_VERSION, CHAIN_ID,
    };
    use std::collections::BTreeMap;

    let signer_count = ATTEST_SIGNER_QUOTA;
    let mut keys = BTreeMap::new();
    let mut signers = Vec::new();
    for i in 0..signer_count {
        let mut secret = [0xC0u8; 32];
        secret[1] = i as u8;
        let id = format!("sig-{i:02}");
        keys.insert(id.clone(), arkhe_chain::public_key(&secret).unwrap());
        signers.push((secret, id));
    }
    let mut reg = AttestRegistry::new(
        CHAIN_ID,
        [3u8; 32],
        ATTEST_AUDIENCE,
        AttestPolicy {
            keys,
            grants: vec![],
        },
    )
    .unwrap();
    for round in 0..signer_count {
        for (secret, id) in &signers {
            let mut nonce = [0u8; 32];
            nonce[0] = round as u8;
            let mut att = Attestation {
                version: ATTEST_VERSION,
                scheme: ATTEST_SCHEME_ED25519,
                chain_id: CHAIN_ID.into(),
                genesis: [3u8; 32],
                audience: ATTEST_AUDIENCE.into(),
                signer: id.clone(),
                nonce,
                not_before: 0,
                expires: 200,
                claim: Claim::Request {
                    task: [0; 32],
                    budget: 1,
                },
                signature: [0; 64],
            };
            sign_attestation(&mut att, secret).unwrap();
            reg.admit(&att, 1, None).unwrap();
        }
    }
    assert_eq!(reg.count(), MAX_LEAVES as u64);
    let proof = build_rotation_proof(&reg).unwrap();
    let (secret, id) = &signers[0];
    let mut att = Attestation {
        version: ATTEST_VERSION,
        scheme: ATTEST_SCHEME_ED25519,
        chain_id: CHAIN_ID.into(),
        genesis: [3u8; 32],
        audience: ATTEST_AUDIENCE.into(),
        signer: id.clone(),
        nonce: [0xAB; 32],
        not_before: 0,
        expires: 200,
        claim: Claim::Request {
            task: [1; 32],
            budget: 1,
        },
        signature: [0; 64],
    };
    sign_attestation(&mut att, secret).unwrap();
    assert_eq!(
        reg.admit(&att, 2, None),
        Err(arkhe_chain::ChainError::Attest("full"))
    );
    reg.admit(&att, 2, Some(&proof)).unwrap();
    assert_eq!(reg.count(), 1);
}

#[test]
fn c2_sign_bytes_are_deterministic() {
    let a = mk_vote("val1", 3, [4u8; 32], VoteType::Precommit);
    let b = a.clone();
    assert_eq!(a.sign_bytes(), b.sign_bytes());
}

const TS: u64 = 1_700_000_000;
const IDS: [&str; 4] = ["val1", "val2", "val3", "val4"];

fn secret(index: usize) -> [u8; 32] {
    [0xA1 + index as u8; 32]
}

fn validators() -> Vec<Validator> {
    (0..4)
        .map(|index| Validator {
            id: IDS[index].to_string(),
            public_key: arkhe_chain::public_key(&secret(index)).unwrap(),
        })
        .collect()
}

fn node(index: usize) -> ArkheNode {
    ArkheNode::new(IDS[index], &secret(index), validators(), common::accounts()).unwrap()
}

fn vote(index: usize, height: u64, hash: [u8; 32]) -> Precommit {
    let mut vote = Precommit {
        validator_id: IDS[index].to_string(),
        height,
        round: 0,
        block_hash: hash,
        parts: 1,
        part_hash: hash,
        chain_id: CHAIN_ID.to_string(),
        signature: [0u8; 64],
    };
    sign_precommit(&mut vote, &secret(index)).unwrap();
    vote
}

#[test]
fn c2_stored_v4_precommits_map_to_commit_verdict() {
    let observer = node(0);
    observer
        .ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 5))
        .unwrap();
    let block = observer.propose_and_seal_block(TS).unwrap().block.unwrap();
    let _ = encode_block(&block);
    let tip = observer.tip().unwrap();
    assert_eq!(observer.bft_commit(1), Err(ChainError::QuorumAbsent));
    for index in 0..2 {
        observer.note_precommit(&vote(index, 1, tip)).unwrap();
    }
    assert!(matches!(
        observer.canonical_commit_verdict(1).unwrap(),
        CommitVerdict::QuorumAbsent { height: 1, .. }
    ));
    observer.note_precommit(&vote(2, 1, tip)).unwrap();
    let verdict = observer.canonical_commit_verdict(1).unwrap();
    assert!(
        matches!(verdict, CommitVerdict::Commit { height: 1, block_id, .. } if block_id == tip)
    );
    observer.bft_commit(1).unwrap();
    assert_eq!(observer.committed_height().unwrap(), 1);
    assert_eq!(observer.tip().unwrap(), tip);
}

#[test]
fn c2_bft_commit_isolates_stake_per_round_and_accepts_higher_round_commit() {
    let block_a = [0x11u8; 32];
    let block_b = [0x22u8; 32];
    let power: HashMap<String, u64> = [
        ("a".into(), 1),
        ("b".into(), 1),
        ("c".into(), 1),
        ("d".into(), 1),
    ]
    .into_iter()
    .collect();

    // Round 0 split (2 for A, 2 for B) -> no quorum
    let r0_split = vec![
        CanonicalVote::new("a", 10, 0, Some(block_a), 1_000, VoteType::Precommit),
        CanonicalVote::new("b", 10, 0, Some(block_a), 1_000, VoteType::Precommit),
        CanonicalVote::new("c", 10, 0, Some(block_b), 1_000, VoteType::Precommit),
        CanonicalVote::new("d", 10, 0, Some(block_b), 1_000, VoteType::Precommit),
    ];
    let sigs = vec![b"ok".to_vec(); r0_split.len()];
    assert!(matches!(
        bft_commit(&r0_split, &sigs, &power, accepts_sig),
        CommitVerdict::QuorumAbsent {
            height: 10,
            max_power: 2,
            needed: 3
        }
    ));

    // Cross-round votes for the same block must NOT combine into a quorum:
    // 2 votes in round 0 + 1 vote in round 1 for block_a != 3 in one round.
    let mut mixed_rounds = vec![
        CanonicalVote::new("a", 10, 0, Some(block_a), 1_000, VoteType::Precommit),
        CanonicalVote::new("b", 10, 0, Some(block_a), 1_000, VoteType::Precommit),
        CanonicalVote::new("c", 10, 1, Some(block_a), 1_001, VoteType::Precommit),
    ];
    let sigs_mixed = vec![b"ok".to_vec(); mixed_rounds.len()];
    assert!(matches!(
        bft_commit(&mixed_rounds, &sigs_mixed, &power, accepts_sig),
        CommitVerdict::QuorumAbsent {
            height: 10,
            max_power: 2,
            needed: 3
        }
    ));

    // Same validators voting again in round 1 for block_b must be accepted (dedup is per-round)
    // and finalize block_b once round 1 reaches > 2/3 stake.
    mixed_rounds.push(CanonicalVote::new(
        "a",
        10,
        1,
        Some(block_b),
        1_002,
        VoteType::Precommit,
    ));
    mixed_rounds.push(CanonicalVote::new(
        "b",
        10,
        1,
        Some(block_b),
        1_002,
        VoteType::Precommit,
    ));
    mixed_rounds.push(CanonicalVote::new(
        "d",
        10,
        1,
        Some(block_b),
        1_002,
        VoteType::Precommit,
    ));
    let sigs_r1 = vec![b"ok".to_vec(); mixed_rounds.len()];
    assert_eq!(
        bft_commit(&mixed_rounds, &sigs_r1, &power, accepts_sig),
        CommitVerdict::Commit {
            height: 10,
            round: 1,
            block_id: block_b,
            voting_power: 3,
        }
    );
}

#[test]
fn c2_round_zero_split_recovers_and_commits_in_round_one() {
    use std::time::Duration;

    let n0 = node(0);
    let n1 = node(1);
    let n2 = node(2);
    n0.set_round_timeout(Duration::from_millis(15)).unwrap();
    n1.set_round_timeout(Duration::from_millis(15)).unwrap();
    n2.set_round_timeout(Duration::from_millis(15)).unwrap();

    n0.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 5))
        .unwrap();
    let block = n0.propose_and_seal_block(TS).unwrap().block.unwrap();
    let encoded = encode_block(&block);
    let tip = n0.tip().unwrap();
    n1.import_block(&encoded).unwrap();
    n2.import_block(&encoded).unwrap();

    // Round 0: only 2 of 4 validators attest (split / partition) -> no commit.
    assert_eq!(n0.attest_own_next().unwrap(), 0);
    assert_eq!(n1.attest_own_next().unwrap(), 0);
    assert_eq!(n0.precommit_round(1, IDS[0]).unwrap(), Some(0));
    assert_eq!(n1.precommit_round(1, IDS[1]).unwrap(), Some(0));
    assert_eq!(n0.bft_commit(1), Err(ChainError::QuorumAbsent));

    // After bounded round timeout, n0 advances deterministically to round 1.
    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(n0.attest_own_next().unwrap(), 0);
    assert_eq!(n0.precommit_round(1, IDS[0]).unwrap(), Some(1));
    assert_eq!(n0.current_round(1).unwrap(), 1);

    // Peers observing n0's round-1 vote catch up to round 1 and form a quorum.
    let mut r1_v0 = vote(0, 1, tip);
    r1_v0.round = 1;
    sign_precommit(&mut r1_v0, &secret(0)).unwrap();
    n1.note_precommit(&r1_v0).unwrap();
    n2.note_precommit(&r1_v0).unwrap();

    n1.attest_own_next().unwrap();
    n2.attest_own_next().unwrap();
    assert_eq!(n1.precommit_round(1, IDS[1]).unwrap(), Some(1));
    assert_eq!(n2.precommit_round(1, IDS[2]).unwrap(), Some(1));

    let mut r1_v1 = vote(1, 1, tip);
    r1_v1.round = 1;
    sign_precommit(&mut r1_v1, &secret(1)).unwrap();
    let mut r1_v2 = vote(2, 1, tip);
    r1_v2.round = 1;
    sign_precommit(&mut r1_v2, &secret(2)).unwrap();
    n0.note_precommit(&r1_v1).unwrap();
    n0.note_precommit(&r1_v2).unwrap();

    n0.bft_commit(1).unwrap();
    assert_eq!(n0.committed_height().unwrap(), 1);
}
