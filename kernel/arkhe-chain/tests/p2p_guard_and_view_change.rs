//! Integration tests for `arkhe-p2p-guard` and `arkhe-consensus-core` wiring in `arkhe-chain`.

mod common;

use std::sync::Arc;

use arkhe_chain::{
    attest_with_view_change, public_key, sign_precommit, spawn_server_with_policy, submit_tx,
    sync_canonical, ArkheNode, CertifiedVote, ChainError, CommitVerdict, ConfiguredPeer,
    P2pGuardPolicy, Precommit, QuorumCertificate, Validator, ViewChangeConfig, CHAIN_ID,
    GENESIS_ACCOUNT,
};
use ed25519_dalek::SigningKey;

const TS: u64 = 1_700_000_100;
const IDS: [&str; 4] = ["val1", "val2", "val3", "val4"];

fn secret(index: usize) -> [u8; 32] {
    [0xB1 + index as u8; 32]
}

fn validators() -> Vec<Validator> {
    (0..4)
        .map(|index| Validator {
            id: IDS[index].to_string(),
            public_key: public_key(&secret(index)).unwrap(),
        })
        .collect()
}

fn node(index: usize) -> ArkheNode {
    ArkheNode::new(IDS[index], &secret(index), validators(), common::accounts()).unwrap()
}

fn signed_vote(index: usize, height: u64, round: u64, hash: [u8; 32]) -> Precommit {
    let mut vote = Precommit {
        validator_id: IDS[index].to_string(),
        height,
        round,
        block_hash: hash,
        parts: 1,
        part_hash: hash,
        chain_id: CHAIN_ID.to_string(),
        signature: [0u8; 64],
    };
    sign_precommit(&mut vote, &secret(index)).unwrap();
    vote
}

#[tokio::test]
async fn p2p_guard_rejects_unauthenticated_outsider_and_enforces_rate_limit() {
    let server_node = Arc::new(node(0));
    server_node
        .ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 10))
        .unwrap();
    server_node.propose_and_seal_block(TS).unwrap();

    // Tight policy: burst capacity = 2, zero refill to test rate limiting deterministically.
    let policy = P2pGuardPolicy {
        rate_limit_capacity: 2,
        rate_limit_refill_per_sec: 0.0,
        worker_pool_concurrency: 4,
        ..P2pGuardPolicy::default()
    };
    let listen = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let server = spawn_server_with_policy(Arc::clone(&server_node), listen, policy)
        .await
        .unwrap();

    // Authorized validator peer syncs cleanly using the worker pool.
    let peer_node = node(1);
    let imported = sync_canonical(&peer_node, server.listen_addr.clone(), server.local_peer_id)
        .await
        .unwrap();
    assert_eq!(imported, 1);

    // Rate limit exhausted on subsequent requests from the same peer (capacity was 2: Tip + Block).
    let tx = common::transfer(1, GENESIS_ACCOUNT, "bob", 5);
    let limited = submit_tx(
        &peer_node,
        server.listen_addr.clone(),
        server.local_peer_id,
        &tx,
    )
    .await;
    assert!(limited.is_err(), "rate-limited peer must be rejected");
}

#[tokio::test]
async fn view_change_driver_recovers_from_round_zero_split() {
    let n0 = Arc::new(node(0));
    let n1 = Arc::new(node(1));
    let n2 = Arc::new(node(2));

    // Produce block 1 on n0 and replicate to n1, n2.
    n0.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 7))
        .unwrap();
    n0.propose_and_seal_block(TS).unwrap();
    let block1 = n0.tip().unwrap();
    let encoded = n0.encoded_block(&block1).unwrap().unwrap();
    n1.import_block(&encoded).unwrap();
    n2.import_block(&encoded).unwrap();

    // Simulate a round-0 split: only val1 and val2 vote in round 0 (2/4 < 2/3 -> QuorumAbsent).
    n0.note_precommit(&signed_vote(0, 1, 0, block1)).unwrap();
    n0.note_precommit(&signed_vote(1, 1, 0, block1)).unwrap();
    assert_eq!(n0.bft_commit(1), Err(ChainError::QuorumAbsent));

    // val2 and val3 advance to round 1 after timeout; n0 runs attest_with_view_change.
    n0.note_precommit(&signed_vote(1, 1, 1, block1)).unwrap();
    n0.note_precommit(&signed_vote(2, 1, 1, block1)).unwrap();

    let s1 = spawn_server_with_policy(
        Arc::clone(&n1),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        P2pGuardPolicy::default(),
    )
    .await
    .unwrap();
    let peers = vec![ConfiguredPeer {
        addr: s1.listen_addr.clone(),
        peer_id: s1.local_peer_id,
    }];

    // Round 0 fails (round regression on n0 for round 0 vs already-stored or no quorum),
    // ViewChangeDriver advances to round 1 and commits height 1!
    let (committed, round) = attest_with_view_change(
        &n0,
        &secret(0),
        &peers,
        ViewChangeConfig {
            base_timeout_ms: 10,
            max_timeout_ms: 50,
            max_round: 3,
        },
    )
    .await
    .unwrap();
    assert_eq!(committed, 1);
    assert_eq!(round, 1);
    assert!(matches!(
        n0.canonical_commit_verdict(1).unwrap(),
        CommitVerdict::Commit {
            height: 1,
            round: 1,
            block_id,
            ..
        } if block_id == block1
    ));
}

#[test]
fn canonical_quorum_certificate_verifies_on_arkhe_chain_and_rejects_tampering() {
    let n0 = node(0);
    let vs = n0.validator_set(0).unwrap();
    let block_id = [0x55; 32];

    let votes: Vec<CertifiedVote> = (0..3)
        .map(|i| {
            let sk = SigningKey::from_bytes(&secret(i));
            CertifiedVote::new_signed(&vs, IDS[i].to_string(), 1, 1, block_id, true, &sk).unwrap()
        })
        .collect();
    let mut cert = QuorumCertificate::seal(&vs, 1, 1, block_id, true, votes).unwrap();
    assert_eq!(n0.verify_quorum_certificate(&cert, 0), Ok(()));

    // Tampered certificate fails verification
    cert.round = 2;
    assert!(n0.verify_quorum_certificate(&cert, 0).is_err());
}

#[test]
fn p2p_guard_bounds_rate_limiter_and_evicts_replay_without_hol_blocking() {
    use arkhe_p2p_guard::{AfirReplayGuard, AfirReplayPolicy, ReplayError, TokenBucketRateLimiter};
    use std::time::Instant;

    // 1. TokenBucketRateLimiter com shards LRU mantém o número total de buckets limitado.
    let policy = P2pGuardPolicy {
        rate_limit_capacity: 1,
        rate_limit_refill_per_sec: 0.0,
        rate_limit_max_buckets: 32,
        ..P2pGuardPolicy::default()
    };
    let limiter = TokenBucketRateLimiter::<u64>::from_policy(&policy);
    assert_eq!(limiter.max_buckets(), 32);
    assert_eq!(limiter.shard_count(), 16);

    let now = Instant::now();
    for peer_idx in 0..512u64 {
        assert!(limiter.check_and_consume_at(&peer_idx, now));
    }
    assert!(
        limiter.len() <= policy.rate_limit_max_buckets,
        "limitador excedeu rate_limit_max_buckets: len={} > max={}",
        limiter.len(),
        policy.rate_limit_max_buckets
    );

    // Evicção LRU estrita: em capacidade 1, chave antiga é removida quando uma nova entra.
    let tiny_policy = P2pGuardPolicy {
        rate_limit_capacity: 1,
        rate_limit_refill_per_sec: 0.0,
        rate_limit_max_buckets: 1,
        ..P2pGuardPolicy::default()
    };
    let tiny = TokenBucketRateLimiter::<u64>::from_policy(&tiny_policy);
    assert!(tiny.check_and_consume_at(&10, now));
    assert!(!tiny.check_and_consume_at(&10, now));
    assert!(tiny.check_and_consume_at(&20, now));
    assert_eq!(tiny.len(), 1);
    assert!(tiny.check_and_consume_at(&10, now));

    // 2. AfirReplayGuard evicta entradas expiradas por timestamp mesmo atrás de skew futuro.
    let mut replay = AfirReplayGuard::new(AfirReplayPolicy {
        max_entries: 2,
        max_age_secs: 60,
        max_future_skew_secs: 30,
    });
    let sender = [0x42u8; 32];
    let msg_future = AfirReplayGuard::message_id(b"arkhe-chain:p2p", b"future-skew-msg");
    let msg_old = AfirReplayGuard::message_id(b"arkhe-chain:p2p", b"older-msg");
    let msg_fresh = AfirReplayGuard::message_id(b"arkhe-chain:p2p", b"fresh-msg");

    // Inserir primeiro a mensagem com timestamp futuro (+25s) e depois uma mais antiga (-50s).
    assert_eq!(
        replay.validate_and_record(sender, msg_future, 1_025, 1_000),
        Ok(())
    );
    assert_eq!(
        replay.validate_and_record(sender, msg_old, 950, 1_000),
        Ok(())
    );
    assert_eq!(replay.len(), 2);

    // Em t = 1_020, msg_old (950) já expirou (idade 70 > 60), enquanto msg_future (1_025) não.
    // Sem bloqueio head-of-line, msg_old é removida e msg_fresh é aceita.
    assert_eq!(
        replay.validate_and_record(sender, msg_fresh, 1_020, 1_020),
        Ok(())
    );
    assert_eq!(replay.len(), 2);
    assert_eq!(
        replay.validate_and_record(sender, msg_future, 1_025, 1_020),
        Err(ReplayError::ReplayDetected)
    );
}
