#[path = "../../../verification/crates/arkhe-verify-core/tests/support/custody_chain.rs"]
mod support;

use arkhe_core::{
    custody::CustodyTransfer,
    evidence::{EvidenceCommitter, EvidenceReader},
    CanonicalEncode, Digest32,
};
use arkhe_wormgraph::{
    custody::{record_transfer, CUSTODY_KIND},
    WormGraph,
};
use support::{chain, key, sign, transfer, ASSET};

#[tokio::test]
async fn chain_is_recorded_in_order_with_causal_links() {
    let graph = WormGraph::new();
    let (transfers, signed) = chain(3);
    let mut hashes = Vec::new();
    let mut parent = None;
    for s in &signed {
        let h = record_transfer(&graph, s, parent).await.unwrap();
        hashes.push(h);
        parent = Some(h);
    }
    let head = graph.get(hashes[2]).await.unwrap().unwrap();
    assert_eq!(head.kind, CUSTODY_KIND);
    assert_eq!(head.subject, CustodyTransfer::asset_subject(ASSET));
    assert_eq!(head.policy_digest, Some(transfers[2].object_digest()));
    assert_eq!(head.causal_parents, vec![hashes[1]]);
    // Recording the same signed transfer again is idempotent.
    let replay = record_transfer(&graph, &signed[2], Some(hashes[1]))
        .await
        .unwrap();
    assert_eq!(replay, hashes[2]);
}

#[tokio::test]
async fn transfer_without_recorded_predecessor_is_refused() {
    let graph = WormGraph::new();
    let (_, signed) = chain(2);
    assert_eq!(
        record_transfer(&graph, &signed[1], None).await.unwrap_err(),
        "previous transfer is not in the evidence log"
    );
    assert_eq!(
        record_transfer(&graph, &signed[1], Some(Digest32([7; 32])))
            .await
            .unwrap_err(),
        "previous transfer is not in the evidence log"
    );
    assert_eq!(
        record_transfer(&graph, &signed[0], Some(Digest32([7; 32])))
            .await
            .unwrap_err(),
        "genesis transfer cannot reference a parent record"
    );
}

#[tokio::test]
async fn predecessor_must_be_a_transfer_of_the_same_asset() {
    let graph = WormGraph::new();
    let unrelated = Digest32([9; 32]);
    let unrelated_env = WormGraph::build_canonical_envelope(
        "WorkerExecutionRecord",
        Digest32::ZERO,
        unrelated,
        None,
        vec![],
    );
    graph.append_verified(unrelated_env.clone()).await.unwrap();
    let t = transfer(1, Some(unrelated));
    let s = sign(&t, &key(1), &key(2));
    assert_eq!(
        record_transfer(&graph, &s, Some(unrelated_env.record_hash))
            .await
            .unwrap_err(),
        "previous record is not a transfer of this asset"
    );

    // Fail-closed: parent_record_hash apontando para outra transferência do mesmo ativo
    // cujo object_digest (policy_digest) difere de t.prev_transfer deve ser rejeitado.
    let (transfers, signed) = chain(3);
    let h0 = record_transfer(&graph, &signed[0], None).await.unwrap();
    let _h1 = record_transfer(&graph, &signed[1], Some(h0)).await.unwrap();
    assert_eq!(
        transfers[2].prev_transfer,
        Some(transfers[1].object_digest())
    );
    assert_eq!(
        record_transfer(&graph, &signed[2], Some(h0))
            .await
            .unwrap_err(),
        "previous record does not match transfer prev_transfer"
    );
}

/// Pins a deliberate divergence. The in-memory store has no uniqueness index
/// and admits forks; Postgres rejects them (see the concurrent test below).
/// Chain verification rejects the fork either way. If this test fails because
/// the in-memory store started rejecting forks, update it: that is a fix.
#[tokio::test]
async fn in_memory_store_admits_forks_that_chain_verification_rejects() {
    use arkhe_verify_core::custody::verify_chain;
    let graph = WormGraph::new();
    let (transfers, signed) = chain(2);
    let mut fork = transfer(1, Some(transfers[0].object_digest()));
    fork.transfer_id = "xfer-fork".into();
    fork.to_party = key(20).verifying_key().to_bytes();
    let fork = sign(&fork, &key(1), &key(20));
    let h0 = record_transfer(&graph, &signed[0], None).await.unwrap();
    record_transfer(&graph, &signed[1], Some(h0)).await.unwrap();
    record_transfer(&graph, &fork, Some(h0)).await.unwrap();
    let both_branches = vec![signed[0].clone(), signed[1].clone(), fork.clone()];
    assert_eq!(
        verify_chain(ASSET, &both_branches).unwrap_err(),
        "transfer 2: does not link to the previous transfer"
    );
    // Each branch alone is a valid chain: the store cannot say which is canonical.
    assert!(verify_chain(ASSET, &signed).is_ok());
    assert!(verify_chain(ASSET, &[signed[0].clone(), fork]).is_ok());
}

#[tokio::test]
async fn badly_signed_transfer_is_never_committed() {
    let graph = WormGraph::new();
    let (_transfers, mut signed) = chain(1);
    signed[0].receiving_signature = signed[0].releasing_signature.clone();
    assert!(record_transfer(&graph, &signed[0], None).await.is_err());
    assert!(graph.record_hashes().await.is_empty());
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL with migrated storage roles"]
async fn postgres_records_a_chain_and_enforces_parents() {
    let url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL must point to a migrated test database");
    let tenant = format!("tenant-custody-{}", std::process::id());
    let store = arkhe_wormgraph::postgres::PgWormGraph::connect(&url, &tenant)
        .await
        .unwrap();
    let (transfers, signed) = chain(4);
    assert!(record_transfer(&store, &signed[1], None).await.is_err());
    let mut hashes = Vec::new();
    let mut parent = None;
    for s in &signed {
        let h = record_transfer(&store, s, parent).await.unwrap();
        hashes.push(h);
        parent = Some(h);
    }
    let head = store.get(hashes[3]).await.unwrap().unwrap();
    assert_eq!(head.policy_digest, Some(transfers[3].object_digest()));
    assert_eq!(head.causal_parents, vec![hashes[2]]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL with migrated storage roles"]
async fn postgres_concurrent_forks_admit_exactly_one_successor() {
    use std::sync::Arc;
    let url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL must point to a migrated test database");
    let tenant = format!("tenant-custody-race-{}", std::process::id());
    let store = Arc::new(
        arkhe_wormgraph::postgres::PgWormGraph::connect(&url, &tenant)
            .await
            .unwrap(),
    );
    let (transfers, signed) = chain(1);
    let root_hash = record_transfer(&*store, &signed[0], None).await.unwrap();

    // Sixteen distinct, validly signed transfers all extending transfer 0, and
    // eight distinct first transfers of a second asset, all written at once.
    let barrier = Arc::new(tokio::sync::Barrier::new(24));
    let mut tasks = Vec::new();
    for n in 0..24usize {
        let mut t = if n < 16 {
            transfer(1, Some(transfers[0].object_digest()))
        } else {
            let mut g = transfer(0, None);
            g.asset_id = "container:SECOND".into();
            g
        };
        t.transfer_id = format!("race-{n}");
        let recipient = 30 + n;
        t.to_party = key(recipient).verifying_key().to_bytes();
        let from = if n < 16 { key(1) } else { key(0) };
        let s = sign(&t, &from, &key(recipient));
        let parent_hash = if n < 16 { Some(root_hash) } else { None };
        let (store, barrier) = (store.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            (n < 16, record_transfer(&*store, &s, parent_hash).await)
        }));
    }
    let (mut successors, mut geneses) = (0, 0);
    for task in tasks {
        let (is_successor, result) = task.await.unwrap();
        if result.is_ok() {
            if is_successor {
                successors += 1;
            } else {
                geneses += 1;
            }
        }
    }
    assert_eq!((successors, geneses), (1, 1));
    // Re-recording the original transfer is still idempotent.
    record_transfer(&*store, &signed[0], None).await.unwrap();
}
