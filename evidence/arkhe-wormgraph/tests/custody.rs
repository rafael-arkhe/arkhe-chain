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
    let mut record_hashes = Vec::new();
    for s in &signed {
        record_hashes.push(record_transfer(&graph, s).await.unwrap());
    }
    let head = graph.get(record_hashes[2]).await.unwrap().unwrap();
    assert_eq!(head.kind, CUSTODY_KIND);
    assert_eq!(head.subject, CustodyTransfer::asset_subject(ASSET));
    assert_eq!(head.policy_digest, Some(transfers[2].object_digest()));
    assert_eq!(head.causal_parents, vec![record_hashes[1]]);
    assert_eq!(
        graph
            .find_by_policy_digest(
                CUSTODY_KIND,
                CustodyTransfer::asset_subject(ASSET),
                transfers[2].object_digest(),
            )
            .await
            .unwrap(),
        Some(head)
    );
    // Recording the same signed transfer again is idempotent.
    assert_eq!(
        record_transfer(&graph, &signed[2]).await.unwrap(),
        record_hashes[2]
    );
}

#[tokio::test]
async fn transfer_without_recorded_predecessor_is_refused() {
    let graph = WormGraph::new();
    let (_, signed) = chain(2);
    assert_eq!(
        record_transfer(&graph, &signed[1]).await.unwrap_err(),
        "previous transfer is not in the evidence log"
    );
}

#[tokio::test]
async fn predecessor_must_be_a_transfer_of_the_same_asset() {
    let graph = WormGraph::new();
    let unrelated = graph
        .append_verified(WormGraph::build_canonical_envelope(
            "WorkerExecutionRecord",
            Digest32::ZERO,
            Digest32([9; 32]),
            None,
            vec![],
        ))
        .await
        .unwrap();
    let t = transfer(1, Some(unrelated));
    let s = sign(&t, &key(1), &key(2));
    assert_eq!(
        record_transfer(&graph, &s).await.unwrap_err(),
        "previous record is not a transfer of this asset"
    );
}

#[tokio::test]
async fn find_by_policy_digest_filters_by_kind_subject_and_policy_digest() {
    let graph = WormGraph::new();
    let subject = CustodyTransfer::asset_subject(ASSET);
    let policy = Digest32([7; 32]);
    let envelope = WormGraph::build_canonical_envelope(
        CUSTODY_KIND,
        subject,
        Digest32([8; 32]),
        Some(policy),
        vec![],
    );
    graph.append_verified(envelope.clone()).await.unwrap();

    assert_eq!(
        graph
            .find_by_policy_digest(CUSTODY_KIND, subject, policy)
            .await
            .unwrap(),
        Some(envelope)
    );
    assert_eq!(
        graph
            .find_by_policy_digest("OtherKind", subject, policy)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        graph
            .find_by_policy_digest(CUSTODY_KIND, Digest32([1; 32]), policy)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        graph
            .find_by_policy_digest(CUSTODY_KIND, subject, Digest32([2; 32]))
            .await
            .unwrap(),
        None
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
    for s in [&signed[0], &signed[1], &fork] {
        record_transfer(&graph, s).await.unwrap();
    }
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
    let (transfers, mut signed) = chain(1);
    signed[0].receiving_signature = signed[0].releasing_signature.clone();
    assert!(record_transfer(&graph, &signed[0]).await.is_err());
    assert!(graph
        .find_by_policy_digest(
            CUSTODY_KIND,
            CustodyTransfer::asset_subject(ASSET),
            transfers[0].object_digest(),
        )
        .await
        .unwrap()
        .is_none());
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
    assert!(record_transfer(&store, &signed[1]).await.is_err());
    let mut record_hashes = Vec::new();
    for s in &signed {
        record_hashes.push(record_transfer(&store, s).await.unwrap());
    }
    let head = store.get(record_hashes[3]).await.unwrap().unwrap();
    assert_eq!(head.policy_digest, Some(transfers[3].object_digest()));
    assert_eq!(head.causal_parents, vec![record_hashes[2]]);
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
    record_transfer(&*store, &signed[0]).await.unwrap();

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
        let (store, barrier) = (store.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            (n < 16, record_transfer(&*store, &s).await)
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
    record_transfer(&*store, &signed[0]).await.unwrap();
}
