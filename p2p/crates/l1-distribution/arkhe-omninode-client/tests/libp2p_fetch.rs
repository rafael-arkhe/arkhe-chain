use arkhe_omninode_client::{
    ChunkRequest, ChunkResponse, CidV1, ContentAddressedFetcher, FetchError, Libp2pChunkServer,
    Libp2pContentFetcher, CHUNK_FETCH_PROTOCOL,
};
use arkhe_p2p_guard::{
    P2pGuardPolicy, StakeAdmissionConfig, StakeAdmissionPolicy, StakePeerRecord, StakeSnapshot,
};
use futures::StreamExt;
use libp2p_core::{upgrade, Multiaddr, Transport};
use libp2p_identity::{Keypair, PeerId};
use libp2p_noise as noise;
use libp2p_request_response::{self as request_response, ProtocolSupport};
use libp2p_swarm::dial_opts::DialOpts;
use libp2p_swarm::{self as swarm, StreamProtocol, Swarm, SwarmEvent};
use libp2p_tcp as tcp;
use libp2p_yamux as yamux;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

const TEST_SNAPSHOT_NOW: u64 = 1_770_000_000;

fn build_stake_policy(admitted: &[(PeerId, u64, u32)]) -> Arc<StakeAdmissionPolicy> {
    let mut records = HashMap::new();
    for &(peer_id, bonded_stake, reputation_bps) in admitted {
        records.insert(
            peer_id,
            StakePeerRecord {
                bonded_stake,
                reputation_bps,
                jailed: false,
            },
        );
    }
    let snapshot = StakeSnapshot::new(records, TEST_SNAPSHOT_NOW);
    let root = snapshot.state_root;
    let config = StakeAdmissionConfig {
        min_bonded_stake: 100_000,
        min_reputation_bps: 5_000,
        max_snapshot_age_secs: 300,
        max_snapshot_future_skew_secs: 30,
        current_epoch: 2,
    };
    Arc::new(
        StakeAdmissionPolicy::with_snapshot(config, snapshot)
            .with_clock(|| TEST_SNAPSHOT_NOW + 10)
            .with_expected_state_root(root),
    )
}

async fn hold_connection(
    identity: Keypair,
    remote_peer: PeerId,
    remote_addr: Multiaddr,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let local_peer_id = identity.public().to_peer_id();
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&identity).expect("noise"))
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::cbor::Behaviour::<ChunkRequest, ChunkResponse>::new(
        [(
            StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
            ProtocolSupport::Outbound,
        )],
        request_response::Config::default(),
    );
    let config =
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(30));
    let mut swarm = Swarm::new(transport, behaviour, local_peer_id, config);

    swarm
        .dial(
            DialOpts::peer_id(remote_peer)
                .addresses(vec![remote_addr])
                .build(),
        )
        .expect("dial");

    let (ready_tx, ready_rx) = oneshot::channel();
    let (close_tx, mut close_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        loop {
            tokio::select! {
                _ = &mut close_rx => break,
                event = swarm.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, .. } = event {
                        if peer_id == remote_peer {
                            if let Some(tx) = ready_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                }
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(3), ready_rx)
        .await
        .expect("conexão persistente deve estabelecer")
        .expect("sinal de conexão");

    (close_tx, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_libp2p_fetcher_retrieves_and_verifies_chunks_over_real_transport() {
    let server_identity = Keypair::generate_ed25519();
    let expected_server_peer_id = server_identity.public().to_peer_id();
    let client_identity = Keypair::generate_ed25519();
    let client_peer_id = client_identity.public().to_peer_id();

    let admission = build_stake_policy(&[(client_peer_id, 200_000, 8_500)]);
    let server = Libp2pChunkServer::start(
        server_identity,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        admission,
        P2pGuardPolicy::default(),
    )
    .await
    .expect("start libp2p chunk server");
    assert_eq!(server.peer_id(), expected_server_peer_id);

    let chunk_data = b"arkhe-llama3-layer-0-attention-weights-verified".to_vec();
    let cid = CidV1::from_bytes(&chunk_data);
    server.insert(&cid, chunk_data.clone());

    let tampered_cid = CidV1::from_bytes(b"expected-honest-weights");
    server.insert_raw(
        tampered_cid.to_string_repr(),
        b"maliciously-substituted-weights".to_vec(),
    );

    let fetcher = Libp2pContentFetcher::new(
        client_identity,
        vec![(server.peer_id(), server.listen_addr().clone())],
    );
    assert_eq!(fetcher.local_peer_id(), client_peer_id);

    // 1. Async fetch retrieves verified chunk over real libp2p transport
    let retrieved = fetcher
        .fetch_async(&cid)
        .await
        .expect("fetch valid chunk over libp2p");
    assert_eq!(retrieved, chunk_data);
    assert!(fetcher.verify_chunk(&cid, &retrieved));

    // 2. Sync ContentAddressedFetcher trait method works cleanly too
    let sync_retrieved = fetcher
        .fetch(&cid)
        .expect("sync ContentAddressedFetcher::fetch over libp2p");
    assert_eq!(sync_retrieved, chunk_data);

    // 3. Missing chunk returns FetchError::NotFound
    let missing_cid = CidV1::from_bytes(b"nonexistent-chunk");
    assert!(matches!(
        fetcher.fetch_async(&missing_cid).await,
        Err(FetchError::NotFound(_))
    ));

    // 4. Tampered chunk returned by peer fails CID verification with IntegrityMismatch
    assert!(matches!(
        fetcher.fetch_async(&tampered_cid).await,
        Err(FetchError::IntegrityMismatch(_))
    ));

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_libp2p_chunk_server_denies_unstaked_sybil_peer_and_bounds_connections() {
    let server_identity = Keypair::generate_ed25519();
    let peer_1_kp = Keypair::generate_ed25519();
    let peer_2_kp = Keypair::generate_ed25519();
    let peer_3_kp = Keypair::generate_ed25519();
    let sybil_kp = Keypair::generate_ed25519();
    let low_stake_kp = Keypair::generate_ed25519();

    let admission = build_stake_policy(&[
        (peer_1_kp.public().to_peer_id(), 250_000, 9_000),
        (peer_2_kp.public().to_peer_id(), 250_000, 9_000),
        (peer_3_kp.public().to_peer_id(), 250_000, 9_000),
        (low_stake_kp.public().to_peer_id(), 10_000, 9_000), // abaixo de min_bonded_stake
    ]);

    let guard_policy = P2pGuardPolicy {
        max_established_incoming: 2,
        max_established_total: 2,
        max_established_per_peer: 1,
        max_pending_incoming: 2,
        ..P2pGuardPolicy::default()
    };

    let server = Libp2pChunkServer::start(
        server_identity,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        admission,
        guard_policy,
    )
    .await
    .expect("iniciar servidor libp2p protegido");

    let chunk_data = b"arkhe-staked-only-shard".to_vec();
    let cid = CidV1::from_bytes(&chunk_data);
    server.insert(&cid, chunk_data.clone());

    // 1. Par Sybil sem stake registrado é recusado imediatamente
    let sybil_fetcher = Libp2pContentFetcher::new(
        sybil_kp,
        vec![(server.peer_id(), server.listen_addr().clone())],
    )
    .with_timeout(Duration::from_secs(2));
    let sybil_err = sybil_fetcher
        .fetch_async(&cid)
        .await
        .expect_err("par Sybil sem stake deve ser rejeitado");
    assert!(matches!(
        sybil_err,
        FetchError::Transport(_) | FetchError::Timeout
    ));

    // 2. Par com stake abaixo do mínimo também é recusado
    let low_stake_fetcher = Libp2pContentFetcher::new(
        low_stake_kp,
        vec![(server.peer_id(), server.listen_addr().clone())],
    )
    .with_timeout(Duration::from_secs(2));
    assert!(low_stake_fetcher.fetch_async(&cid).await.is_err());

    // 3. Ocupa as 2 conexões simultâneas permitidas por connection_limits::Behaviour
    let (close_1, handle_1) =
        hold_connection(peer_1_kp, server.peer_id(), server.listen_addr().clone()).await;
    let (close_2, handle_2) =
        hold_connection(peer_2_kp, server.peer_id(), server.listen_addr().clone()).await;

    // 4. Terceiro par admitido é bloqueado por connection_limits::Behaviour enquanto 2 conexões estão ativas
    let peer_3_fetcher = Libp2pContentFetcher::new(
        peer_3_kp,
        vec![(server.peer_id(), server.listen_addr().clone())],
    )
    .with_timeout(Duration::from_secs(2));
    let bounded_err = peer_3_fetcher
        .fetch_async(&cid)
        .await
        .expect_err("3a conexão simultânea deve ser recusada por connection_limits::Behaviour");
    assert!(matches!(
        bounded_err,
        FetchError::Transport(_) | FetchError::Timeout
    ));

    // 5. Após liberar uma conexão, o terceiro par admitido recupera o chunk normalmente
    let _ = close_1.send(());
    let _ = handle_1.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let retrieved = peer_3_fetcher
        .fetch_async(&cid)
        .await
        .expect("par admitido deve conseguir buscar chunk após liberação de slot");
    assert_eq!(retrieved, chunk_data);

    let _ = close_2.send(());
    let _ = handle_2.await;
    server.shutdown().await;
}
