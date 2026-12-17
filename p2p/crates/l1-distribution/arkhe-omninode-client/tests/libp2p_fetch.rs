use arkhe_omninode_client::{
    CidV1, ContentAddressedFetcher, FetchError, Libp2pChunkServer, Libp2pContentFetcher,
    Libp2pKeypair, P2pGuardPolicy, PeerId, CHUNK_FETCH_PROTOCOL,
};
use futures::StreamExt;
use libp2p_core::{upgrade, Transport};
use libp2p_noise as noise;
use libp2p_request_response::{self as request_response, ProtocolSupport};
use libp2p_swarm::{self as swarm, StreamProtocol, Swarm, SwarmEvent};
use libp2p_tcp as tcp;
use libp2p_yamux as yamux;
use std::time::Duration;
use tokio::sync::oneshot;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_libp2p_fetcher_retrieves_and_verifies_chunks_over_real_transport() {
    let server_keypair = Libp2pKeypair::generate_ed25519();
    let expected_server_peer_id = server_keypair.public().to_peer_id();
    let client_keypair = Libp2pKeypair::generate_ed25519();
    let client_peer_id = client_keypair.public().to_peer_id();

    let server = Libp2pChunkServer::start(
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        server_keypair,
        P2pGuardPolicy::default(),
        [client_peer_id],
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

    let fetcher = Libp2pContentFetcher::new(vec![(server.peer_id(), server.listen_addr().clone())])
        .with_identity(client_keypair);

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
async fn test_libp2p_chunk_server_rejects_unlisted_peer_and_enforces_connection_and_rate_limits() {
    let chunk_data = b"arkhe-protected-shard-payload-v1".to_vec();
    let cid = CidV1::from_bytes(&chunk_data);

    // 1. Allowlist vazia deve falhar fechada para qualquer peer
    let empty_server_key = Libp2pKeypair::generate_ed25519();
    let empty_server = Libp2pChunkServer::start(
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        empty_server_key,
        P2pGuardPolicy::default(),
        Vec::<PeerId>::new(),
    )
    .await
    .expect("start empty-allowlist server");
    empty_server.insert(&cid, chunk_data.clone());

    let any_fetcher = Libp2pContentFetcher::new(vec![(
        empty_server.peer_id(),
        empty_server.listen_addr().clone(),
    )])
    .with_timeout(Duration::from_secs(3));
    let empty_err = any_fetcher
        .fetch_async(&cid)
        .await
        .expect_err("allowlist vazia deve rejeitar fail-closed");
    assert!(
        matches!(empty_err, FetchError::Transport(_) | FetchError::Timeout),
        "esperado erro de transporte/timeout em allowlist vazia, obtido: {empty_err:?}"
    );
    empty_server.shutdown().await;

    // 2. Servidor com identidade persistente, limite de 1 conexão e cota de 2 requisições (sem refill)
    let server_key = Libp2pKeypair::generate_ed25519();
    let expected_server_peer_id = server_key.public().to_peer_id();
    let holder_key = Libp2pKeypair::generate_ed25519();
    let allowed_key = Libp2pKeypair::generate_ed25519();
    let unlisted_key = Libp2pKeypair::generate_ed25519();

    let strict_policy = P2pGuardPolicy {
        max_established_incoming: 1,
        max_established_total: 1,
        max_established_per_peer: 1,
        max_pending_incoming: 1,
        rate_limit_capacity: 2,
        rate_limit_refill_per_sec: 0.0,
        ..P2pGuardPolicy::default()
    };

    let server = Libp2pChunkServer::start(
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        server_key,
        strict_policy,
        [
            holder_key.public().to_peer_id(),
            allowed_key.public().to_peer_id(),
        ],
    )
    .await
    .expect("start hardened libp2p chunk server");
    assert_eq!(server.peer_id(), expected_server_peer_id);
    server.insert(&cid, chunk_data.clone());

    // 2a. PeerId anônimo / não listado na allowlist deve ser rejeitado
    let unlisted_fetcher =
        Libp2pContentFetcher::new(vec![(server.peer_id(), server.listen_addr().clone())])
            .with_identity(unlisted_key)
            .with_timeout(Duration::from_secs(3));
    let unlisted_err = unlisted_fetcher
        .fetch_async(&cid)
        .await
        .expect_err("peer não listado deve ser rejeitado");
    assert!(
        matches!(unlisted_err, FetchError::Transport(_) | FetchError::Timeout),
        "peer não listado não deve receber chunk, obtido: {unlisted_err:?}"
    );

    // 2b. Teto de conexões de connection_limits::Behaviour (max_established_incoming = 1)
    let (connected_tx, connected_rx) = oneshot::channel();
    let (release_holder_tx, mut release_holder_rx) = oneshot::channel();
    let server_peer_id = server.peer_id();
    let server_addr = server.listen_addr().clone();
    let holder_task = tokio::spawn(async move {
        let holder_peer_id = holder_key.public().to_peer_id();
        let transport = tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(upgrade::Version::V1Lazy)
            .authenticate(noise::Config::new(&holder_key).expect("holder noise"))
            .multiplex(yamux::Config::default())
            .boxed();
        let behaviour = request_response::cbor::Behaviour::<(), ()>::new(
            [(
                StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                ProtocolSupport::Outbound,
            )],
            request_response::Config::default(),
        );
        let config = swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(30));
        let mut holder_swarm = Swarm::new(transport, behaviour, holder_peer_id, config);
        holder_swarm.add_peer_address(server_peer_id, server_addr.clone());
        holder_swarm.dial(server_addr).expect("holder dial");
        let mut notified = Some(connected_tx);
        loop {
            tokio::select! {
                _ = &mut release_holder_rx => break,
                event = holder_swarm.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, .. } = event {
                        if peer_id == server_peer_id {
                            if let Some(tx) = notified.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                }
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(5), connected_rx)
        .await
        .expect("holder deve estabelecer conexão")
        .expect("holder signal");

    let allowed_fetcher =
        Libp2pContentFetcher::new(vec![(server.peer_id(), server.listen_addr().clone())])
            .with_identity(allowed_key)
            .with_timeout(Duration::from_secs(2));
    let conn_limit_err = allowed_fetcher
        .fetch_async(&cid)
        .await
        .expect_err("2ª conexão simultânea deve ser rejeitada por connection_limits::Behaviour");
    assert!(
        matches!(
            conn_limit_err,
            FetchError::Transport(_) | FetchError::Timeout
        ),
        "esperada rejeição por limite de conexões, obtido: {conn_limit_err:?}"
    );

    // Libera a 1ª conexão para validar a cota de taxa do peer autorizado
    let _ = release_holder_tx.send(());
    let _ = holder_task.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2c. TokenBucketRateLimiter<PeerId>: 2 requisições permitidas, 3ª rejeitada
    for i in 0..2 {
        let fetched = allowed_fetcher
            .fetch_async(&cid)
            .await
            .unwrap_or_else(|e| panic!("requisição autorizada #{i} deve passar: {e}"));
        assert_eq!(fetched, chunk_data);
    }
    let rate_limit_err = allowed_fetcher
        .fetch_async(&cid)
        .await
        .expect_err("3ª requisição deve ser rejeitada pelo TokenBucketRateLimiter<PeerId>");
    assert!(
        matches!(
            rate_limit_err,
            FetchError::Transport(_) | FetchError::Timeout
        ),
        "esperada rejeição por rate limit, obtido: {rate_limit_err:?}"
    );

    server.shutdown().await;
}
