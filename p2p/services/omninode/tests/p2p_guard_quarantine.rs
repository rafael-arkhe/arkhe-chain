//! Testes de integração e negativos fail-closed do acoplamento de `arkhe-p2p-guard`
//! (ACL, `TokenBucketRateLimiter`, limites de conexão, `BoundedWorkerPool` e quarentena
//! persistente SQLite WAL com backoff exponencial + propagação de revogação) ao `omninode`
//! (`I-12`, `I-14`, `P2P-AC25`, `P2P-AC26`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_core::hash_blake3;
use arkhe_inference_router::SemanticInferenceRouter;
use arkhe_p2p_guard::{
    BoundedWorkerPool, BroadcastRevocationBroadcaster, DenyAllQuarantineStore, P2pGuardPolicy,
    PeerAdmissionError, PeerAllowlist, PeerQuarantineManager, QuarantinePolicy, QuarantineStore,
    RevocationBroadcaster, ViolationKind, WorkerPoolError,
};
use libp2p_identity::{Keypair, PeerId};
use omninode_service::kya_handshake::DenyAllHandshakeVerifier;
use omninode_service::libp2p_transport::send_request;
use omninode_service::server::{OmniNodeConfig, OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use omninode_service::Multiaddr;
use tokio::sync::oneshot;

const BASE_NOW: u64 = 1_770_000_000;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-p2p-guard-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

async fn spawn_guarded_server(
    server: OmniNodeServer,
) -> (
    PeerId,
    Multiaddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let task =
        tokio::spawn(async move { server.serve_until_with_addr(shutdown_rx, bound_tx).await });
    let (peer_id, addr) = bound_rx.await.expect("omninode vinculado");
    (peer_id, addr, shutdown_tx, task)
}

/// Teste negativo obrigatório (`I-12`, `I-14`, `P2P-AC25`, `P2P-AC26`):
/// flood além do `TokenBucketRateLimiter` deve sofrer throttling imediato, acionar quarentena
/// persistente com backoff exponencial, propagar `RevocationSignal` para governança/status e
/// bloquear novas requisições do peer abusivo sem impactar peers honestos.
#[tokio::test]
async fn neg_p1_p7_flood_beyond_rate_limit_must_throttle_and_quarantine() {
    let dir = unique_temp_dir("flood-quarantine");
    let db_path = dir.join("omninode_guard.db");
    let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL");

    let abuser_kp = Keypair::generate_ed25519();
    let abuser_peer = abuser_kp.public().to_peer_id();
    let honest_kp = Keypair::generate_ed25519();
    let honest_peer = honest_kp.public().to_peer_id();

    let guard_policy = P2pGuardPolicy {
        max_established_incoming: 16,
        max_established_total: 32,
        max_established_per_peer: 2,
        rate_limit_capacity: 2,
        rate_limit_refill_per_sec: 0.0,
        worker_pool_concurrency: 4,
        quarantine: QuarantinePolicy {
            violation_threshold: 3,
            base_ban_secs: 60,
            max_ban_secs: 600,
            backoff_multiplier: 2,
            violation_window_secs: 300,
        },
        ..P2pGuardPolicy::default()
    };

    let admission = Arc::new(PeerAllowlist::new([abuser_peer, honest_peer]));
    let server = OmniNodeServer::with_libp2p(
        storage.clone(),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
        Keypair::generate_ed25519(),
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        admission,
        guard_policy,
    )
    .with_insecure_no_kya_handshake();
    let mut revocation_rx = server.subscribe_revocation_signals();
    let quarantine_mgr = server.quarantine_manager();

    let (server_peer, addr, shutdown_tx, server_task) = spawn_guarded_server(server).await;

    // 1. Primeiras 2 requisições dentro da capacidade do token bucket devem passar.
    for _ in 0..2 {
        let resp = send_request(
            &abuser_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .expect("requisição dentro do orçamento deve responder");
        assert!(matches!(resp, OmniNodeResponse::ChainStatus { .. }));
    }

    // 2. Violações 1 e 2 além da taxa: throttling explícito antes da quarentena.
    for expected_violation in 1..=2 {
        let resp = send_request(
            &abuser_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .expect("throttling deve retornar resposta de erro");
        match resp {
            OmniNodeResponse::Error { message } => {
                assert!(
                    message.contains("Limite de taxa excedido"),
                    "esperado throttling na violação {expected_violation}, obtido: {message}"
                );
            }
            other => panic!("esperado erro de throttling, obtido: {other:?}"),
        }
    }

    // 3. 3ª violação: atinge violation_threshold (3) -> aciona quarentena persistente + revogação.
    let quarantine_resp = send_request(
        &abuser_kp,
        server_peer,
        addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    match quarantine_resp {
        Ok(OmniNodeResponse::Error { message }) => {
            assert!(
                message.contains("quarentena"),
                "esperada mensagem de quarentena, obtido: {message}"
            );
        }
        Err(_) => {
            // Desconexão imediata após gravar a quarentena também é fail-closed válida.
        }
        Ok(other) => panic!("peer abusivo não pode ser admitido no flood: {other:?}"),
    }

    // Verifica estado persistido no SQLite WAL e sinal propagado à governança/status.
    let persisted = quarantine_mgr
        .check_quarantined(&abuser_peer.to_string())
        .expect("consultar quarentena")
        .expect("peer abusivo deve estar em quarentena ativa");
    assert_eq!(persisted.strike_count, 1);
    assert_eq!(persisted.last_reason, ViolationKind::RateLimitExceeded);
    assert!(persisted.banned_until_unix_secs > persisted.last_violation_unix_secs);

    let signal = tokio::time::timeout(Duration::from_secs(2), revocation_rx.recv())
        .await
        .expect("timeout aguardando RevocationSignal")
        .expect("RevocationSignal recebido");
    assert_eq!(signal.peer_id, abuser_peer.to_string());
    assert_eq!(signal.reason, ViolationKind::RateLimitExceeded);
    assert_eq!(signal.strike_count, 1);
    assert_eq!(
        signal.banned_until_unix_secs,
        persisted.banned_until_unix_secs
    );
    assert_ne!(signal.signal_digest, [0u8; 32]);

    // 4. Nova tentativa de requisição do peer em quarentena deve ser bloqueada na admissão.
    let blocked = send_request(
        &abuser_kp,
        server_peer,
        addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        blocked.is_err() || matches!(blocked, Ok(OmniNodeResponse::Error { .. })),
        "peer em quarentena não pode ter requisições admitidas: {blocked:?}"
    );

    // 5. Peer honesto independente continua operando normalmente no mesmo OmniNode.
    let honest_resp = send_request(&honest_kp, server_peer, addr, &OmniNodeRequest::ChainStatus)
        .await
        .expect("peer honesto deve operar normalmente");
    assert!(matches!(honest_resp, OmniNodeResponse::ChainStatus { .. }));

    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("join")
        .expect("encerramento limpo");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Garante que a quarentena sobrevive ao reinício completo do `OmniNodeServer` sobre o mesmo
/// banco SQLite WAL (`P2P-AC26`) e escala o tempo de banimento exponencialmente em reincidência.
#[tokio::test]
async fn quarantine_persists_across_omninode_restart_and_escalates_exponentially() {
    let dir = unique_temp_dir("restart-persistence");
    let db_path = dir.join("omninode_restart_quarantine.db");
    let clock = Arc::new(AtomicU64::new(BASE_NOW));

    let peer_kp = Keypair::generate_ed25519();
    let peer_id = peer_kp.public().to_peer_id();
    let peer_str = peer_id.to_string();

    let quarantine_policy = QuarantinePolicy {
        violation_threshold: 2,
        base_ban_secs: 30,
        max_ban_secs: 300,
        backoff_multiplier: 2,
        violation_window_secs: 120,
    };
    let guard_policy = P2pGuardPolicy {
        rate_limit_capacity: 1,
        rate_limit_refill_per_sec: 0.0,
        quarantine: quarantine_policy,
        ..P2pGuardPolicy::default()
    };

    // --- Instância 1: provoca strike 1 (banimento de 30s: até BASE_NOW + 30) ---
    {
        let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL instância 1");
        let broadcaster = Arc::new(BroadcastRevocationBroadcaster::new(16));
        let mut rx = broadcaster.subscribe();
        let manager = Arc::new(
            PeerQuarantineManager::new(
                quarantine_policy,
                storage.quarantine_store(),
                broadcaster as Arc<dyn RevocationBroadcaster>,
            )
            .expect("manager instância 1")
            .with_clock({
                let clock = Arc::clone(&clock);
                move || clock.load(Ordering::SeqCst)
            }),
        );

        let server = OmniNodeServer::with_libp2p(
            storage,
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
            Keypair::generate_ed25519(),
            SemanticInferenceRouter::new(),
            OmniNodeConfig::default(),
            Arc::new(PeerAllowlist::new([peer_id])),
            guard_policy.clone(),
        )
        .with_insecure_no_kya_handshake()
        .with_quarantine_manager(manager);

        let (server_peer, addr, shutdown_tx, server_task) = spawn_guarded_server(server).await;

        // Consome o único token permitido
        let ok = send_request(
            &peer_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .expect("1ª requisição permitida");
        assert!(matches!(ok, OmniNodeResponse::ChainStatus { .. }));

        // Violação 1 (aviso) + Violação 2 (quarentena strike 1)
        let _ = send_request(
            &peer_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await;
        let _ = send_request(&peer_kp, server_peer, addr, &OmniNodeRequest::ChainStatus).await;

        let sig1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout sinal strike 1")
            .expect("sinal strike 1");
        assert_eq!(sig1.strike_count, 1);
        assert_eq!(sig1.banned_until_unix_secs, BASE_NOW + 30);

        let _ = shutdown_tx.send(());
        server_task.await.expect("join 1").expect("exit 1");
    }

    // --- Instância 2 (após restart): reabre o mesmo SQLite WAL ---
    clock.store(BASE_NOW + 10, Ordering::SeqCst);
    {
        let storage = ChunkStorage::open(&db_path).expect("reabrir SQLite WAL instância 2");
        let persisted = storage
            .load_record(&peer_str)
            .expect("ler registro persistido")
            .expect("quarentena deve sobreviver ao restart");
        assert_eq!(persisted.strike_count, 1);
        assert_eq!(persisted.banned_until_unix_secs, BASE_NOW + 30);

        let broadcaster = Arc::new(BroadcastRevocationBroadcaster::new(16));
        let mut rx = broadcaster.subscribe();
        let manager = Arc::new(
            PeerQuarantineManager::new(
                quarantine_policy,
                storage.quarantine_store(),
                broadcaster as Arc<dyn RevocationBroadcaster>,
            )
            .expect("manager instância 2")
            .with_clock({
                let clock = Arc::clone(&clock);
                move || clock.load(Ordering::SeqCst)
            }),
        );

        let server = OmniNodeServer::with_libp2p(
            storage,
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
            Keypair::generate_ed25519(),
            SemanticInferenceRouter::new(),
            OmniNodeConfig::default(),
            Arc::new(PeerAllowlist::new([peer_id])),
            guard_policy,
        )
        .with_insecure_no_kya_handshake()
        .with_quarantine_manager(Arc::clone(&manager));

        // Ainda banido em BASE_NOW + 10 -> GuardAdmissionPolicy rejeita imediatamente
        assert!(matches!(
            server.admission_policy().check_peer(&peer_id),
            Err(PeerAdmissionError::Quarantined {
                banned_until_unix_secs,
                ..
            }) if banned_until_unix_secs == BASE_NOW + 30
        ));

        let (server_peer, addr, shutdown_tx, server_task) = spawn_guarded_server(server).await;

        let blocked_after_restart = send_request(
            &peer_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await;
        assert!(
            blocked_after_restart.is_err(),
            "peer em quarentena persistida deve continuar rejeitado após restart: {blocked_after_restart:?}"
        );

        // Avança o relógio além do 1º banimento e provoca reincidência -> strike 2 (60s = 2x base)
        clock.store(BASE_NOW + 31, Ordering::SeqCst);
        let ok_again = send_request(
            &peer_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .expect("após expirar ban 1, token inicial volta a ser aceito");
        assert!(matches!(ok_again, OmniNodeResponse::ChainStatus { .. }));

        let _ = send_request(
            &peer_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await;
        let _ = send_request(&peer_kp, server_peer, addr, &OmniNodeRequest::ChainStatus).await;

        let sig2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout sinal strike 2")
            .expect("sinal strike 2");
        assert_eq!(sig2.strike_count, 2);
        assert_eq!(sig2.banned_until_unix_secs, BASE_NOW + 31 + 60);

        let rec2 = manager
            .check_quarantined(&peer_str)
            .expect("consultar strike 2")
            .expect("peer banido no strike 2");
        assert_eq!(rec2.strike_count, 2);
        assert_eq!(rec2.banned_until_unix_secs, BASE_NOW + 31 + 60);

        let _ = shutdown_tx.send(());
        server_task.await.expect("join 2").expect("exit 2");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Garante que falhas repetidas de ACL e de handshake P0 KYA acionam quarentena persistente,
/// e que indisponibilidade do `QuarantineStore` falha fechado (`QuarantineStoreUnavailable`).
#[tokio::test]
async fn neg_repeated_acl_and_kya_handshake_failures_trigger_persistent_quarantine() {
    let dir = unique_temp_dir("acl-handshake-quarantine");
    let db_path = dir.join("omninode_acl_kya.db");
    let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL");

    let allowed_no_kya_kp = Keypair::generate_ed25519();
    let allowed_no_kya_peer = allowed_no_kya_kp.public().to_peer_id();
    let rogue_kp = Keypair::generate_ed25519();
    let rogue_peer = rogue_kp.public().to_peer_id();

    let guard_policy = P2pGuardPolicy {
        quarantine: QuarantinePolicy {
            violation_threshold: 2,
            base_ban_secs: 45,
            max_ban_secs: 360,
            backoff_multiplier: 2,
            violation_window_secs: 300,
        },
        ..P2pGuardPolicy::default()
    };

    let server = OmniNodeServer::with_libp2p(
        storage.clone(),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
        Keypair::generate_ed25519(),
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        Arc::new(PeerAllowlist::new([allowed_no_kya_peer])),
        guard_policy,
    )
    .with_handshake_verifier(Arc::new(DenyAllHandshakeVerifier));

    let quarantine_mgr = server.quarantine_manager();
    let (server_peer, addr, shutdown_tx, server_task) = spawn_guarded_server(server).await;

    // 1. Peer fora da ACL tenta conectar 2 vezes -> entra em quarentena persistente por AclDenied.
    for _ in 0..2 {
        let res = send_request(
            &rogue_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await;
        assert!(res.is_err(), "peer fora da ACL deve ser desconectado");
    }
    let rogue_rec = quarantine_mgr
        .check_quarantined(&rogue_peer.to_string())
        .expect("consultar rogue")
        .expect("peer fora da ACL deve entrar em quarentena após violações repetidas");
    assert_eq!(rogue_rec.last_reason, ViolationKind::AclDenied);
    assert_eq!(rogue_rec.strike_count, 1);

    // 2. Peer na ACL sem handshake P0 KYA válido tenta chamar RPC 2 vezes -> quarentena por HandshakeFailed.
    for _ in 0..2 {
        let res = send_request(
            &allowed_no_kya_kp,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await;
        assert!(
            res.is_err(),
            "peer sem handshake P0 KYA concluído deve ser desconectado"
        );
    }
    let kya_rec = quarantine_mgr
        .check_quarantined(&allowed_no_kya_peer.to_string())
        .expect("consultar peer sem KYA")
        .expect("falhas repetidas de handshake P0 devem acionar quarentena persistente");
    assert_eq!(kya_rec.last_reason, ViolationKind::HandshakeFailed);
    assert_eq!(kya_rec.strike_count, 1);

    let _ = shutdown_tx.send(());
    server_task.await.expect("join").expect("exit");

    // 3. Store de quarentena indisponível falha fechado mesmo para peer na allowlist.
    let broken_storage =
        ChunkStorage::new().with_quarantine_store(Arc::new(DenyAllQuarantineStore));
    let broken_server = OmniNodeServer::new(
        broken_storage,
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
        Keypair::generate_ed25519(),
        Arc::new(PeerAllowlist::new([allowed_no_kya_peer])),
    );
    assert!(matches!(
        broken_server
            .admission_policy()
            .check_peer(&allowed_no_kya_peer),
        Err(PeerAdmissionError::QuarantineStoreUnavailable { .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Teste positivo: operação normal sob carga permitida completa sem erros ou quarentena,
/// enquanto `BoundedWorkerPool` limita concorrência sem fila ilimitada.
#[tokio::test]
async fn pos_allowed_load_succeeds_and_bounded_worker_pool_prevents_unbounded_growth() {
    let dir = unique_temp_dir("positive-load");
    let db_path = dir.join("omninode_positive.db");
    let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL");

    let peer_a = Keypair::generate_ed25519();
    let peer_b = Keypair::generate_ed25519();
    let guard_policy = P2pGuardPolicy {
        max_established_incoming: 16,
        max_established_total: 32,
        max_established_per_peer: 4,
        rate_limit_capacity: 16,
        rate_limit_refill_per_sec: 16.0,
        worker_pool_concurrency: 4,
        ..P2pGuardPolicy::default()
    };

    let server = OmniNodeServer::with_libp2p(
        storage,
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
        Keypair::generate_ed25519(),
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        Arc::new(PeerAllowlist::new([
            peer_a.public().to_peer_id(),
            peer_b.public().to_peer_id(),
        ])),
        guard_policy.clone(),
    )
    .with_insecure_no_kya_handshake();
    let quarantine_mgr = server.quarantine_manager();
    let mut revocation_rx = server.subscribe_revocation_signals();
    let (server_peer, addr, shutdown_tx, server_task) = spawn_guarded_server(server).await;

    for i in 0..5u8 {
        let req = OmniNodeRequest::PreviewNextRoot {
            input_digest: hash_blake3(&[i, 1]),
            output_digest: hash_blake3(&[i, 2]),
        };
        let resp_a = send_request(&peer_a, server_peer, addr.clone(), &req)
            .await
            .expect("peer_a sob carga permitida");
        assert!(matches!(resp_a, OmniNodeResponse::NextRoot { .. }));

        let resp_b = send_request(
            &peer_b,
            server_peer,
            addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .expect("peer_b sob carga permitida");
        assert!(matches!(resp_b, OmniNodeResponse::ChainStatus { .. }));
    }

    assert!(quarantine_mgr
        .list_active_quarantines()
        .expect("listar quarentenas")
        .is_empty());
    assert!(revocation_rx.try_recv().is_err());

    // Verifica que BoundedWorkerPool derivado da mesma política falha fechado sem enfileirar ilimitadamente.
    let pool = BoundedWorkerPool::from_policy(&guard_policy);
    assert_eq!(pool.max_concurrency(), 4);
    let mut gates = Vec::new();
    let mut handles = Vec::new();
    for _ in 0..4 {
        let (tx, rx) = oneshot::channel::<()>();
        gates.push(tx);
        handles.push(
            pool.try_spawn(async move {
                let _ = rx.await;
            })
            .expect("adquirir slot no pool limitado"),
        );
    }
    assert_eq!(pool.available_permits(), 0);
    assert_eq!(
        pool.try_spawn(async {}).unwrap_err(),
        WorkerPoolError::Saturated
    );

    for tx in gates {
        let _ = tx.send(());
    }
    for h in handles {
        h.await.expect("concluir worker");
    }
    assert_eq!(pool.available_permits(), 4);

    let _ = shutdown_tx.send(());
    server_task.await.expect("join").expect("exit");
    let _ = std::fs::remove_dir_all(&dir);
}
