//! Teste consumidor de durabilidade WAL, proteção contra pânico de mutex, `/metrics`
//! e encerramento gracioso (`SIGTERM`) do `hyperspace-node`.
//!
//! Falha se o `hyperspace-node`:
//! - perder estado DAG, guarda de replay, âncoras AFiR/MMR ou propostas admitidas após reinício;
//! - entrar em pânico em `.lock().unwrap()` ao encontrar mutex envenenado;
//! - omitir `GET /metrics` no listener administrativo loopback;
//! - ignorar `SIGTERM`.

use arkhe_crypto::{
    GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, ProposalScope, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::consensus::{
    MysticetiConsensusEngine, PeerEndpoint, SelfImprovementProposal,
};
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthMonitor};
use hyperspace_node_service::p2p::{
    sign_frame, AfirReplaySnapshot, AnchorPayload, HyperspaceMessage, HyperspaceResponse,
    MmrAnchorCommitment,
};
use rand::rngs::OsRng;
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-hyperspace-wal-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

fn free_loopback_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("alocar porta efêmera");
    listener.local_addr().unwrap().port()
}

async fn http_get(addr: SocketAddr, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "resposta HTTP inválida")
    })?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP inválido")
        })?;
    Ok((status, body.to_string()))
}

#[tokio::test]
async fn hyperspace_persists_dag_replay_and_anchors_across_restart() {
    let dir = temp_test_dir("recovery");
    let db_path = dir.join("hyperspace.sqlite");

    let validator_kp = MlDsa65KeyPair::generate();
    let mut committee = BTreeMap::new();
    committee.insert("val-1".to_string(), validator_kp.public.clone());

    let peer_sk = SigningKey::generate(&mut OsRng);
    let peer_pk = peer_sk.verifying_key().to_bytes();

    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = SigningKey::generate(&mut OsRng);
    let gw_root = GatewayTrustRoot {
        gateway_id: "gw-wal-test".into(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    };
    let gw_policy = GatewayTrustPolicy::single(gw_root);

    let peak_hash = arkhe_core::hash_blake3(b"mmr-peak-wal-test");
    let mmr_msg = HyperspaceMessage::SubmitMmrAnchor {
        commitment: MmrAnchorCommitment {
            device_id: "dev-wal-1".into(),
            checkpoint_seq: 1,
            bagged_peak_hash: peak_hash,
            total_leaves: 8,
        },
    };
    let mmr_frame = sign_frame("peer-1", &peer_sk, serde_json::to_vec(&mmr_msg).unwrap());

    let dag_block = DagBlock::new_signed(
        1,
        "val-1".to_string(),
        Vec::new(),
        b"tx-wal-1",
        &validator_kp,
    );
    let dag_msg = HyperspaceMessage::DagBlockBroadcast {
        block: dag_block.clone(),
        anchor: AnchorPayload::MmrRoot(MmrAnchorCommitment {
            device_id: "dev-wal-1".into(),
            checkpoint_seq: 1,
            bagged_peak_hash: peak_hash,
            total_leaves: 8,
        }),
        replay_snapshot: AfirReplaySnapshot::default(),
    };
    let dag_frame = sign_frame("peer-1", &peer_sk, serde_json::to_vec(&dag_msg).unwrap());

    let eval_hash = arkhe_core::hash_blake3(b"eval-verdict-wal");
    let delta_digest = arkhe_core::hash_blake3(b"delta-bundle-wal");
    let proposal = SelfImprovementProposal::new(
        "agent-1".into(),
        "atualização durável".into(),
        "bafy-wal-1".into(),
        eval_hash,
        1_700_000_100,
        ProposalScope::ProtectedWeights,
    );
    let cert = RsiAdmissionCertificate::issue(
        proposal.proposal_id,
        eval_hash,
        delta_digest,
        arkhe_core::hash_blake3(b"nostr-evt-wal"),
        ProposalScope::ProtectedWeights,
        arkhe_core::hash_blake3(b"manifest-wal"),
        1_700_000_101,
        "gw-wal-test".into(),
        &gw_pqc,
        &gw_ed,
    )
    .expect("emitir certificado RSI");
    let proposal_id = proposal.proposal_id;

    // 1. Primeira execução: inserir bloco DAG, âncora MMR e proposta admitida.
    {
        let mut engine = MysticetiConsensusEngine::open_with_validators(
            "node-wal-1".into(),
            committee.clone(),
            &db_path,
        )
        .expect("abrir engine SQLite WAL")
        .with_gateway_policy(gw_policy.clone());

        engine.add_peer(PeerEndpoint {
            node_id: "peer-1".into(),
            addr: "127.0.0.1:9999".parse().unwrap(),
            pubkey: peer_pk,
        });

        let dag_resp = engine.process_authenticated_frame(&dag_frame, 1_700_000_100);
        assert!(
            matches!(dag_resp, HyperspaceResponse::Ack { round: 1, .. }),
            "bloco DAG deve ser aceito: {dag_resp:?}"
        );
        let mmr_resp = engine.process_authenticated_frame(&mmr_frame, 1_700_000_100);
        assert!(
            matches!(mmr_resp, HyperspaceResponse::Anchored { .. }),
            "âncora MMR deve ser aceita: {mmr_resp:?}"
        );
        let admitted_id = engine
            .admit_rsi_proposal(proposal, &[cert], &delta_digest)
            .expect("proposta RSI deve ser admitida");
        assert_eq!(admitted_id, proposal_id);
        assert_eq!(engine.current_round(), 1);
        assert_eq!(engine.dag_block_count().unwrap(), 1);
        assert!(engine.is_mmr_root_anchored(&peak_hash));
        assert!(engine.is_proposal_admitted(&proposal_id));
    }

    // 2. Simular reinício abrindo novamente o mesmo SQLite WAL.
    let reopened =
        MysticetiConsensusEngine::open_with_validators("node-wal-1".into(), committee, &db_path)
            .expect("reabrir engine SQLite WAL");
    reopened.add_peer(PeerEndpoint {
        node_id: "peer-1".into(),
        addr: "127.0.0.1:9999".parse().unwrap(),
        pubkey: peer_pk,
    });

    assert_eq!(
        reopened.current_round(),
        1,
        "rodada DAG deve persistir após reinício"
    );
    assert_eq!(
        reopened.dag_block_count().unwrap(),
        1,
        "bloco DAG deve persistir após reinício"
    );
    assert!(
        reopened.is_mmr_root_anchored(&peak_hash),
        "âncora MMR deve persistir após reinício"
    );
    assert!(
        reopened.is_proposal_admitted(&proposal_id),
        "proposta admitida deve persistir após reinício"
    );
    assert!(
        reopened.replay_snapshot().tracked_entries >= 2,
        "guarda de replay deve restaurar entradas após reinício"
    );

    // Reenviar o mesmo frame MMR após o reinício deve ser rejeitado pela guarda de replay restaurada.
    let replay_resp = reopened.process_authenticated_frame(&mmr_frame, 1_700_000_101);
    assert!(
        matches!(replay_resp, HyperspaceResponse::Rejected { .. }),
        "replay após reinício deve ser rejeitado: {replay_resp:?}"
    );

    // 3. Verificar exposição de GET /metrics no servidor administrativo loopback.
    let monitor = HyperspaceHealthMonitor::new(&reopened);
    let (health_addr, health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
            .await
            .expect("iniciar servidor administrativo loopback");
    let (health_status, _) = http_get(health_addr, "/healthz").await.unwrap();
    assert_eq!(health_status, 200);
    let (metrics_status, metrics_body) = http_get(health_addr, "/metrics").await.unwrap();
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("http_requests_total"),
        "GET /metrics deve expor http_requests_total; obtido: {metrics_body}"
    );
    health_handle.abort();

    // 4. Envenenar mutex DAG e confirmar ausência de pânico em .lock().unwrap().
    reopened.poison_dag_lock_for_test();
    assert!(!reopened.is_dag_healthy());
    assert_eq!(reopened.current_round(), 0);
    assert!(!reopened.is_block_finalized(&dag_block.block_hash));
    assert!(reopened.dag_block_count().is_err());
    let status_frame = sign_frame(
        "peer-1",
        &peer_sk,
        serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
    );
    let poisoned_resp = reopened.process_authenticated_frame(&status_frame, 1_700_000_102);
    assert!(
        matches!(poisoned_resp, HyperspaceResponse::Rejected { .. }),
        "mutex envenenado deve retornar Rejected sem pânico: {poisoned_resp:?}"
    );

    // 5. Iniciar binário real `hyperspace-node-service`, validar /readyz + /metrics e enviar SIGTERM.
    #[cfg(unix)]
    {
        let p2p_port = free_loopback_port();
        let admin_port = free_loopback_port();
        let admin_addr: SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
        let bin = env!("CARGO_BIN_EXE_hyperspace-node-service");

        let mut child = std::process::Command::new(bin)
            .env("HYPERSPACE_NODE_ID", "node-wal-sigterm")
            .env("HYPERSPACE_BIND_ADDR", format!("127.0.0.1:{p2p_port}"))
            .env("HYPERSPACE_HEALTH_ADDR", admin_addr.to_string())
            .env("HYPERSPACE_DB_PATH", &db_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iniciar binário hyperspace-node-service");

        let mut ready = false;
        for _ in 0..50 {
            if let Ok((200, _)) = http_get(admin_addr, "/readyz").await {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "hyperspace-node-service não ficou pronto em /readyz");

        let (m_status, m_body) = http_get(admin_addr, "/metrics").await.unwrap();
        assert_eq!(m_status, 200);
        assert!(m_body.contains("http_requests_total"));

        let pid = child.id();
        let kill_status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("enviar SIGTERM ao hyperspace-node-service");
        assert!(kill_status.success(), "falha ao enviar SIGTERM");

        let exit_status = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .expect("hyperspace-node-service ignorou SIGTERM (timeout)")
        .expect("join spawn_blocking")
        .expect("aguardar saída do hyperspace-node-service");
        assert!(
            exit_status.success(),
            "hyperspace-node-service deve sair com código 0 após SIGTERM; obtido: {exit_status:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
