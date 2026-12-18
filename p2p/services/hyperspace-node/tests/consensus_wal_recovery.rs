use arkhe_afir::AfirSigner;
use arkhe_core::Digest32;
use arkhe_crypto::{
    GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, ProposalScope, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::consensus::{
    MysticetiConsensusEngine, PeerEndpoint, SelfImprovementProposal,
};
use hyperspace_node_service::p2p::{
    sign_frame, AfirReplaySnapshot, AnchorPayload, HyperspaceMessage, HyperspaceResponse,
    MmrAnchorCommitment,
};
use rand::rngs::OsRng;
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-hyperspace-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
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
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP ausente")
        })?;
    Ok((status, body.to_string()))
}

#[tokio::test]
async fn hyperspace_persists_dag_replay_and_anchors_across_restart() {
    let dir = unique_temp_dir("consensus-wal");
    let state_path = dir.join("hyperspace_state.db");

    let validator_kp = MlDsa65KeyPair::generate();
    let mut committee = BTreeMap::new();
    committee.insert("val-1".to_string(), validator_kp.public.clone());

    let peer_sk = SigningKey::generate(&mut OsRng);
    let peer_pk = peer_sk.verifying_key().to_bytes();
    let client_sk = SigningKey::generate(&mut OsRng);
    let client_pk = client_sk.verifying_key().to_bytes();

    // Gateway trust root para admissão de proposta RSI.
    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = SigningKey::generate(&mut OsRng);
    let gw_root = GatewayTrustRoot {
        gateway_id: "gw-wal-1".into(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema após UNIX_EPOCH")
        .as_secs();
    let afir_kp = MlDsa65KeyPair::generate();
    let afir_pubkey = afir_kp.public.clone();
    let afir_signer = AfirSigner::new(afir_kp);
    let afir_receipt = afir_signer
        .issue_receipt(
            "session-wal-1",
            1,
            now_secs,
            [7u8; 16],
            "bafk2-blake3-model-wal",
            arkhe_core::hash_blake3(b"input-wal"),
            arkhe_core::hash_blake3(b"output-wal"),
            arkhe_core::hash_blake3(b"root-wal-1"),
        )
        .expect("gerar recibo AFiR");
    let expected_afir_root = afir_receipt.inference_root;
    let anchor_payload = AnchorPayload::AfirReceipt(Box::new(afir_receipt));
    let anchor_bytes = serde_json::to_vec(&anchor_payload).expect("serializar AnchorPayload");

    let dag_block = DagBlock::new_signed(1, "val-1".into(), vec![], &anchor_bytes, &validator_kp);
    let expected_block_hash = dag_block.block_hash;

    let acc_hash = arkhe_core::hash_blake3(b"acc-wal-1");
    let delta_digest = arkhe_core::hash_blake3(b"delta-wal-1");
    let proposal = SelfImprovementProposal::new(
        "trainer-wal".into(),
        "RSI WAL persistence test".into(),
        "bafk2-blake3-wal".into(),
        acc_hash,
        now_secs,
        ProposalScope::ProtectedWeights,
    );
    let expected_proposal_id = proposal.proposal_id;
    let cert = RsiAdmissionCertificate::issue(
        proposal.proposal_id,
        acc_hash,
        delta_digest,
        arkhe_core::hash_blake3(b"nostr-wal-1"),
        ProposalScope::ProtectedWeights,
        arkhe_core::hash_blake3(b"manifest-wal-1"),
        now_secs + 5,
        "gw-wal-1".into(),
        &gw_pqc,
        &gw_ed,
    )
    .expect("emitir certificado RSI");

    let mmr_frame = sign_frame(
        "client-wal",
        &client_sk,
        serde_json::to_vec(&HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-wal-1".into(),
                1,
                arkhe_core::hash_blake3(b"mmr-peak-wal-1"),
                8,
                &gw_pqc,
                &gw_ed,
            ),
        })
        .unwrap(),
        now_secs,
    );
    let dag_frame = sign_frame(
        "peer-wal",
        &peer_sk,
        serde_json::to_vec(&HyperspaceMessage::DagBlockBroadcast {
            block: dag_block,
            anchor: anchor_payload,
            replay_snapshot: AfirReplaySnapshot::default(),
        })
        .unwrap(),
        now_secs,
    );

    // 1. Executa mutações em DAG, replay_guard, âncora AFiR verificada e propostas RSI e encerra.
    {
        let mut engine = MysticetiConsensusEngine::open_with_validators(
            "node-wal-1".into(),
            committee.clone(),
            &state_path,
        )
        .expect("abrir motor Hyperspace com SQLite WAL")
        .with_gateway_policy(GatewayTrustPolicy::single(gw_root.clone()));

        engine
            .add_peer(PeerEndpoint {
                node_id: "peer-wal".into(),
                addr: "127.0.0.1:9999".parse().unwrap(),
                pubkey: peer_pk,
            })
            .expect("adicionar peer");
        engine.allow_client(client_pk);
        engine
            .add_trusted_afir_key(afir_pubkey)
            .expect("registrar chave AFiR confiável");

        assert!(matches!(
            engine.process_authenticated_frame(&dag_frame, now_secs).await,
            HyperspaceResponse::Ack { block_hash, round: 1 } if block_hash == expected_block_hash
        ));
        assert!(matches!(
            engine
                .process_authenticated_frame(&mmr_frame, now_secs)
                .await,
            HyperspaceResponse::Rejected { .. }
        ));
        assert_eq!(
            engine
                .admit_rsi_proposal(proposal, &[cert], &delta_digest)
                .expect("admitir proposta RSI"),
            expected_proposal_id
        );
    }

    // 2. Reabre o motor a partir do mesmo arquivo SQLite WAL e verifica recuperação completa.
    {
        let reopened = MysticetiConsensusEngine::open("node-wal-1".into(), &state_path)
            .expect("reabrir motor Hyperspace do SQLite WAL");
        reopened.allow_client(client_pk);

        assert!(reopened.is_state_store_healthy());
        assert_eq!(
            reopened.current_round().expect("current_round"),
            1,
            "rodada do DAG deve ser recuperada após reinício"
        );
        assert!(
            reopened
                .is_afir_root_anchored(&expected_afir_root)
                .expect("is_afir_root_anchored"),
            "raiz AFiR ancorada deve sobreviver ao reinício"
        );
        assert!(
            reopened.is_proposal_admitted(&expected_proposal_id),
            "proposta RSI admitida deve sobreviver ao reinício"
        );
        assert!(
            reopened
                .replay_snapshot()
                .expect("replay_snapshot")
                .tracked_entries
                >= 2,
            "entradas da guarda de replay devem ser restauradas"
        );

        // Reenviar o mesmo frame após o reinício deve ser rejeitado pelo AfirReplayGuard restaurado.
        let replay_resp = reopened
            .process_authenticated_frame(&mmr_frame, now_secs + 1)
            .await;
        assert!(
            matches!(replay_resp, HyperspaceResponse::Rejected { .. }),
            "replay pós-reinício deve ser rejeitado, obtido: {replay_resp:?}"
        );

        // 3. Envenena o mutex do DAG e verifica ausência de pânico e resposta Rejected fail-closed.
        let dag_arc = reopened.dag.clone();
        let _ = std::thread::spawn(move || {
            let _guard = dag_arc.lock().unwrap();
            panic!("envenenamento intencional do mutex do DAG");
        })
        .join();

        assert!(!reopened.is_dag_healthy());
        assert!(reopened.current_round().is_err());
        assert!(reopened.is_block_finalized(&Digest32::default()).is_err());
        let query_frame = sign_frame(
            "client-wal",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
            now_secs + 2,
        );
        let poisoned_resp = reopened
            .process_authenticated_frame(&query_frame, now_secs + 2)
            .await;
        assert!(
            matches!(poisoned_resp, HyperspaceResponse::Rejected { .. }),
            "mutex envenenado deve retornar Rejected sem pânico, obtido: {poisoned_resp:?}"
        );
    }

    // 4. Inicia o binário real hyperspace-node-service, valida /readyz e /metrics e envia SIGTERM.
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let bin = env!("CARGO_BIN_EXE_hyperspace-node-service");
    let mut child = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-wal-bin")
        .env("HYPERSPACE_BIND_ADDR", bind_addr.to_string())
        .env("HYPERSPACE_HEALTH_ADDR", health_addr.to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário hyperspace-node-service");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(health_addr, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "hyperspace-node-service não ficou pronto em /readyz");

    let (metrics_status, metrics_body) = http_get(health_addr, "/metrics")
        .await
        .expect("consultar /metrics do hyperspace-node-service");
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("# TYPE") || metrics_body.contains("http_requests_total"),
        "esperado texto Prometheus em /metrics, obtido: {metrics_body}"
    );

    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("enviar SIGTERM ao hyperspace-node-service");
        assert!(kill_status.success());

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child
                .try_wait()
                .expect("consultar saída do hyperspace-node-service")
            {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "hyperspace-node-service não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            exit_status.code(),
            Some(0),
            "hyperspace-node-service deve sair com código 0 após SIGTERM"
        );
    }

    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
