use arkhe_afir::AfirSigner;
use arkhe_core::Digest32;
use arkhe_crypto::{
    GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, ProposalScope, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::bootstrap::{BOOTSTRAP_CONFIG_PATH_ENV, COMMITTEE_PATH_ENV};
use hyperspace_node_service::consensus::{
    MysticetiConsensusEngine, PeerEndpoint, SelfImprovementProposal,
};
use hyperspace_node_service::handshake::{write_handshake_v2, P2pHandshakeV2};
use hyperspace_node_service::keystore::{default_transport_key_path, VALIDATOR_KEY_HEX_ENV};
use hyperspace_node_service::p2p::{
    read_frame, sign_frame, write_frame, AfirReplaySnapshot, AnchorPayload, HyperspaceMessage,
    HyperspaceResponse, MmrAnchorCommitment, P2pError,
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

async fn wait_until_ready(health_addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(health_addr, "/readyz").await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("hyperspace-node-service não ficou pronto em /readyz ({health_addr})");
}

async fn send_query_status_capture_server_pubkey(
    bind_addr: SocketAddr,
    sender_id: &str,
    client_sk: &SigningKey,
) -> Result<([u8; 32], HyperspaceResponse), P2pError> {
    let mut stream = TcpStream::connect(bind_addr).await?;
    let _ = stream.set_nodelay(true);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let handshake = P2pHandshakeV2::new_signed_random(client_sk, now_secs);
    write_handshake_v2(&mut stream, &handshake).await?;

    let payload = serde_json::to_vec(&HyperspaceMessage::QueryStatus)?;
    let frame = sign_frame(sender_id, client_sk, payload, now_secs);
    write_frame(&mut stream, &frame).await?;

    let resp_frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "read",
            elapsed: Duration::from_secs(5),
        })??;
    let resp: HyperspaceResponse = serde_json::from_slice(&resp_frame.payload)?;
    Ok((resp_frame.sender_pubkey, resp))
}

async fn stop_child_gracefully(child: &mut std::process::Child) {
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
}

#[tokio::test]
async fn hyperspace_binary_persists_ed25519_identity_and_accepts_bootstrapped_peer() {
    let dir = unique_temp_dir("ed25519-bootstrap-e2e");
    let state_path = dir.join("hyperspace_state.db");
    let bootstrap_path = dir.join("bootstrap.json");

    let peer_sk = SigningKey::generate(&mut OsRng);
    let client_sk = SigningKey::generate(&mut OsRng);
    let rogue_sk = SigningKey::generate(&mut OsRng);
    let afir_kp = MlDsa65KeyPair::generate();
    let mmr_pqc_kp = MlDsa65KeyPair::generate();
    let mmr_ed_sk = SigningKey::generate(&mut OsRng);
    let gw_pqc_kp = MlDsa65KeyPair::generate();
    let gw_ed_sk = SigningKey::generate(&mut OsRng);

    let manifest = serde_json::json!({
        "peers": [
            {
                "node_id": "peer-bootstrap-1",
                "addr": "127.0.0.1:19999",
                "pubkey_hex": hex::encode(peer_sk.verifying_key().to_bytes())
            }
        ],
        "allowed_clients": [
            hex::encode(client_sk.verifying_key().to_bytes())
        ],
        "trusted_afir_keys": [
            hex::encode(&afir_kp.public.key_bytes)
        ],
        "trusted_mmr_pqc_keys": [
            hex::encode(&mmr_pqc_kp.public.key_bytes)
        ],
        "trusted_mmr_ed25519_keys": [
            hex::encode(mmr_ed_sk.verifying_key().to_bytes())
        ],
        "gateway_policy": {
            "trusted_gateways": [
                {
                    "gateway_id": "gw-bootstrap-1",
                    "pqc_pubkey_hex": hex::encode(&gw_pqc_kp.public.key_bytes),
                    "ed25519_pubkey_hex": hex::encode(gw_ed_sk.verifying_key().to_bytes())
                }
            ],
            "required_quorum": 1
        }
    });
    std::fs::write(
        &bootstrap_path,
        serde_json::to_vec_pretty(&manifest).expect("serializar manifesto de bootstrap"),
    )
    .expect("gravar manifesto de bootstrap");

    let bin = env!("CARGO_BIN_EXE_hyperspace-node-service");

    // 1. Primeira execução do binário real com HYPERSPACE_STATE_PATH + HYPERSPACE_BOOTSTRAP_CONFIG_PATH.
    let bind_addr_1 = free_loopback_addr();
    let health_addr_1 = free_loopback_addr();
    let mut child_1 = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-bootstrap-e2e")
        .env("HYPERSPACE_BIND_ADDR", bind_addr_1.to_string())
        .env("HYPERSPACE_HEALTH_ADDR", health_addr_1.to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &bootstrap_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar primeira instância do hyperspace-node-service");

    wait_until_ready(health_addr_1).await;

    // Verifica arquivo 0600 de chave Ed25519 de transporte criado ao lado de state_path.
    let transport_key_path = default_transport_key_path(&state_path);
    assert!(
        transport_key_path.exists(),
        "arquivo de chave Ed25519 de transporte deve ser persistido"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&transport_key_path)
            .expect("ler metadados da chave de transporte")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "chave Ed25519 de transporte deve ter permissão estrita 0600"
        );
    }

    // Cliente autorizado no manifesto executa handshake + QueryStatus e recebe Status válido.
    let (server_pubkey_pre_restart, status_pre) =
        send_query_status_capture_server_pubkey(bind_addr_1, "client-bootstrap", &client_sk)
            .await
            .expect("cliente autorizado no manifesto deve receber resposta válida pré-restart");
    assert!(
        matches!(
            status_pre,
            HyperspaceResponse::Status { ref node_id, .. } if node_id == "node-bootstrap-e2e"
        ),
        "esperado HyperspaceResponse::Status pré-restart, obtido {status_pre:?}"
    );

    // Peer autorizado no manifesto também deve ser aceito.
    let (server_pubkey_peer_view, peer_status) =
        send_query_status_capture_server_pubkey(bind_addr_1, "peer-bootstrap-1", &peer_sk)
            .await
            .expect("peer autorizado no manifesto deve receber resposta válida");
    assert_eq!(server_pubkey_peer_view, server_pubkey_pre_restart);
    assert!(matches!(peer_status, HyperspaceResponse::Status { .. }));

    // Cliente não autorizado deve ser rejeitado (fail-closed no handshake).
    let rogue_res =
        send_query_status_capture_server_pubkey(bind_addr_1, "rogue-client", &rogue_sk).await;
    assert!(
        !matches!(rogue_res, Ok((_, HyperspaceResponse::Status { .. }))),
        "cliente não autorizado jamais deve receber Status, obtido: {rogue_res:?}"
    );

    // Encerra com SIGTERM.
    stop_child_gracefully(&mut child_1).await;

    // 2. Reinicia o binário com o mesmo HYPERSPACE_STATE_PATH e confirma identidade Ed25519 idêntica.
    let bind_addr_2 = free_loopback_addr();
    let health_addr_2 = free_loopback_addr();
    let mut child_2 = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-bootstrap-e2e")
        .env("HYPERSPACE_BIND_ADDR", bind_addr_2.to_string())
        .env("HYPERSPACE_HEALTH_ADDR", health_addr_2.to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &bootstrap_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("reiniciar hyperspace-node-service");

    wait_until_ready(health_addr_2).await;

    let (server_pubkey_post_restart, status_post) =
        send_query_status_capture_server_pubkey(bind_addr_2, "client-bootstrap", &client_sk)
            .await
            .expect("cliente autorizado deve continuar sendo aceito pós-restart");
    assert_eq!(
        server_pubkey_post_restart, server_pubkey_pre_restart,
        "chave pública Ed25519 do servidor pós-restart deve ser idêntica à pré-restart"
    );
    assert!(
        matches!(
            status_post,
            HyperspaceResponse::Status { ref node_id, .. } if node_id == "node-bootstrap-e2e"
        ),
        "esperado HyperspaceResponse::Status pós-restart, obtido {status_post:?}"
    );

    stop_child_gracefully(&mut child_2).await;

    // 3. Fail-closed: manifesto ausente ou malformado deve abortar startup com exit code 1.
    let missing_manifest_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-bootstrap-missing")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, dir.join("nao-existe.json"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com manifesto ausente");
    assert_eq!(
        missing_manifest_status.code(),
        Some(1),
        "manifesto ausente deve abortar startup com código 1"
    );

    let malformed_path = dir.join("malformed.json");
    std::fs::write(&malformed_path, "{invalido").expect("gravar JSON malformado");
    let malformed_manifest_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-bootstrap-malformed")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &malformed_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com manifesto malformado");
    assert_eq!(
        malformed_manifest_status.code(),
        Some(1),
        "manifesto malformado deve abortar startup com código 1"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

async fn send_signed_message(
    bind_addr: SocketAddr,
    sender_id: &str,
    sender_sk: &SigningKey,
    msg: &HyperspaceMessage,
    now_secs: u64,
) -> Result<HyperspaceResponse, P2pError> {
    let mut stream = TcpStream::connect(bind_addr).await?;
    let _ = stream.set_nodelay(true);
    let handshake = P2pHandshakeV2::new_signed_random(sender_sk, now_secs);
    write_handshake_v2(&mut stream, &handshake).await?;

    let payload = serde_json::to_vec(msg)?;
    let frame = sign_frame(sender_id, sender_sk, payload, now_secs);
    write_frame(&mut stream, &frame).await?;

    let resp_frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "read",
            elapsed: Duration::from_secs(5),
        })??;
    let resp: HyperspaceResponse = serde_json::from_slice(&resp_frame.payload)?;
    Ok(resp)
}

#[tokio::test]
async fn hyperspace_binary_accepts_multinode_dag_block_broadcast_from_committee_env() {
    let dir = unique_temp_dir("committee-env-e2e");
    let state_path = dir.join("hyperspace_state.db");
    let bootstrap_path = dir.join("bootstrap.json");
    let committee_path = dir.join("committee.json");

    let local_val_kp = MlDsa65KeyPair::generate();
    let remote_val_kp = MlDsa65KeyPair::generate();
    let rogue_val_kp = MlDsa65KeyPair::generate();
    let peer_sk = SigningKey::generate(&mut OsRng);
    let afir_kp = MlDsa65KeyPair::generate();
    let afir_pubkey = afir_kp.public.clone();
    let afir_signer = AfirSigner::new(afir_kp);

    let bootstrap_manifest = serde_json::json!({
        "peers": [
            {
                "node_id": "node-committee-2",
                "addr": "127.0.0.1:19998",
                "pubkey_hex": hex::encode(peer_sk.verifying_key().to_bytes())
            }
        ],
        "trusted_afir_keys": [
            hex::encode(&afir_pubkey.key_bytes)
        ]
    });
    std::fs::write(
        &bootstrap_path,
        serde_json::to_vec_pretty(&bootstrap_manifest).expect("serializar manifesto de bootstrap"),
    )
    .expect("gravar manifesto de bootstrap");

    let committee_manifest = serde_json::json!({
        "node-committee-1": hex::encode(&local_val_kp.public.key_bytes),
        "node-committee-2": hex::encode(&remote_val_kp.public.key_bytes)
    });
    std::fs::write(
        &committee_path,
        serde_json::to_vec_pretty(&committee_manifest).expect("serializar manifesto de comitê"),
    )
    .expect("gravar manifesto de comitê");

    let bin = env!("CARGO_BIN_EXE_hyperspace-node-service");
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();

    let mut child = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-committee-1")
        .env("HYPERSPACE_BIND_ADDR", bind_addr.to_string())
        .env("HYPERSPACE_HEALTH_ADDR", health_addr.to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(
            VALIDATOR_KEY_HEX_ENV,
            hex::encode(local_val_kp.to_private_bytes()),
        )
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &bootstrap_path)
        .env(COMMITTEE_PATH_ENV, &committee_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar hyperspace-node-service com HYPERSPACE_COMMITTEE_PATH");

    wait_until_ready(health_addr).await;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema após UNIX_EPOCH")
        .as_secs();

    // 1. Bloco DAG assinado pelo validador remoto presente em HYPERSPACE_COMMITTEE_PATH deve ser aceito (Ack).
    let afir_receipt = afir_signer
        .issue_receipt(
            "session-committee-1",
            1,
            now_secs,
            [9u8; 16],
            "bafk2-blake3-model-committee",
            arkhe_core::hash_blake3(b"input-committee"),
            arkhe_core::hash_blake3(b"output-committee"),
            arkhe_core::hash_blake3(b"root-committee-1"),
        )
        .expect("gerar recibo AFiR");
    let anchor_payload = AnchorPayload::AfirReceipt(Box::new(afir_receipt));
    let anchor_bytes = serde_json::to_vec(&anchor_payload).expect("serializar AnchorPayload");
    let remote_block = DagBlock::new_signed(
        1,
        "node-committee-2".into(),
        vec![],
        &anchor_bytes,
        &remote_val_kp,
    );
    let expected_block_hash = remote_block.block_hash;

    let broadcast_resp = send_signed_message(
        bind_addr,
        "node-committee-2",
        &peer_sk,
        &HyperspaceMessage::DagBlockBroadcast {
            block: remote_block,
            anchor: anchor_payload,
            replay_snapshot: AfirReplaySnapshot::default(),
        },
        now_secs,
    )
    .await
    .expect("enviar DagBlockBroadcast de validador remoto do comitê");
    assert!(
        matches!(
            broadcast_resp,
            HyperspaceResponse::Ack { block_hash, round: 1 } if block_hash == expected_block_hash
        ),
        "bloco DAG de validador remoto presente em HYPERSPACE_COMMITTEE_PATH deve retornar Ack, obtido: {broadcast_resp:?}"
    );

    // 2. Bloco DAG assinado por validador ausente do comitê deve ser rejeitado (fail-closed).
    let rogue_receipt = afir_signer
        .issue_receipt(
            "session-committee-rogue",
            2,
            now_secs,
            [10u8; 16],
            "bafk2-blake3-model-committee",
            arkhe_core::hash_blake3(b"input-rogue"),
            arkhe_core::hash_blake3(b"output-rogue"),
            arkhe_core::hash_blake3(b"root-committee-rogue"),
        )
        .expect("gerar recibo AFiR para bloco não confiável");
    let rogue_anchor = AnchorPayload::AfirReceipt(Box::new(rogue_receipt));
    let rogue_anchor_bytes = serde_json::to_vec(&rogue_anchor).expect("serializar AnchorPayload");
    let rogue_block = DagBlock::new_signed(
        1,
        "node-rogue-3".into(),
        vec![],
        &rogue_anchor_bytes,
        &rogue_val_kp,
    );
    let rogue_resp = send_signed_message(
        bind_addr,
        "node-committee-2",
        &peer_sk,
        &HyperspaceMessage::DagBlockBroadcast {
            block: rogue_block,
            anchor: rogue_anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        },
        now_secs,
    )
    .await
    .expect("enviar DagBlockBroadcast de validador fora do comitê");
    assert!(
        matches!(rogue_resp, HyperspaceResponse::Rejected { .. }),
        "validador fora do comitê deve ser rejeitado, obtido: {rogue_resp:?}"
    );

    stop_child_gracefully(&mut child).await;

    // 3. Fail-closed: arquivo ausente em HYPERSPACE_COMMITTEE_PATH deve abortar startup com exit code 1.
    let missing_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-committee-missing")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", dir.join("missing_state.db"))
        .env(COMMITTEE_PATH_ENV, dir.join("nao-existe-committee.json"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com comitê ausente");
    assert_eq!(
        missing_status.code(),
        Some(1),
        "manifesto de comitê ausente deve abortar startup com código 1"
    );

    // 4. Fail-closed: comitê vazio `{}` deve abortar startup com exit code 1.
    let empty_committee_path = dir.join("empty_committee.json");
    std::fs::write(&empty_committee_path, "{}").expect("gravar comitê vazio");
    let empty_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-committee-empty")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", dir.join("empty_state.db"))
        .env(COMMITTEE_PATH_ENV, &empty_committee_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com comitê vazio");
    assert_eq!(
        empty_status.code(),
        Some(1),
        "manifesto de comitê vazio deve abortar startup com código 1"
    );

    // 5. Fail-closed: divergência entre chave local e entrada no comitê (CommitteeMismatch) aborta com código 1.
    let mismatch_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-committee-1")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", dir.join("mismatch_state.db"))
        .env(
            VALIDATOR_KEY_HEX_ENV,
            hex::encode(rogue_val_kp.to_private_bytes()),
        )
        .env(COMMITTEE_PATH_ENV, &committee_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com chave divergente do comitê");
    assert_eq!(
        mismatch_status.code(),
        Some(1),
        "divergência entre chave local e HYPERSPACE_COMMITTEE_PATH deve abortar com código 1"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hyperspace_binary_accepts_multinode_dag_block_broadcast_from_bootstrapped_committee() {
    let dir = unique_temp_dir("multinode-validators-e2e");
    let state_path = dir.join("hyperspace_state.db");
    let bootstrap_path = dir.join("bootstrap.json");

    let local_validator_kp = MlDsa65KeyPair::generate();
    let remote_validator_kp = MlDsa65KeyPair::generate();
    let wrong_local_validator_kp = MlDsa65KeyPair::generate();
    let remote_peer_sk = SigningKey::generate(&mut OsRng);
    let afir_kp = MlDsa65KeyPair::generate();
    let afir_pubkey = afir_kp.public.clone();

    let manifest = serde_json::json!({
        "peers": [
            {
                "node_id": "val-remote-b",
                "addr": "127.0.0.1:19998",
                "pubkey_hex": hex::encode(remote_peer_sk.verifying_key().to_bytes())
            }
        ],
        "trusted_afir_keys": [
            hex::encode(&afir_pubkey.key_bytes)
        ],
        "validators": {
            "node-local-a": hex::encode(&local_validator_kp.public.key_bytes),
            "val-remote-b": hex::encode(&remote_validator_kp.public.key_bytes)
        }
    });
    std::fs::write(
        &bootstrap_path,
        serde_json::to_vec_pretty(&manifest).expect("serializar manifesto de bootstrap"),
    )
    .expect("gravar manifesto de bootstrap");

    let local_validator_secret_hex = hex::encode(local_validator_kp.to_private_bytes());
    let wrong_local_validator_secret_hex = hex::encode(wrong_local_validator_kp.to_private_bytes());
    let bin = env!("CARGO_BIN_EXE_hyperspace-node-service");

    // 1. Inicia o binário real com comitê de 2 validadores no manifesto de bootstrap.
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let mut child = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-local-a")
        .env("HYPERSPACE_BIND_ADDR", bind_addr.to_string())
        .env("HYPERSPACE_HEALTH_ADDR", health_addr.to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(VALIDATOR_KEY_HEX_ENV, &local_validator_secret_hex)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &bootstrap_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário hyperspace-node-service com comitê multi-nó");

    wait_until_ready(health_addr).await;

    // 2. Envia DagBlockBroadcast assinado por val-remote-b (ML-DSA-65 + transporte Ed25519)
    // e verifica HyperspaceResponse::Ack (sem suporte a validators, falha com UntrustedValidator).
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema após UNIX_EPOCH")
        .as_secs();
    let afir_signer = AfirSigner::new(afir_kp);
    let afir_receipt = afir_signer
        .issue_receipt(
            "session-multinode-1",
            1,
            now_secs,
            [9u8; 16],
            "bafk2-blake3-model-multinode",
            arkhe_core::hash_blake3(b"input-multinode"),
            arkhe_core::hash_blake3(b"output-multinode"),
            arkhe_core::hash_blake3(b"root-multinode-1"),
        )
        .expect("gerar recibo AFiR");
    let anchor_payload = AnchorPayload::AfirReceipt(Box::new(afir_receipt));
    let anchor_bytes = serde_json::to_vec(&anchor_payload).expect("serializar AnchorPayload");
    let remote_block = DagBlock::new_signed(
        1,
        "val-remote-b".into(),
        vec![],
        &anchor_bytes,
        &remote_validator_kp,
    );
    let expected_block_hash = remote_block.block_hash;

    let broadcast_msg = HyperspaceMessage::DagBlockBroadcast {
        block: remote_block,
        anchor: anchor_payload,
        replay_snapshot: AfirReplaySnapshot::default(),
    };
    let resp = send_signed_message(
        bind_addr,
        "val-remote-b",
        &remote_peer_sk,
        &broadcast_msg,
        now_secs,
    )
    .await
    .expect("enviar DagBlockBroadcast do validador remoto B");
    assert!(
        matches!(
            resp,
            HyperspaceResponse::Ack { block_hash, round: 1 } if block_hash == expected_block_hash
        ),
        "esperado HyperspaceResponse::Ack para bloco assinado por val-remote-b, obtido: {resp:?}"
    );

    stop_child_gracefully(&mut child).await;

    // 3. Rejeição fail-closed (exit code != 0) quando o manifesto de bootstrap diverge do
    // dag_committee já persistido em HYPERSPACE_STATE_PATH.
    let divergent_committee_path = dir.join("bootstrap_divergent_committee.json");
    let third_validator_kp = MlDsa65KeyPair::generate();
    let divergent_manifest = serde_json::json!({
        "validators": {
            "node-local-a": hex::encode(&local_validator_kp.public.key_bytes),
            "val-remote-c": hex::encode(&third_validator_kp.public.key_bytes)
        }
    });
    std::fs::write(
        &divergent_committee_path,
        serde_json::to_vec_pretty(&divergent_manifest)
            .expect("serializar manifesto de comitê divergente"),
    )
    .expect("gravar manifesto de comitê divergente");

    let persisted_mismatch_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-local-a")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", &state_path)
        .env(VALIDATOR_KEY_HEX_ENV, &local_validator_secret_hex)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &divergent_committee_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com comitê divergente do dag_committee persistido");
    assert!(
        !persisted_mismatch_status.success(),
        "manifesto com validators divergente do dag_committee persistido deve abortar (exit code != 0)"
    );

    // 4. Rejeição fail-closed (exit code != 0) quando a chave ML-DSA-65 local diverge da
    // entrada do nó local no campo validators do manifesto.
    let mismatch_state_path = dir.join("hyperspace_mismatch.db");
    let local_key_mismatch_status = Command::new(bin)
        .env("HYPERSPACE_NODE_ID", "node-local-a")
        .env("HYPERSPACE_BIND_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("HYPERSPACE_STATE_PATH", &mismatch_state_path)
        .env(VALIDATOR_KEY_HEX_ENV, &wrong_local_validator_secret_hex)
        .env(BOOTSTRAP_CONFIG_PATH_ENV, &bootstrap_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com chave ML-DSA-65 local divergente de validators");
    assert!(
        !local_key_mismatch_status.success(),
        "chave ML-DSA-65 local divergente do campo validators deve abortar startup (exit code != 0)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
