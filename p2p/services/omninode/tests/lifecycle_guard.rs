use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn reserve_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local addr")
}

async fn http_get(addr: SocketAddr, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "resposta HTTP incompleta",
        ));
    };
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

async fn wait_for_ready(addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(addr, "/readyz").await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("omninode não ficou pronto em /readyz dentro de {timeout:?}");
}

#[cfg(unix)]
fn send_sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(status.success(), "kill -TERM falhou com {status}");
}

#[tokio::test]
async fn omninode_requires_volatile_flag_exits_on_sigterm_and_serves_metrics() {
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    // 1. Sem --allow-volatile-state deve falhar fechado (exit != 0).
    let denied = Command::new(bin)
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", reserve_loopback_addr().to_string())
        .output()
        .expect("executar omninode sem flag");
    assert!(
        !denied.status.success(),
        "omninode deveria recusar inicialização sem --allow-volatile-state"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        stderr.contains("--allow-volatile-state"),
        "stderr deveria orientar sobre --allow-volatile-state, obtido: {stderr}"
    );

    // 2. Com --allow-volatile-state deve servir /readyz e /metrics e encerrar limpo em SIGTERM.
    let health_addr = reserve_loopback_addr();
    let mut child = Command::new(bin)
        .arg("--allow-volatile-state")
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar omninode com --allow-volatile-state");

    wait_for_ready(health_addr, Duration::from_secs(10)).await;

    let (metrics_status, metrics_body) = http_get(health_addr, "/metrics")
        .await
        .expect("GET /metrics no omninode");
    assert_eq!(metrics_status, 200, "GET /metrics deve retornar 200");
    assert!(
        metrics_body.contains("arkhe_http_requests_total")
            || metrics_body.contains("# TYPE")
            || metrics_body.contains("http_requests_total"),
        "corpo de /metrics inesperado: {metrics_body}"
    );

    #[cfg(unix)]
    send_sigterm(child.id());

    let deadline = Instant::now() + Duration::from_secs(10);
    let exit_status = loop {
        if let Some(status) = child.try_wait().expect("aguardar saída do omninode") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("omninode ignorou SIGTERM e não encerrou em 10s");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        exit_status.success(),
        "omninode deveria encerrar com código 0 em SIGTERM, obtido: {exit_status}"
    );
}

#[test]
fn omninode_admission_prevalidates_snapshot_and_rejects_future_timestamp() {
    use arkhe_consensus_core::{EquivocationEvidence, ValidatorRegistry};
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p_guard::{
        ed25519_pubkey_from_keypair, PeerAdmissionError, PeerAdmissionPolicy, StakeAdmissionConfig,
    };
    use libp2p_identity::Keypair;
    use omninode_service::admission::{ReputationStakeAdmissionPolicy, ReputationStakeSnapshot};
    use std::collections::HashSet;

    let kp_ok = Keypair::generate_ed25519();
    let peer_ok = kp_ok.public().to_peer_id();
    let pk_ok = ed25519_pubkey_from_keypair(&kp_ok).expect("chave Ed25519 válida");

    let kp_jailed = Keypair::generate_ed25519();
    let peer_jailed = kp_jailed.public().to_peer_id();
    let pk_jailed = ed25519_pubkey_from_keypair(&kp_jailed).expect("chave Ed25519 válida");

    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(pk_ok, 250_000, 1)
        .expect("inscrever validador ativo")
        .record_successes(10);
    tracker
        .enroll_validator(pk_jailed, 250_000, 1)
        .expect("inscrever validador encarcerado")
        .record_successes(10);

    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-ok", pk_ok, 250_000)
        .expect("onboard ok");
    registry
        .onboard_bonded("val-jailed", pk_jailed, 250_000)
        .expect("onboard jailed");
    let evidence =
        EquivocationEvidence::new("val-jailed", 3, [1u8; 32], [2u8; 32]).expect("evidência");
    registry
        .record_equivocation(&evidence)
        .expect("encarcerar validador");

    let rep_snap =
        ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
    let root = rep_snap.reputation_state_root();

    let config = StakeAdmissionConfig {
        min_bonded_stake: 100_000,
        min_reputation_bps: 5_000,
        max_snapshot_age_secs: 60,
        max_snapshot_future_skew_secs: 15,
        current_epoch: 5,
    };

    // 1. Pré-validação em update_snapshot rejeita raiz divergente imediatamente e falha fechado em check_peer.
    let policy = ReputationStakeAdmissionPolicy::empty(config).with_clock(|| 2_000);
    let wrong_root = arkhe_core::hash_blake3(b"raiz-divergente");
    assert_eq!(
        policy.update_snapshot(Some(ReputationStakeSnapshot::new(
            rep_snap.clone(),
            Some(registry.clone()),
            2_000,
            Some(wrong_root),
        ))),
        Err(PeerAdmissionError::StateRootMismatch)
    );
    assert_eq!(
        policy.check_peer(&peer_ok),
        Err(PeerAdmissionError::StateRootMismatch)
    );

    // 2. Snapshot com timestamp futuro além de max_snapshot_future_skew_secs é rejeitado em update_snapshot e check_peer.
    assert_eq!(
        policy.update_snapshot(Some(ReputationStakeSnapshot::new(
            rep_snap.clone(),
            Some(registry.clone()),
            2_016,
            Some(root),
        ))),
        Err(PeerAdmissionError::FutureSnapshot)
    );
    assert_eq!(
        policy.check_peer(&peer_ok),
        Err(PeerAdmissionError::FutureSnapshot)
    );

    // Também falha fechado quando carregado via with_snapshot com relógio atrasado.
    let future_via_ctor = ReputationStakeAdmissionPolicy::with_snapshot(
        config,
        ReputationStakeSnapshot::new(rep_snap.clone(), Some(registry.clone()), 2_016, Some(root)),
    )
    .with_clock(|| 2_000);
    assert_eq!(
        future_via_ctor.check_peer(&peer_ok),
        Err(PeerAdmissionError::FutureSnapshot)
    );

    // 3. Snapshot válido dentro da janela de desvio futuro é aceito e aplica o índice O(1) do ValidatorRegistry.
    assert_eq!(
        policy.update_snapshot(Some(ReputationStakeSnapshot::new(
            rep_snap,
            Some(registry),
            2_015,
            Some(root),
        ))),
        Ok(())
    );
    assert_eq!(policy.check_peer(&peer_ok), Ok(()));
    assert!(matches!(
        policy.check_peer(&peer_jailed),
        Err(PeerAdmissionError::JailedPeer { .. })
    ));
}
