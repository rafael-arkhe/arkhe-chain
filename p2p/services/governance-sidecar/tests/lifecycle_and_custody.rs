use ed25519_dalek::SigningKey;
use governance_sidecar::{IpcRequest, IpcResponse, SidecarIpcClient};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-sidecar-lifecycle-{}-{}-{}",
        prefix,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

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

async fn wait_for_ipc_health(socket_path: &std::path::Path, timeout: Duration) -> String {
    let client = SidecarIpcClient::new(socket_path);
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(IpcResponse::Health {
            sidecar_pubkey_hex, ..
        }) = client.send(&IpcRequest::Health).await
        {
            return sidecar_pubkey_hex;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "governance-sidecar não respondeu Health em '{}' dentro de {timeout:?}",
        socket_path.display()
    );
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
async fn sidecar_exits_on_sigterm_exposes_metrics_and_rejects_ephemeral_default() {
    let bin = env!("CARGO_BIN_EXE_governance-sidecar");
    let dir = temp_dir("custody");
    let socket_path = dir.join("sidecar.sock");
    let ledger_path = dir.join("ledger.jsonl");
    let replay_journal_path = dir.join("replay.jsonl");
    let key_path = dir.join("sidecar_ed25519.hex");
    let config_path = dir.join("sidecar.json");
    let missing_journals_config_path = dir.join("sidecar_no_journals.json");

    // 1. Sem --config deve falhar fechado (sem build_default_config efêmero).
    let no_config = Command::new(bin)
        .arg("--socket")
        .arg(&socket_path)
        .output()
        .expect("executar sidecar sem --config");
    assert!(
        !no_config.status.success(),
        "governance-sidecar deveria rejeitar inicialização sem --config"
    );

    let sidecar_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let expected_pubkey_hex = hex::encode(sidecar_sk.verifying_key().to_bytes());
    let validator_pk = hex::encode(
        SigningKey::from_bytes(&[0x11u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let operator_pk = hex::encode(
        SigningKey::from_bytes(&[0x22u8; 32])
            .verifying_key()
            .to_bytes(),
    );

    fs::write(&key_path, hex::encode(sidecar_sk.to_bytes())).unwrap();

    // 2. Config com arquivo de chave permissivo (0644) deve falhar fechado.
    let cfg_json = serde_json::json!({
        "socket_path": socket_path,
        "ledger_path": ledger_path,
        "replay_journal_path": replay_journal_path,
        "sidecar_signing_key_path": key_path,
        "validators": { "validator_0": validator_pk },
        "human_operators": { "operator_0": operator_pk },
        "human_quorum_threshold": 1,
        "trusted_telemetry_pubkeys": [validator_pk]
    });
    fs::write(
        &config_path,
        serde_json::to_string_pretty(&cfg_json).unwrap(),
    )
    .unwrap();

    let cfg_no_journals_json = serde_json::json!({
        "socket_path": socket_path,
        "sidecar_signing_key_file": key_path,
        "validators": { "validator_0": validator_pk },
        "human_operators": { "operator_0": operator_pk },
        "human_quorum_threshold": 1,
        "trusted_telemetry_pubkeys": [validator_pk]
    });
    fs::write(
        &missing_journals_config_path,
        serde_json::to_string_pretty(&cfg_no_journals_json).unwrap(),
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let permissive = Command::new(bin)
            .arg("--config")
            .arg(&config_path)
            .arg("--metrics-addr")
            .arg(reserve_loopback_addr().to_string())
            .output()
            .expect("executar sidecar com chave 0644");
        assert!(
            !permissive.status.success(),
            "governance-sidecar deveria rejeitar arquivo de chave 0644"
        );
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Config válida + chave 0600 sem --ledger e --replay-journal deve falhar fechado.
    let missing_journals = Command::new(bin)
        .arg("--config")
        .arg(&missing_journals_config_path)
        .arg("--metrics-addr")
        .arg(reserve_loopback_addr().to_string())
        .output()
        .expect("executar sidecar sem ledger/replay-journal");
    assert!(
        !missing_journals.status.success(),
        "governance-sidecar deveria exigir --ledger e --replay-journal fora de --ephemeral-dev"
    );

    // 4. Execução 1 com chave 0600 + caminhos persistentes: expõe /metrics, responde IPC e limpa socket em SIGTERM.
    let metrics_addr1 = reserve_loopback_addr();
    let mut child1 = Command::new(bin)
        .arg("--config")
        .arg(&config_path)
        .arg("--metrics-addr")
        .arg(metrics_addr1.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar governance-sidecar instância 1");

    let pubkey1 = wait_for_ipc_health(&socket_path, Duration::from_secs(10)).await;
    assert_eq!(pubkey1, expected_pubkey_hex);

    let (metrics_status, metrics_body) = http_get(metrics_addr1, "/metrics")
        .await
        .expect("GET /metrics no governance-sidecar");
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("arkhe_http_requests_total")
            || metrics_body.contains("# TYPE")
            || metrics_body.contains("http_requests_total"),
        "corpo de /metrics inesperado: {metrics_body}"
    );

    #[cfg(unix)]
    send_sigterm(child1.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status1 = loop {
        if let Some(status) = child1.try_wait().expect("aguardar saída instância 1") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child1.kill();
            panic!("governance-sidecar ignorou SIGTERM e não encerrou em 10s");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        status1.success(),
        "governance-sidecar deveria encerrar com código 0 em SIGTERM, obtido: {status1}"
    );
    assert!(
        !socket_path.exists(),
        "socket Unix deveria ser removido após encerramento gracioso por SIGTERM"
    );

    // 5. Execução 2 preserva a mesma identidade de assinatura (sem rotação silenciosa).
    let metrics_addr2 = reserve_loopback_addr();
    let mut child2 = Command::new(bin)
        .arg("--config")
        .arg(&config_path)
        .arg("--metrics-addr")
        .arg(metrics_addr2.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar governance-sidecar instância 2");

    let pubkey2 = wait_for_ipc_health(&socket_path, Duration::from_secs(10)).await;
    assert_eq!(
        pubkey1, pubkey2,
        "chave pública do sidecar deve permanecer estável após reinício"
    );

    #[cfg(unix)]
    send_sigterm(child2.id());
    let status2 = child2.wait().expect("aguardar saída instância 2");
    assert!(
        status2.success(),
        "instância 2 falhou no SIGTERM: {status2}"
    );

    let _ = fs::remove_dir_all(&dir);
}
