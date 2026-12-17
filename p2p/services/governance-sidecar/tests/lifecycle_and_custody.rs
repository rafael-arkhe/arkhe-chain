use ed25519_dalek::SigningKey;
use governance_sidecar::{IpcRequest, IpcResponse, SidecarIpcClient};
use rand::rngs::OsRng;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-sidecar-{label}-{}-{}",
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
async fn sidecar_exits_on_sigterm_exposes_metrics_and_rejects_ephemeral_default() {
    let dir = unique_temp_dir("lifecycle-custody");
    let bin = env!("CARGO_BIN_EXE_governance-sidecar");

    // 1. Sem argumentos (padrão sem --ephemeral-dev): deve falhar fechado (código != 0).
    let default_out = Command::new(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar governance-sidecar sem argumentos");
    assert!(
        !default_out.success(),
        "governance-sidecar não pode iniciar em modo efêmero silencioso sem --config/--ephemeral-dev"
    );

    // Prepara chaves e configuração válida.
    let mut rng = OsRng;
    let sidecar_sk = SigningKey::generate(&mut rng);
    let validator_sk = SigningKey::generate(&mut rng);
    let operator_sk = SigningKey::generate(&mut rng);

    let key_file = dir.join("sidecar.key.hex");
    std::fs::write(&key_file, hex::encode(sidecar_sk.to_bytes())).unwrap();

    let cfg_path = dir.join("sidecar-config.json");
    let cfg_json = serde_json::json!({
        "sidecar_signing_key_file": key_file,
        "validators": {
            "validator_0": hex::encode(validator_sk.verifying_key().to_bytes())
        },
        "human_operators": {
            "operator_0": hex::encode(operator_sk.verifying_key().to_bytes())
        },
        "human_quorum_threshold": 1,
        "trusted_telemetry_pubkeys": [
            hex::encode(validator_sk.verifying_key().to_bytes())
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();

    let socket_path = dir.join("sidecar.sock");
    let ledger_path = dir.join("audit_ledger.jsonl");
    let replay_journal_path = dir.join("replay_journal.db");
    let metrics_addr = free_loopback_addr();

    // 2. Permissões 0644 no arquivo de chave devem ser rejeitadas (fail-closed).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let permissive_out = Command::new(bin)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--socket",
                socket_path.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
                "--replay-journal",
                replay_journal_path.to_str().unwrap(),
                "--metrics-addr",
                &metrics_addr.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("executar governance-sidecar com chave 0644");
        assert!(
            !permissive_out.success(),
            "governance-sidecar deve rejeitar arquivo de chave com permissão 0644"
        );

        // Restringe para 0600.
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Config válida + chave 0600 mas sem --ledger e --replay-journal deve falhar fechado.
    let missing_journals_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--socket",
            socket_path.to_str().unwrap(),
            "--metrics-addr",
            &metrics_addr.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar governance-sidecar sem ledger/replay-journal");
    assert!(
        !missing_journals_out.success(),
        "governance-sidecar deve exigir --ledger e --replay-journal fora de --ephemeral-dev"
    );

    // 4. Inicia com chave 0600, --ledger, --replay-journal e --metrics-addr loopback.
    let mut child = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--socket",
            socket_path.to_str().unwrap(),
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--replay-journal",
            replay_journal_path.to_str().unwrap(),
            "--metrics-addr",
            &metrics_addr.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar governance-sidecar endurecido");

    let client = SidecarIpcClient::new(&socket_path);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ipc_ready = false;
    while Instant::now() < deadline {
        if let Ok(IpcResponse::Health { .. }) = client.send(&IpcRequest::Health).await {
            ipc_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ipc_ready, "governance-sidecar não respondeu Health via IPC");

    // Verifica GET /metrics em formato Prometheus.
    let (metrics_status, metrics_body) = http_get(metrics_addr, "/metrics")
        .await
        .expect("consultar /metrics do governance-sidecar");
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("# TYPE") || metrics_body.contains("http_requests_total"),
        "esperado texto Prometheus em /metrics, obtido: {metrics_body}"
    );

    // Envia SIGTERM e verifica saída limpa (código 0) e remoção do socket Unix.
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("enviar SIGTERM ao governance-sidecar");
        assert!(kill_status.success());

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child
                .try_wait()
                .expect("consultar saída do governance-sidecar")
            {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "governance-sidecar não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            exit_status.code(),
            Some(0),
            "governance-sidecar deve sair com código 0 após SIGTERM"
        );
        assert!(
            !socket_path.exists(),
            "socket Unix deve ser removido na saída limpa do governance-sidecar"
        );
    }

    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
