use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gateway-{label}-{}-{}",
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

async fn run_gateway_and_fetch_trust_root(
    bin: &str,
    ed_key_file: &PathBuf,
    pqc_key_file: &PathBuf,
    replay_store: &PathBuf,
) -> GatewayTrustRoot {
    let listen_addr = free_loopback_addr();
    let mut child = Command::new(bin)
        .env("ARKHE_GATEWAY_ID", "gw-custody-restart")
        .env("ARKHE_GATEWAY_ADDR", listen_addr.to_string())
        .env("ARKHE_GATEWAY_REPLAY_STORE", replay_store)
        .env("ARKHE_GATEWAY_ED25519_KEY_FILE", ed_key_file)
        .env("ARKHE_GATEWAY_MLDSA65_KEY_FILE", pqc_key_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar l4-governance-gateway com chaves 0600");

    let deadline = Instant::now() + Duration::from_secs(10);
    let trust_root_body = loop {
        if let Ok((200, body)) = http_get(listen_addr, "/v1/trust-root").await {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "l4-governance-gateway não respondeu /v1/trust-root"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let (metrics_status, metrics_body) = http_get(listen_addr, "/metrics")
        .await
        .expect("consultar /metrics do l4-governance-gateway");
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
            .expect("enviar SIGTERM ao l4-governance-gateway");
        assert!(kill_status.success());

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child
                .try_wait()
                .expect("consultar saída do l4-governance-gateway")
            {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "l4-governance-gateway não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            exit_status.code(),
            Some(0),
            "l4-governance-gateway deve sair com código 0 após SIGTERM"
        );
    }

    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }

    serde_json::from_str(&trust_root_body).expect("decodificar GatewayTrustRoot")
}

#[tokio::test]
async fn gateway_preserves_trust_root_across_restart_and_rejects_permissive_keys() {
    let dir = unique_temp_dir("key-custody");
    let bin = env!("CARGO_BIN_EXE_l4-governance-gateway");
    let replay_store = dir.join("replay_store.db");

    // 1. Sem variáveis de arquivo de chave e sem --ephemeral-dev: deve falhar fechado.
    let missing_out = Command::new(bin)
        .env_remove("ARKHE_GATEWAY_ED25519_KEY_FILE")
        .env_remove("ARKHE_GATEWAY_MLDSA65_KEY_FILE")
        .env("ARKHE_GATEWAY_REPLAY_STORE", &replay_store)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar l4-governance-gateway sem arquivos de chave");
    assert!(
        !missing_out.success(),
        "l4-governance-gateway deve falhar fechado quando arquivos de chave estiverem ausentes"
    );

    // Gera chaves Ed25519 e ML-DSA-65 persistidas em disco.
    let ed_key = SigningKey::generate(&mut OsRng);
    let pqc_key = MlDsa65KeyPair::generate();
    let ed_key_file = dir.join("gateway.ed25519.hex");
    let pqc_key_file = dir.join("gateway.mldsa65.hex");
    std::fs::write(&ed_key_file, hex::encode(ed_key.to_bytes())).unwrap();
    std::fs::write(&pqc_key_file, hex::encode(pqc_key.to_private_bytes())).unwrap();

    // 2. Permissões 0644 devem ser rejeitadas (fail-closed).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ed_key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&pqc_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let permissive_out = Command::new(bin)
            .env("ARKHE_GATEWAY_REPLAY_STORE", &replay_store)
            .env("ARKHE_GATEWAY_ED25519_KEY_FILE", &ed_key_file)
            .env("ARKHE_GATEWAY_MLDSA65_KEY_FILE", &pqc_key_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("executar l4-governance-gateway com chave 0644");
        assert!(
            !permissive_out.success(),
            "l4-governance-gateway deve rejeitar arquivos de chave com permissão 0644"
        );

        // Restringe ambos os arquivos para 0600.
        std::fs::set_permissions(&ed_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Executa o gateway duas vezes com as mesmas chaves 0600 e garante que GatewayTrustRoot é preservado.
    let root_first =
        run_gateway_and_fetch_trust_root(bin, &ed_key_file, &pqc_key_file, &replay_store).await;
    let root_second =
        run_gateway_and_fetch_trust_root(bin, &ed_key_file, &pqc_key_file, &replay_store).await;

    assert_eq!(
        root_first, root_second,
        "GatewayTrustRoot não pode rotacionar ao reiniciar"
    );
    assert_eq!(root_first.ed25519_pubkey, ed_key.verifying_key().to_bytes());
    assert_eq!(root_first.pqc_pubkey, pqc_key.public);

    let _ = std::fs::remove_dir_all(&dir);
}
