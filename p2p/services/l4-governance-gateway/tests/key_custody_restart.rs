use arkhe_crypto::{key_custody::encode_mldsa65_keypair_hex, GatewayTrustRoot, MlDsa65KeyPair};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gateway-custody-{}-{}-{}",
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

async fn wait_for_ready(addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(addr, "/readyz").await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("l4-governance-gateway não ficou pronto em /readyz dentro de {timeout:?}");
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
async fn gateway_preserves_trust_root_across_restart_and_rejects_permissive_keys() {
    let bin = env!("CARGO_BIN_EXE_l4-governance-gateway");
    let dir = temp_dir("restart");
    let ed_key_path = dir.join("gateway_ed25519.hex");
    let pqc_key_path = dir.join("gateway_mldsa65.hex");
    let pqc_sk_only_path = dir.join("gateway_mldsa65_sk.hex");
    let replay_store_path = dir.join("replay_store.json");

    fs::write(&ed_key_path, hex::encode([0x33u8; 32])).unwrap();
    let pqc_kp = MlDsa65KeyPair::generate();
    fs::write(&pqc_key_path, encode_mldsa65_keypair_hex(&pqc_kp)).unwrap();
    fs::write(&pqc_sk_only_path, hex::encode(pqc_kp.to_private_bytes())).unwrap();

    // 1. Sem variáveis de chave deve falhar fechado.
    let missing_keys = Command::new(bin)
        .env("ARKHE_GATEWAY_ADDR", reserve_loopback_addr().to_string())
        .env("ARKHE_GATEWAY_REPLAY_STORE", &replay_store_path)
        .env_remove("ARKHE_GATEWAY_ED25519_KEY_PATH")
        .env_remove("ARKHE_GATEWAY_PQC_KEY_PATH")
        .env_remove("ARKHE_GATEWAY_ED25519_KEY_FILE")
        .env_remove("ARKHE_GATEWAY_MLDSA65_KEY_FILE")
        .output()
        .expect("executar gateway sem chaves");
    assert!(
        !missing_keys.status.success(),
        "gateway deveria falhar fechado sem caminhos de chave"
    );

    // 2. Permissões permissivas (0644) devem ser rejeitadas.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ed_key_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&pqc_key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&pqc_sk_only_path, fs::Permissions::from_mode(0o600)).unwrap();

        let permissive = Command::new(bin)
            .env("ARKHE_GATEWAY_ADDR", reserve_loopback_addr().to_string())
            .env("ARKHE_GATEWAY_REPLAY_STORE", &replay_store_path)
            .env("ARKHE_GATEWAY_ED25519_KEY_PATH", &ed_key_path)
            .env("ARKHE_GATEWAY_PQC_KEY_PATH", &pqc_key_path)
            .output()
            .expect("executar gateway com chave 0644");
        assert!(
            !permissive.status.success(),
            "gateway deveria rejeitar arquivo de chave 0644"
        );

        fs::set_permissions(&ed_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Execução 1 com chaves 0600 (formato pk||sk) -> captura trust root e /metrics -> encerra em SIGTERM.
    let addr1 = reserve_loopback_addr();
    let mut child1 = Command::new(bin)
        .env("ARKHE_GATEWAY_ID", "gw-custody-1")
        .env("ARKHE_GATEWAY_ADDR", addr1.to_string())
        .env("ARKHE_GATEWAY_REPLAY_STORE", &replay_store_path)
        .env("ARKHE_GATEWAY_ED25519_KEY_PATH", &ed_key_path)
        .env("ARKHE_GATEWAY_PQC_KEY_PATH", &pqc_key_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar gateway instância 1");

    wait_for_ready(addr1, Duration::from_secs(10)).await;
    let (status1, body1) = http_get(addr1, "/v1/trust-root").await.unwrap();
    assert_eq!(status1, 200);
    let root1: GatewayTrustRoot = serde_json::from_str(body1.trim()).unwrap();

    let (metrics_status, metrics_body) = http_get(addr1, "/metrics").await.unwrap();
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("# TYPE") || metrics_body.contains("http_requests_total"),
        "esperado texto Prometheus em /metrics, obtido: {metrics_body}"
    );

    #[cfg(unix)]
    send_sigterm(child1.id());
    let status_exit1 = child1.wait().expect("aguardar saída instância 1");
    assert!(
        status_exit1.success(),
        "instância 1 falhou no SIGTERM: {status_exit1}"
    );

    // 4. Execução 2 com as mesmas chaves 0600 (formato sk-only via *_KEY_FILE) -> trust root deve ser idêntico.
    let addr2 = reserve_loopback_addr();
    let mut child2 = Command::new(bin)
        .env("ARKHE_GATEWAY_ID", "gw-custody-1")
        .env("ARKHE_GATEWAY_ADDR", addr2.to_string())
        .env("ARKHE_GATEWAY_REPLAY_STORE", &replay_store_path)
        .env("ARKHE_GATEWAY_ED25519_KEY_FILE", &ed_key_path)
        .env("ARKHE_GATEWAY_MLDSA65_KEY_FILE", &pqc_sk_only_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar gateway instância 2");

    wait_for_ready(addr2, Duration::from_secs(10)).await;
    let (status2, body2) = http_get(addr2, "/v1/trust-root").await.unwrap();
    assert_eq!(status2, 200);
    let root2: GatewayTrustRoot = serde_json::from_str(body2.trim()).unwrap();

    assert_eq!(
        root1, root2,
        "trust root do gateway deve permanecer idêntico após reinício"
    );
    assert_eq!(root1.pqc_pubkey, pqc_kp.public);

    #[cfg(unix)]
    send_sigterm(child2.id());
    let status_exit2 = child2.wait().expect("aguardar saída instância 2");
    assert!(
        status_exit2.success(),
        "instância 2 falhou no SIGTERM: {status_exit2}"
    );

    let _ = fs::remove_dir_all(&dir);
}
