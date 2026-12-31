//! Testes de integração cobrindo:
//! - Requisito 3: `ProviderAdapterRegistry` do `arkhe-broker-daemon` carregando credenciais
//!   de `credential_dir` `0700` com arquivos `0600`, executando efeitos externos com
//!   `Idempotency-Key`, reconciliando despachos `UNCERTAIN` e enforçando validação
//!   endurecida de URL, bloqueio de redirect 3xx e leitura limitada de corpo HTTP.
//! - Requisito 7: `arkhe-broker-daemon` verificando o digest selado de `BarrierQualification`.

use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    BarrierQualification, Channel, ChannelPolicyBinding, MediatedGrant, QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    config::{
        compute_runtime_contract_evidence_digest, BrokerDaemonConfig, CapabilitySpec,
        ProviderAdapterConfig,
    },
    daemon::BrokerEffectExecutor,
    providers::{ProviderAdapterRegistry, MAX_BROKER_HTTP_RESPONSE_BYTES},
    queue::LeasedBrokerJob,
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome},
};
use arkhe_core::Digest32;
use arkhe_state::Kind as StateKind;
use ed25519_dalek::SigningKey;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-hardening-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn test_image() -> String {
    format!("sha256:{}", "b".repeat(64))
}

fn build_spec() -> ContainerIsolationSpec {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    spec
}

fn build_signed_qualification(
    signing_key: &SigningKey,
    spec: &ContainerIsolationSpec,
    engine: [u8; 32],
    binary: [u8; 32],
    evidence_digest: [u8; 32],
    now: i64,
) -> BarrierQualification {
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: test_image(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: now - 60,
        expires_at: now + 3600,
        evidence_digest,
        vectors,
        signature: String::new(),
    };
    qual.sign(signing_key);
    qual
}

fn sample_config(
    dir: &Path,
    cred_dir: PathBuf,
    signing_key: &SigningKey,
    providers: Vec<ProviderAdapterConfig>,
    qualification: Option<BarrierQualification>,
    sealed_qualification_digest_hex: Option<String>,
) -> BrokerDaemonConfig {
    let spec = build_spec();
    let engine = [5u8; 32];
    let binary = [6u8; 32];
    BrokerDaemonConfig {
        tenant_id: "tenant-alpha".into(),
        expected_uid: None,
        forbid_root: false,
        credential_dir: Some(cred_dir),
        kill_switch_socket: dir.join("kill-switch.sock"),
        kill_switch_db_path: dir.join("kill-switch.sqlite"),
        allowed_operator_uids: vec![],
        state_kind: StateKind::Atomic,
        state_path: dir.join("state"),
        capabilities: vec![CapabilitySpec {
            principal: "agent-1".into(),
            action: "Publish".into(),
            scope: "pol-1".into(),
            expires_at: 2_000_000_000,
        }],
        channel_binding: Some(ChannelPolicyBinding {
            policy_digest: [8u8; 32],
            image: test_image(),
            allowed_channels: vec![Channel::Network],
            isolation: spec,
        }),
        qualification_key: signing_key.verifying_key().to_bytes(),
        qualification,
        observed_engine: engine,
        observed_binary: binary,
        lease_seconds: 30,
        reconcile_interval_ms: 1_000,
        max_reconcile_attempts: 3,
        reconcile_concurrency: 4,
        reconcile_batch_limit: 64,
        providers,
        payment_channels: None,
        kms_signer: None,
        sealed_qualification_digest_hex,
        host_isolation: None,
        warden_socket: None,
        warden_timeout_ms: 1_000,
        warden_zombie_sweep_interval_ms: 1_000,
        allow_insecure_no_warden_for_tests: false,
        allow_insecure_no_agi_envelope_for_tests: true,
    }
}

async fn spawn_mock_provider(
    expected_token: String,
    idempotency_responses: Arc<std::sync::Mutex<Vec<(u16, String)>>>,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock provider");
    let addr = listener.local_addr().expect("local addr");
    let dispatch_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&dispatch_hits);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let expected_auth = format!("authorization: bearer {expected_token}");
            let has_auth = req
                .lines()
                .any(|l| l.trim().eq_ignore_ascii_case(&expected_auth));

            let (status_line, body) = if !has_auth {
                (
                    "401 Unauthorized",
                    r#"{"error":"unauthorized"}"#.to_string(),
                )
            } else if first_line.starts_with("POST /dispatch ") {
                let has_idem = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("idempotency-key:"));
                if !has_idem {
                    (
                        "400 Bad Request",
                        r#"{"error":"missing idempotency-key"}"#.to_string(),
                    )
                } else {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        r#"{"receipt_id":"rcpt-live-001","status":"executed"}"#.to_string(),
                    )
                }
            } else if first_line.starts_with("POST /oversized ") {
                let header =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(header.as_bytes()).await;
                let chunk = vec![b'z'; 64 * 1024];
                let mut remaining = MAX_BROKER_HTTP_RESPONSE_BYTES + 64 * 1024;
                while remaining > 0 {
                    let to_write = remaining.min(chunk.len());
                    if stream.write_all(&chunk[..to_write]).await.is_err() {
                        break;
                    }
                    remaining -= to_write;
                }
                let _ = stream.shutdown().await;
                continue;
            } else if first_line.starts_with("POST /idempotency ") {
                let (code, body) = idempotency_responses.lock().unwrap().remove(0);
                let line = match code {
                    200 => "200 OK",
                    202 => "202 Accepted",
                    404 => "404 Not Found",
                    _ => "500 Internal Server Error",
                };
                (line, body)
            } else {
                ("404 Not Found", r#"{"error":"unknown route"}"#.to_string())
            };

            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    (format!("http://{addr}"), dispatch_hits)
}

#[tokio::test]
async fn http_provider_adapter_enforces_custody_and_dispatches_and_reconciles() {
    let root_dir = unique_temp_dir("provider-custody");
    let cred_dir = root_dir.join("creds");
    fs::create_dir_all(&cred_dir).expect("mkdir creds");
    let secret_file = cred_dir.join("publish.token");
    fs::write(&secret_file, "super-secret-broker-token\n").expect("write secret");
    let signing_key = SigningKey::from_bytes(&[0x77; 32]);

    let responses = Arc::new(std::sync::Mutex::new(vec![
        (
            200,
            format!(
                r#"{{"status":"completed","receipt_hex":"{}"}}"#,
                hex::encode(b"rcpt-rec-1")
            ),
        ),
        (
            200,
            r#"{"status":"unresolvable","reason":"upstream rejected"}"#.into(),
        ),
        (404, r#"{"status":"not_found"}"#.into()),
        (200, r#"{"status":"pending"}"#.into()),
    ]));
    let (base_url, dispatch_hits) =
        spawn_mock_provider("super-secret-broker-token".into(), Arc::clone(&responses)).await;

    let provider_cfg = ProviderAdapterConfig {
        provider_id: "publish-provider".into(),
        action: "Publish".into(),
        scope: "pol-1".into(),
        execute_url: format!("{base_url}/dispatch"),
        idempotency_url: format!("{base_url}/idempotency"),
        credential_file: Some(PathBuf::from("publish.token")),
        bearer_token_env: None,
        timeout_ms: 5_000,
    };

    #[cfg(unix)]
    {
        // Diretório permissivo (0755) deve falhar fechado na verificação de isolamento.
        set_mode(&cred_dir, 0o755);
        set_mode(&secret_file, 0o600);
        let cfg = sample_config(
            &root_dir,
            cred_dir.clone(),
            &signing_key,
            vec![provider_cfg.clone()],
            None,
            None,
        );
        assert!(
            cfg.verify_process_isolation().is_err(),
            "0755 credential_dir deve ser rejeitado"
        );

        // Diretório 0700 com arquivo de credencial permissivo (0644) deve falhar fechado.
        set_mode(&cred_dir, 0o700);
        set_mode(&secret_file, 0o644);
        assert!(
            ProviderAdapterRegistry::from_configs(
                std::slice::from_ref(&provider_cfg),
                Some(cred_dir.as_path()),
                true,
            )
            .is_err(),
            "arquivo de credencial 0644 deve ser rejeitado"
        );

        // Path traversal em credential_file inacessível deve falhar fechado.
        set_mode(&secret_file, 0o600);
        let mut traversal_cfg = provider_cfg.clone();
        traversal_cfg.credential_file = Some(PathBuf::from("../publish.token"));
        assert!(
            ProviderAdapterRegistry::from_configs(
                &[traversal_cfg],
                Some(cred_dir.as_path()),
                true,
            )
            .is_err(),
            "credential_file fora de credential_dir deve ser rejeitado"
        );
    }

    // Diretório 0700 + arquivo 0600 válido deve suceder.
    #[cfg(unix)]
    {
        set_mode(&cred_dir, 0o700);
        set_mode(&secret_file, 0o600);
    }
    let cfg = sample_config(
        &root_dir,
        cred_dir.clone(),
        &signing_key,
        vec![provider_cfg.clone()],
        None,
        None,
    );
    cfg.verify_process_isolation()
        .expect("0700 credential_dir válido deve passar");
    let adapter =
        ProviderAdapterRegistry::from_configs(&cfg.providers, cfg.credential_dir.as_deref(), true)
            .expect("valid adapter");

    let job = LeasedBrokerJob {
        tenant_id: "tenant-alpha".into(),
        requested_by: "agent-1".into(),
        operation_id: Digest32([0x42; 32]),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x22; 32]),
        action: "Publish".into(),
        scope: "pol-1".into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::json!({"artifact": "release-v1"}),
        admission_digest: Digest32([0x33; 32]),
        fence: 7,
        attempts: 1,
        owner_token: uuid::Uuid::new_v4(),
    };
    let grant = MediatedGrant {
        effect_digest: [0x55; 32],
        channel: Channel::Network,
        policy_digest: [0x11; 32],
        qualification_digest: [0x66; 32],
        container_profile: build_spec(),
    };

    let receipt = adapter
        .execute(&job, &[grant])
        .await
        .expect("dispatch must succeed");
    assert_eq!(dispatch_hits.load(Ordering::SeqCst), 1);
    let receipt_json: serde_json::Value =
        serde_json::from_slice(&receipt).expect("valid JSON receipt");
    assert_eq!(
        receipt_json.get("receipt_id").and_then(|v| v.as_str()),
        Some("rcpt-live-001")
    );

    // Reconciler queries against mock provider:
    assert_eq!(
        adapter
            .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
            .await
            .expect("query completed"),
        ProviderQueryOutcome::ConfirmedCompleted {
            receipt: b"rcpt-rec-1".to_vec(),
        }
    );
    assert_eq!(
        adapter
            .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
            .await
            .expect("query unresolvable"),
        ProviderQueryOutcome::Unresolvable {
            reason: "upstream rejected".into()
        }
    );
    assert_eq!(
        adapter
            .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
            .await
            .expect("query 404"),
        ProviderQueryOutcome::ConfirmedNotExecuted
    );
    assert_eq!(
        adapter
            .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
            .await
            .expect("query pending"),
        ProviderQueryOutcome::StillPending
    );

    // Hardening fail-closed no cliente HTTP de provedores:
    // 1. Rejeitar URLs SSRF/userinfo/metadados/http não-loopback.
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@provider.example.com/dispatch",
        "https://[fe80::1]/dispatch",
        "https://0.0.0.0/dispatch",
        "https://[::]/dispatch",
        "https://metadata.google.internal/computeMetadata/v1/",
        "http://provider.example.com/dispatch",
    ] {
        let mut bad_cfg = provider_cfg.clone();
        bad_cfg.execute_url = forbidden_url.to_string();
        assert!(
            ProviderAdapterRegistry::from_configs(&[bad_cfg], Some(&cred_dir), true).is_err(),
            "ProviderAdapterRegistry deve rejeitar URL proibida: {forbidden_url}"
        );
    }

    // 2. Redirect 302 com Authorization não pode ser seguido nem vazar credencial.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let leaked_hits = Arc::new(AtomicUsize::new(0));
    let leaked_hits_c = Arc::clone(&leaked_hits);
    let target_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            leaked_hits_c.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = redirect_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let mut redirect_cfg = provider_cfg.clone();
    redirect_cfg.execute_url = format!("http://{redirect_addr}/dispatch");
    redirect_cfg.idempotency_url = format!("http://{redirect_addr}/idempotency");
    let redirect_registry =
        ProviderAdapterRegistry::from_configs(&[redirect_cfg], Some(&cred_dir), true)
            .expect("loopback redirect provider config deve construir");
    let redirect_exec_err = redirect_registry
        .execute(&job, &[])
        .await
        .expect_err("redirect 302 em execute deve falhar fechado");
    assert!(
        redirect_exec_err.contains("302") || redirect_exec_err.contains("redirect"),
        "erro de redirect inesperado em execute: {redirect_exec_err}"
    );
    let redirect_idem_err = redirect_registry
        .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
        .await
        .expect_err("redirect 302 em query_idempotency deve falhar fechado");
    assert!(
        redirect_idem_err.contains("302") || redirect_idem_err.contains("redirect"),
        "erro de redirect inesperado em query_idempotency: {redirect_idem_err}"
    );
    assert_eq!(
        leaked_hits.load(Ordering::SeqCst),
        0,
        "redirect 302 não pode vazar Authorization para o destino redirecionado"
    );
    redirect_task.abort();
    target_task.abort();

    // 3. Resposta > 2 MiB deve falhar fechado em execute e query_idempotency.
    let mut oversized_cfg = provider_cfg;
    oversized_cfg.execute_url = format!("{base_url}/oversized");
    oversized_cfg.idempotency_url = format!("{base_url}/oversized");
    let oversized_registry =
        ProviderAdapterRegistry::from_configs(&[oversized_cfg], Some(&cred_dir), true)
            .expect("loopback oversized provider config deve construir");
    let oversized_exec_err = oversized_registry
        .execute(&job, &[])
        .await
        .expect_err("resposta execute > 2 MiB deve falhar fechado");
    assert!(
        oversized_exec_err.contains("2097152")
            || oversized_exec_err.contains("maximum")
            || oversized_exec_err.contains("limite"),
        "erro esperado de limite de corpo > 2 MiB em execute, obtido: {oversized_exec_err}"
    );
    let oversized_idem_err = oversized_registry
        .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
        .await
        .expect_err("resposta query_idempotency > 2 MiB deve falhar fechado");
    assert!(
        oversized_idem_err.contains("2097152")
            || oversized_idem_err.contains("maximum")
            || oversized_idem_err.contains("limite"),
        "erro esperado de limite de corpo > 2 MiB em query_idempotency, obtido: {oversized_idem_err}"
    );

    let _ = fs::remove_dir_all(&root_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn provider_adapter_rejects_ssrf_urls_redirects_and_oversized_responses() {
    let make_cfg = |exec_url: &str, idem_url: &str| ProviderAdapterConfig {
        provider_id: "hardened-provider".into(),
        action: "Publish".into(),
        scope: "pol-1".into(),
        execute_url: exec_url.to_string(),
        idempotency_url: idem_url.to_string(),
        credential_file: None,
        bearer_token_env: None,
        timeout_ms: 5_000,
    };

    // 1. Quando allow_loopback_http == false, loopback HTTP deve ser rejeitado.
    let loopback_cfg = make_cfg(
        "http://127.0.0.1:8080/execute",
        "http://127.0.0.1:8080/idempotency",
    );
    let loopback_err = ProviderAdapterRegistry::from_configs(&[loopback_cfg], None, false)
        .err()
        .expect("loopback HTTP deve ser rejeitado quando allow_loopback_http=false");
    assert!(
        loopback_err.contains("FAIL_CLOSED"),
        "erro inesperado para loopback desabilitado: {loopback_err}"
    );

    // 2. URLs SSRF, link-local, metadados cloud, userinfo e prefix-spoofing devem ser rejeitadas.
    for forbidden_url in [
        "http://localhost.evil.com/execute",
        "http://127.0.0.2:8080/execute",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/execute",
        "https://[::ffff:169.254.169.254]/execute",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@provider.example/execute",
        "http://provider.example/execute",
        "",
    ] {
        let cfg = make_cfg(forbidden_url, "https://provider.example/idempotency");
        let err = ProviderAdapterRegistry::from_configs(&[cfg], None, true)
            .err()
            .unwrap_or_else(|| panic!("execute_url={forbidden_url} deve ser rejeitada"));
        assert!(err.contains("FAIL_CLOSED"), "erro inesperado: {err}");

        let idem_cfg = make_cfg("https://provider.example/execute", forbidden_url);
        let idem_err = ProviderAdapterRegistry::from_configs(&[idem_cfg], None, true)
            .err()
            .unwrap_or_else(|| panic!("idempotency_url={forbidden_url} deve ser rejeitada"));
        assert!(
            idem_err.contains("FAIL_CLOSED"),
            "erro inesperado: {idem_err}"
        );
    }

    // 3. Servidor mock com redirect 302 e corpo > 2 MiB.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&redirect_hits);

    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/redirect" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/target" => {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let body = r#"{"status":"completed","receipt":"forged"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/oversized" => {
                        let oversized_len = 2 * 1024 * 1024 + 128;
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                    }
                    _ => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let job = LeasedBrokerJob {
        tenant_id: "tenant-alpha".into(),
        requested_by: "agent-1".into(),
        operation_id: Digest32([0x42; 32]),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x22; 32]),
        action: "Publish".into(),
        scope: "pol-1".into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::json!({"artifact": "release-v1"}),
        admission_digest: Digest32([0x33; 32]),
        fence: 1,
        attempts: 1,
        owner_token: uuid::Uuid::new_v4(),
    };

    let redir_registry = ProviderAdapterRegistry::from_configs(
        &[make_cfg(
            &format!("http://{addr}/redirect"),
            &format!("http://{addr}/redirect"),
        )],
        None,
        true,
    )
    .unwrap();
    let exec_err = redir_registry
        .execute(&job, &[])
        .await
        .expect_err("redirect 3xx em execute deve falhar fechado");
    assert!(
        exec_err.contains("FAIL_CLOSED") && exec_err.contains("redirect"),
        "erro inesperado em execute: {exec_err}"
    );
    let idem_err = redir_registry
        .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
        .await
        .expect_err("redirect 3xx em query_idempotency deve falhar fechado");
    assert!(
        idem_err.contains("FAIL_CLOSED") && idem_err.contains("redirect"),
        "erro inesperado em query_idempotency: {idem_err}"
    );
    assert_eq!(
        redirect_hits.load(Ordering::SeqCst),
        0,
        "ProviderAdapterRegistry não deve seguir redirecionamentos 3xx"
    );

    let big_registry = ProviderAdapterRegistry::from_configs(
        &[make_cfg(
            &format!("http://{addr}/oversized"),
            &format!("http://{addr}/oversized"),
        )],
        None,
        true,
    )
    .unwrap();
    let big_exec_err = big_registry
        .execute(&job, &[])
        .await
        .expect_err("corpo > 2 MiB em execute deve falhar fechado");
    assert!(
        big_exec_err.contains("FAIL_CLOSED") && big_exec_err.contains("exceeds maximum size limit"),
        "erro inesperado de corpo excessivo em execute: {big_exec_err}"
    );
    let big_idem_err = big_registry
        .query_idempotency("agent-1", job.operation_id, "Publish", "pol-1")
        .await
        .expect_err("corpo > 2 MiB em query_idempotency deve falhar fechado");
    assert!(
        big_idem_err.contains("FAIL_CLOSED") && big_idem_err.contains("exceeds maximum size limit"),
        "erro inesperado de corpo excessivo em query_idempotency: {big_idem_err}"
    );

    server_task.abort();
}

#[test]
fn barrier_qualification_startup_refuses_unsealed_repo_contract_and_accepts_sealed() {
    let root_dir = unique_temp_dir("barrier-qual");
    let cred_dir = root_dir.join("creds");
    fs::create_dir_all(&cred_dir).expect("mkdir creds");
    #[cfg(unix)]
    set_mode(&cred_dir, 0o700);

    let signing_key = SigningKey::from_bytes(&[0x77; 32]);
    let spec = build_spec();
    let engine = [5u8; 32];
    let binary = [6u8; 32];
    let now = 1_750_000_000i64;

    let seccomp_sha = "d906f85c4f0190c337f929b4bc582d062eb3a81e7f9333a9044be5c71729d8d1";
    let sealed_bytes = serde_json::to_vec(&serde_json::json!({
        "state": "SEALED",
        "runtime": { "engine": "podman", "rootless": true },
        "seccomp_contract": { "profile_file_sha256": seccomp_sha }
    }))
    .expect("serialize sealed");
    let sealed_digest = compute_runtime_contract_evidence_digest(&sealed_bytes, seccomp_sha);
    let sealed_qual =
        build_signed_qualification(&signing_key, &spec, engine, binary, sealed_digest, now);
    let expected_qual_digest_hex = hex::encode(sealed_qual.digest());

    // 1. Digest selado compatível passa.
    let mut cfg = sample_config(
        &root_dir,
        cred_dir.clone(),
        &signing_key,
        vec![],
        Some(sealed_qual),
        Some(expected_qual_digest_hex),
    );
    cfg.verify_sealed_qualification()
        .expect("BarrierQualification selada compatível deve passar");

    // 2. Digest selado adulterado deve falhar fechado.
    cfg.sealed_qualification_digest_hex = Some("ff".repeat(32));
    let err = cfg
        .verify_sealed_qualification()
        .expect_err("digest selado divergente deve falhar fechado");
    assert!(
        err.contains("FAIL_CLOSED"),
        "expected FAIL_CLOSED refusal, got: {err}"
    );

    // 3. Contrato Podman rootless + Seccomp selado com BarrierQualification assinada compatível passa.
    let sealed_path = root_dir.join("runtime-unified-contract.sealed.json");
    let seccomp_sha = "d906f85c4f0190c337f929b4bc582d062eb3a81e7f9333a9044be5c71729d8d1";
    let sealed_json = serde_json::json!({
        "state": "SEALED",
        "execution_enabled": true,
        "runtime_verified": true,
        "runtime": {
            "engine": "podman",
            "rootless": true
        },
        "target_profile": {
            "uid": spec.uid,
            "gid": spec.gid,
            "capabilities": [],
            "no_new_privileges": spec.no_new_privileges,
            "image_readonly": spec.read_only_rootfs,
            "tmp_noexec": spec.tmp_noexec
        },
        "seccomp_contract": {
            "profile_file_sha256": seccomp_sha
        }
    });
    let sealed_bytes = serde_json::to_vec_pretty(&sealed_json).expect("serialize sealed");
    fs::write(&sealed_path, &sealed_bytes).expect("write sealed contract");

    let sealed_digest = compute_runtime_contract_evidence_digest(&sealed_bytes, seccomp_sha);
    let sealed_qual =
        build_signed_qualification(&signing_key, &spec, engine, binary, sealed_digest, now);
    let expected_qual_digest = sealed_qual.digest();
    cfg.qualification = Some(sealed_qual);
    cfg.sealed_qualification_digest_hex = Some(hex::encode(expected_qual_digest));
    cfg.verify_sealed_qualification()
        .expect("sealed rootless podman+seccomp contract must pass");

    // 4. Adulteração do SHA-256 de Seccomp (divergência no digest de evidência) deve falhar fechado.
    let tampered_digest = compute_runtime_contract_evidence_digest(
        &sealed_bytes,
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    cfg.qualification = Some(build_signed_qualification(
        &signing_key,
        &spec,
        engine,
        binary,
        tampered_digest,
        now,
    ));
    assert!(
        cfg.verify_sealed_qualification().is_err(),
        "tampered seccomp contract must fail closed"
    );

    // 5. Qualificação ausente com digest selado configurado deve falhar fechado.
    cfg.qualification = None;
    assert!(
        cfg.verify_sealed_qualification().is_err(),
        "qualificação ausente com digest selado deve falhar fechado"
    );

    let _ = fs::remove_dir_all(&root_dir);
}
