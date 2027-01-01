//! Testes consumidores de endurecimento local das fronteiras IPC (`ipc.rs` e `evidential_ipc.rs`):
//!
//! 1. Timeout de escrita fail-closed contra peers slow-reader (`DEFAULT_IPC_WRITE_TIMEOUT`).
//! 2. Saturação do semáforo pré-spawn (`Arc<Semaphore>`) em `ipc.rs` e `evidential_ipc.rs`.
//! 3. Autenticação `SO_PEERCRED` (`PeerAuthPolicy`) antes da leitura em `ipc.rs` (UID/PID).
//! 4. Rejeição estrita de chaves JSON duplicadas via `arkhe_verify_core::from_json_str_strict`
//!    nos lados servidor e cliente de `ipc.rs` e `evidential_ipc.rs`.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_evidential_ipc_command_pinned, send_ipc_command,
    serve_evidential_unix_socket_with_limits_and_shutdown,
    serve_unix_socket_with_hardening_and_shutdown, serve_unix_socket_with_shutdown,
    write_ipc_payload_with_timeout, AttestationIpcCommand, AttestationIpcErrorCode,
    AttestationIpcResponse, AttestationLedger, EvidentialError, EvidentialIpcCommand,
    EvidentialIpcResponse, EvidentialService, EvidentialSigningKey, FileAnchorStore,
    IsolatedAttestationService, LedgerMmrPersistence, PeerAuthPolicy, PersistedFormalState,
    RequestPolicyBindingProvider, DEFAULT_IPC_READ_TIMEOUT, DEFAULT_IPC_WRITE_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS, DEFAULT_WINDOW_SECS,
};
use arkhe_kernel::{agi_gate::AgiGateBinding, AttestedAgiState};
use ed25519_dalek::SigningKey;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

fn current_uid(dir: &Path) -> u32 {
    std::fs::metadata(dir)
        .expect("ler metadados do diretório temporário")
        .uid()
}

fn current_pid() -> i32 {
    i32::try_from(std::process::id()).expect("PID cabe em i32")
}

fn build_attestation_service(db_path: &Path) -> Arc<IsolatedAttestationService> {
    let ledger = AttestationLedger::open(db_path).expect("abrir ledger SQLite");
    ledger
        .seed_genesis_if_empty(
            "default",
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6: 920_000,
                    utility_e6: 860_000,
                    capability_e6: 500_000,
                },
                violations: 0,
                committed_at: 1_000,
            },
        )
        .expect("semear estado gênese");
    Arc::new(
        IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x55u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm()),
    )
}

async fn build_evidential_service(dir: &Path) -> Arc<EvidentialService> {
    let db_path = dir.join("evidential.sqlite");
    let key_path = dir.join("evidential.mldsa65");
    let anchor_path = dir.join("evidential.anchor");
    let signing_key =
        EvidentialSigningKey::load_or_create(&key_path).expect("criar chave ML-DSA-65");
    let anchor_store = Arc::new(FileAnchorStore::new(anchor_path));
    Arc::new(
        EvidentialService::open(&db_path, signing_key, anchor_store)
            .await
            .expect("abrir EvidentialService"),
    )
}

async fn wait_for_socket(socket_path: &Path) {
    for _ in 0..80 {
        if socket_path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!(
        "socket IPC não ficou disponível a tempo em {}",
        socket_path.display()
    );
}

#[tokio::test]
async fn slow_reader_write_timeout_fails_closed() {
    assert_eq!(
        DEFAULT_IPC_WRITE_TIMEOUT,
        Duration::from_secs(2),
        "DEFAULT_IPC_WRITE_TIMEOUT deve ser 2s"
    );
    assert_eq!(
        DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS, 64,
        "DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS deve ser 64"
    );

    // 1. Peer slow-reader que nunca drena leitura -> write_ipc_payload_with_timeout expira fail-closed.
    let (mut writer, _stalled_reader) = tokio::io::duplex(64);
    let payload = vec![b'Z'; 512];
    let timeout = Duration::from_millis(60);
    let started = std::time::Instant::now();
    let err = write_ipc_payload_with_timeout(&mut writer, &payload, timeout)
        .await
        .expect_err("escrita em peer slow-reader deve expirar com TimedOut");
    let elapsed = started.elapsed();

    assert_eq!(
        err.kind(),
        std::io::ErrorKind::TimedOut,
        "esperado ErrorKind::TimedOut, obtido: {err:?}"
    );
    assert!(
        err.to_string().contains("FAIL_CLOSED"),
        "mensagem de timeout deve conter FAIL_CLOSED: {err}"
    );
    assert!(
        elapsed >= Duration::from_millis(40) && elapsed < Duration::from_secs(1),
        "timeout de escrita deve ocorrer próximo ao limite configurado (elapsed={elapsed:?})"
    );

    // 2. Validação fail-closed de write_timeout == 0 em ambos os servidores.
    let tmp = tempfile::tempdir().expect("tempdir");
    let uid = current_uid(tmp.path());
    let att_service = build_attestation_service(&tmp.path().join("zero_timeout.sqlite"));
    let att_err = serve_unix_socket_with_hardening_and_shutdown(
        &tmp.path().join("zero_timeout.sock"),
        Arc::clone(&att_service),
        Arc::new(LedgerMmrPersistence::new(Arc::clone(&att_service))),
        Arc::new(RequestPolicyBindingProvider),
        PeerAuthPolicy::new(vec![uid], None),
        4,
        Duration::ZERO,
        std::future::pending(),
        Duration::from_secs(1),
    )
    .await
    .expect_err("write_timeout=0 deve falhar fechado em ipc.rs");
    assert_eq!(att_err.kind(), std::io::ErrorKind::InvalidInput);

    let ev_service = build_evidential_service(tmp.path()).await;
    let ev_err = serve_evidential_unix_socket_with_limits_and_shutdown(
        &tmp.path().join("ev_zero_timeout.sock"),
        ev_service,
        PeerAuthPolicy::new(vec![uid], None),
        4,
        Duration::ZERO,
        std::future::pending(),
        Duration::from_secs(1),
    )
    .await
    .expect_err("write_timeout=0 deve falhar fechado em evidential_ipc.rs");
    assert_eq!(ev_err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn semaphore_saturation_rejects_excess_connections_in_attestation_and_evidential_ipc() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let uid = current_uid(tmp.path());

    // 1. max_concurrent_connections == 0 deve falhar fechado antes de escutar.
    let att_service = build_attestation_service(&tmp.path().join("sem_att.sqlite"));
    let att_zero_err = serve_unix_socket_with_hardening_and_shutdown(
        &tmp.path().join("sem_zero.sock"),
        Arc::clone(&att_service),
        Arc::new(LedgerMmrPersistence::new(Arc::clone(&att_service))),
        Arc::new(RequestPolicyBindingProvider),
        PeerAuthPolicy::new(vec![uid], None),
        0,
        DEFAULT_IPC_WRITE_TIMEOUT,
        std::future::pending(),
        Duration::from_secs(1),
    )
    .await
    .expect_err("max_concurrent_connections=0 deve falhar fechado em ipc.rs");
    assert_eq!(att_zero_err.kind(), std::io::ErrorKind::InvalidInput);

    let ev_service = build_evidential_service(tmp.path()).await;
    let ev_zero_err = serve_evidential_unix_socket_with_limits_and_shutdown(
        &tmp.path().join("ev_sem_zero.sock"),
        Arc::clone(&ev_service),
        PeerAuthPolicy::new(vec![uid], None),
        0,
        DEFAULT_IPC_WRITE_TIMEOUT,
        std::future::pending(),
        Duration::from_secs(1),
    )
    .await
    .expect_err("max_concurrent_connections=0 deve falhar fechado em evidential_ipc.rs");
    assert_eq!(ev_zero_err.kind(), std::io::ErrorKind::InvalidInput);

    // 2. Saturação do semáforo (max=2) no socket de atestação (`ipc.rs`).
    {
        let att_sock = tmp.path().join("sem_att.sock");
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = att_sock.clone();
        let svc_srv = Arc::clone(&att_service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_hardening_and_shutdown(
                &sock_srv,
                Arc::clone(&svc_srv),
                Arc::new(LedgerMmrPersistence::new(svc_srv)),
                Arc::new(RequestPolicyBindingProvider),
                PeerAuthPolicy::new(vec![uid], None),
                2,
                DEFAULT_IPC_WRITE_TIMEOUT,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&att_sock).await;

        let mut stalled = Vec::new();
        for _ in 0..2 {
            let mut peer = UnixStream::connect(&att_sock)
                .await
                .expect("conectar peer para ocupar permit do semáforo");
            peer.write_all(br#"{"command":"hea"#)
                .await
                .expect("enviar prefixo parcial");
            peer.flush().await.expect("flush prefixo parcial");
            stalled.push(peer);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 3ª conexão simultânea deve ser derrubada fail-closed pelo semáforo pré-spawn.
        let mut excess = UnixStream::connect(&att_sock)
            .await
            .expect("abrir 3ª conexão excedente em ipc.rs");
        let _ = excess.write_all(b"{\"command\":\"health\"}\n").await;
        let mut excess_buf = Vec::new();
        let excess_read = tokio::time::timeout(
            Duration::from_millis(300),
            excess.read_to_end(&mut excess_buf),
        )
        .await;
        let rejected = match excess_read {
            Ok(Ok(0)) => true,
            Ok(Ok(_)) => !String::from_utf8_lossy(&excess_buf).contains("\"ok\":true"),
            Ok(Err(ref err)) => matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ),
            Err(_) => false,
        };
        assert!(
            rejected,
            "3ª conexão acima de max_concurrent_connections=2 em ipc.rs deve ser rejeitada fail-closed; res={excess_read:?}"
        );
        drop(excess);

        // Libera permits encerrando os peers ociosos e valida recuperação.
        drop(stalled);
        tokio::time::sleep(Duration::from_millis(60)).await;

        let recovered = send_ipc_command(&att_sock, &AttestationIpcCommand::Health)
            .await
            .expect("novo cliente deve ser atendido após liberação dos permits em ipc.rs");
        assert!(recovered.ok, "Health pós-recuperação deve retornar ok=true");

        let _ = tx.send(());
        server
            .await
            .expect("join servidor ipc.rs")
            .expect("encerramento limpo");
    }

    // 3. Saturação do semáforo (max=2) no socket evidencial (`evidential_ipc.rs`).
    {
        let ev_sock = tmp.path().join("sem_ev.sock");
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = ev_sock.clone();
        let svc_srv = Arc::clone(&ev_service);
        let server = tokio::spawn(async move {
            serve_evidential_unix_socket_with_limits_and_shutdown(
                &sock_srv,
                svc_srv,
                PeerAuthPolicy::new(vec![uid], None),
                2,
                DEFAULT_IPC_WRITE_TIMEOUT,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&ev_sock).await;

        let mut stalled = Vec::new();
        for _ in 0..2 {
            let mut peer = UnixStream::connect(&ev_sock)
                .await
                .expect("conectar peer para ocupar permit evidencial");
            peer.write_all(br#"{"command":"hea"#)
                .await
                .expect("enviar prefixo parcial evidencial");
            peer.flush().await.expect("flush prefixo parcial");
            stalled.push(peer);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        let mut excess = UnixStream::connect(&ev_sock)
            .await
            .expect("abrir 3ª conexão excedente em evidential_ipc.rs");
        let _ = excess.write_all(b"{\"command\":\"health\"}\n").await;
        let mut excess_buf = Vec::new();
        let excess_read = tokio::time::timeout(
            Duration::from_millis(300),
            excess.read_to_end(&mut excess_buf),
        )
        .await;
        let rejected = match excess_read {
            Ok(Ok(0)) => true,
            Ok(Ok(_)) => !String::from_utf8_lossy(&excess_buf).contains("\"ok\":true"),
            Ok(Err(ref err)) => matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ),
            Err(_) => false,
        };
        assert!(
            rejected,
            "3ª conexão acima de max_concurrent_connections=2 em evidential_ipc.rs deve ser rejeitada fail-closed; res={excess_read:?}"
        );
        drop(excess);

        drop(stalled);
        tokio::time::sleep(Duration::from_millis(60)).await;

        let recovered =
            send_evidential_ipc_command_pinned(&ev_sock, &EvidentialIpcCommand::Health, &[])
                .await
                .expect("novo cliente evidencial deve ser atendido após liberação dos permits");
        assert!(
            recovered.ok,
            "Health evidencial pós-recuperação deve retornar ok=true"
        );

        let _ = tx.send(());
        server
            .await
            .expect("join servidor evidential_ipc.rs")
            .expect("encerramento limpo");
    }
}

#[tokio::test]
async fn so_peercred_rejects_unauthorized_uid_and_pid_before_reading_in_attestation_ipc() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let my_uid = current_uid(tmp.path());
    let my_pid = current_pid();
    let service = build_attestation_service(&tmp.path().join("peercred.sqlite"));

    // 1. UID não autorizado -> rejeitado imediatamente ANTES da leitura (mesmo sem enviar '\n').
    {
        let sock = tmp.path().join("unauth_uid.sock");
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = sock.clone();
        let svc_srv = Arc::clone(&service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_hardening_and_shutdown(
                &sock_srv,
                Arc::clone(&svc_srv),
                Arc::new(LedgerMmrPersistence::new(svc_srv)),
                Arc::new(RequestPolicyBindingProvider),
                PeerAuthPolicy::new(vec![my_uid.saturating_add(1)], None),
                8,
                DEFAULT_IPC_WRITE_TIMEOUT,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&sock).await;

        // Conecta sem enviar nenhum byte: se peer_cred() fosse validado após a leitura,
        // ficaria travado até DEFAULT_IPC_READ_TIMEOUT. Deve responder imediatamente.
        let stream = UnixStream::connect(&sock)
            .await
            .expect("conectar cliente silencioso não autorizado");
        let (read_half, _write_half) = stream.into_split();
        let started = std::time::Instant::now();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("SO_PEERCRED deve rejeitar antes da leitura (sem esperar read timeout)")
            .expect("ler resposta fail-closed de SO_PEERCRED");
        let elapsed = started.elapsed();
        assert!(n > 0, "servidor deve responder JSON fail-closed");
        assert!(
            elapsed < DEFAULT_IPC_READ_TIMEOUT,
            "rejeição SO_PEERCRED deve ocorrer antes do read timeout (elapsed={elapsed:?})"
        );
        let resp: AttestationIpcResponse =
            arkhe_verify_core::from_json_str_strict(line.trim()).expect("JSON válido");
        assert!(!resp.ok);
        assert_eq!(
            resp.error_code,
            Some(AttestationIpcErrorCode::UnauthorizedPeer)
        );
        assert!(resp.attestation.is_none());
        let err_msg = resp.error.as_deref().unwrap_or_default();
        assert!(err_msg.contains("FAIL_CLOSED"));
        assert!(err_msg.contains("SO_PEERCRED"));

        // Também via send_ipc_command: rejeita fail-closed.
        let cmd_resp = send_ipc_command(&sock, &AttestationIpcCommand::Health)
            .await
            .expect("servidor deve devolver resposta estruturada fail-closed");
        assert!(!cmd_resp.ok);
        assert_eq!(
            cmd_resp.error_code,
            Some(AttestationIpcErrorCode::UnauthorizedPeer)
        );

        let _ = tx.send(());
        server
            .await
            .expect("join servidor unauth_uid")
            .expect("encerramento limpo");
    }

    // 2. UID autorizado mas PID divergente -> rejeitado fail-closed.
    {
        let sock = tmp.path().join("unauth_pid.sock");
        let wrong_pid = if my_pid == 1 { 2 } else { 1 };
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = sock.clone();
        let svc_srv = Arc::clone(&service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_hardening_and_shutdown(
                &sock_srv,
                Arc::clone(&svc_srv),
                Arc::new(LedgerMmrPersistence::new(svc_srv)),
                Arc::new(RequestPolicyBindingProvider),
                PeerAuthPolicy::new(vec![my_uid], Some(vec![wrong_pid])),
                8,
                DEFAULT_IPC_WRITE_TIMEOUT,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&sock).await;

        let resp = send_ipc_command(&sock, &AttestationIpcCommand::GetPublicKey)
            .await
            .expect("resposta estruturada para PID não autorizado");
        assert!(!resp.ok);
        assert_eq!(
            resp.error_code,
            Some(AttestationIpcErrorCode::UnauthorizedPeer)
        );
        assert!(resp.verifying_key_hex.is_none());

        let _ = tx.send(());
        server
            .await
            .expect("join servidor unauth_pid")
            .expect("encerramento limpo");
    }
}

#[tokio::test]
async fn duplicate_json_keys_rejected_fail_closed_in_attestation_and_evidential_ipc() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let uid = current_uid(tmp.path());

    // 1. Lado servidor de `ipc.rs`: chave JSON duplicada no comando é rejeitada fail-closed.
    {
        let att_sock = tmp.path().join("dup_att.sock");
        let att_service = build_attestation_service(&tmp.path().join("dup_att.sqlite"));
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = att_sock.clone();
        let server = tokio::spawn(async move {
            serve_unix_socket_with_shutdown(
                &sock_srv,
                att_service,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&att_sock).await;

        let mut stream = UnixStream::connect(&att_sock)
            .await
            .expect("conectar ao socket ipc.rs");
        stream
            .write_all(b"{\"command\":\"health\",\"command\":\"get_public_key\"}\n")
            .await
            .expect("enviar JSON com chave duplicada");
        stream.shutdown().await.expect("encerrar escrita");

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .await
            .expect("ler resposta fail-closed");
        let resp: AttestationIpcResponse =
            arkhe_verify_core::from_json_str_strict(resp_line.trim())
                .expect("desserializar resposta");
        assert!(!resp.ok);
        assert_eq!(
            resp.error_code,
            Some(AttestationIpcErrorCode::InvalidCommand)
        );
        let err = resp.error.as_deref().unwrap_or_default();
        assert!(err.contains("FAIL_CLOSED"), "erro sem FAIL_CLOSED: {err}");
        assert!(
            err.to_lowercase().contains("duplicate"),
            "erro deve indicar chave duplicada: {err}"
        );

        let _ = tx.send(());
        server
            .await
            .expect("join servidor dup_att")
            .expect("encerramento limpo");
    }

    // 2. Lado cliente de `ipc.rs` (`send_ipc_command`): resposta com chave JSON duplicada falha fechada.
    {
        let mock_sock = tmp.path().join("mock_dup_att.sock");
        let listener = UnixListener::bind(&mock_sock).expect("bind mock_dup_att");
        let mock = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept mock");
            let (read_half, mut write_half) = stream.into_split();
            let mut r = BufReader::new(read_half);
            let mut req = String::new();
            let _ = r.read_line(&mut req).await;
            let _ = write_half.write_all(b"{\"ok\":false,\"ok\":true}\n").await;
            let _ = write_half.shutdown().await;
        });

        let err = send_ipc_command(&mock_sock, &AttestationIpcCommand::Health)
            .await
            .expect_err("send_ipc_command deve rejeitar chave JSON duplicada na resposta");
        mock.await.expect("join mock_dup_att");
        assert!(err.contains("FAIL_CLOSED"), "erro sem FAIL_CLOSED: {err}");
        assert!(
            err.to_lowercase().contains("duplicate"),
            "erro deve indicar chave duplicada: {err}"
        );
    }

    // 3. Lado servidor de `evidential_ipc.rs`: chave JSON duplicada no comando é rejeitada fail-closed.
    {
        let ev_sock = tmp.path().join("dup_ev.sock");
        let ev_service = build_evidential_service(tmp.path()).await;
        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = ev_sock.clone();
        let server = tokio::spawn(async move {
            serve_evidential_unix_socket_with_limits_and_shutdown(
                &sock_srv,
                ev_service,
                PeerAuthPolicy::new(vec![uid], None),
                8,
                DEFAULT_IPC_WRITE_TIMEOUT,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(2),
            )
            .await
        });
        wait_for_socket(&ev_sock).await;

        let mut stream = UnixStream::connect(&ev_sock)
            .await
            .expect("conectar ao socket evidential_ipc.rs");
        stream
            .write_all(b"{\"command\":\"health\",\"command\":\"get_public_key\"}\n")
            .await
            .expect("enviar JSON com chave duplicada");
        stream.shutdown().await.expect("encerrar escrita");

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .await
            .expect("ler resposta fail-closed");
        let resp: EvidentialIpcResponse = arkhe_verify_core::from_json_str_strict(resp_line.trim())
            .expect("desserializar resposta evidencial");
        assert!(!resp.ok);
        let err = resp.error.as_deref().unwrap_or_default();
        assert!(err.contains("FAIL_CLOSED"), "erro sem FAIL_CLOSED: {err}");
        assert!(
            err.to_lowercase().contains("duplicate"),
            "erro deve indicar chave duplicada: {err}"
        );

        let _ = tx.send(());
        server
            .await
            .expect("join servidor dup_ev")
            .expect("encerramento limpo");
    }

    // 4. Lado cliente de `evidential_ipc.rs` (`send_evidential_ipc_command_pinned`): resposta com chave JSON duplicada falha fechada.
    {
        let mock_sock = tmp.path().join("mock_dup_ev.sock");
        let listener = UnixListener::bind(&mock_sock).expect("bind mock_dup_ev");
        let mock = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept mock");
            let (read_half, mut write_half) = stream.into_split();
            let mut r = BufReader::new(read_half);
            let mut req = String::new();
            let _ = r.read_line(&mut req).await;
            let _ = write_half.write_all(b"{\"ok\":false,\"ok\":true}\n").await;
            let _ = write_half.shutdown().await;
        });

        let err = send_evidential_ipc_command_pinned(
            &mock_sock,
            &EvidentialIpcCommand::Health,
            &[],
        )
        .await
        .expect_err(
            "send_evidential_ipc_command_pinned deve rejeitar chave JSON duplicada na resposta",
        );
        mock.await.expect("join mock_dup_ev");
        match err {
            EvidentialError::Ipc(msg) => {
                assert!(
                    msg.to_lowercase().contains("duplicate"),
                    "erro deve indicar chave duplicada: {msg}"
                );
            }
            other => panic!("esperado EvidentialError::Ipc, obtido: {other:?}"),
        }
    }
}
