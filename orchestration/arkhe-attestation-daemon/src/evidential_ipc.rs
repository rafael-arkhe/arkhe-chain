//! Transporte IPC Unix Domain Socket (`0o600` + `SO_PEERCRED`) da superfície evidencial isolada.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_safety_transport::{
    HardenedUnixConnection, HardenedUnixListener, HardenedUnixListenerConfig,
    DEFAULT_HARDENED_SOCKET_MODE,
};
use tokio::{net::UnixStream, task::JoinSet};

use crate::evidential::{
    EvidentialError, EvidentialIpcCommand, EvidentialIpcResponse, EvidentialService,
    PeerAuthPolicy, MAX_EVIDENTIAL_IPC_LINE_BYTES,
};
use crate::ipc::{
    read_bounded_ipc_line, transport_error_to_io, write_bounded_ipc_line, BoundedIpcReadError,
    UdsServerLimits, DEFAULT_IPC_READ_TIMEOUT, DEFAULT_IPC_WRITE_TIMEOUT,
};

/// Limites operacionais padrão fail-closed para o servidor IPC Unix evidencial.
#[must_use]
pub const fn default_evidential_ipc_server_limits() -> UdsServerLimits {
    UdsServerLimits {
        max_concurrent_clients: arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        idle_read_timeout: DEFAULT_IPC_READ_TIMEOUT,
        max_line_bytes: MAX_EVIDENTIAL_IPC_LINE_BYTES,
    }
}

/// Inicia o listener Unix domain socket evidencial dedicado (`0o600` + `SO_PEERCRED`)
/// sobre [`HardenedUnixListener`] com limite explícito de conexões simultâneas pré-spawn
/// e timeout explícito de escrita.
pub async fn serve_evidential_unix_socket_with_limits_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<EvidentialService>,
    peer_policy: PeerAuthPolicy,
    max_concurrent_connections: usize,
    write_timeout: Duration,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let limits = UdsServerLimits {
        max_concurrent_clients: max_concurrent_connections,
        ..default_evidential_ipc_server_limits()
    };
    serve_evidential_unix_socket_hardened_inner(
        socket_path,
        service,
        peer_policy,
        limits,
        write_timeout,
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o listener Unix domain socket evidencial dedicado (`0o600` + `SO_PEERCRED`)
/// sobre [`HardenedUnixListener`] com [`UdsServerLimits`] explícitos.
pub async fn serve_evidential_unix_socket_with_shutdown<F>(
    socket_path: &Path,
    service: Arc<EvidentialService>,
    peer_policy: PeerAuthPolicy,
    limits: UdsServerLimits,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    serve_evidential_unix_socket_hardened_inner(
        socket_path,
        service,
        peer_policy,
        limits,
        DEFAULT_IPC_WRITE_TIMEOUT,
        shutdown,
        drain_timeout,
    )
    .await
}

async fn serve_evidential_unix_socket_hardened_inner<F>(
    socket_path: &Path,
    service: Arc<EvidentialService>,
    peer_policy: PeerAuthPolicy,
    limits: UdsServerLimits,
    write_timeout: Duration,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    if write_timeout.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "FAIL_CLOSED: write_timeout deve ser maior que zero",
        ));
    }
    limits.validate().map_err(transport_error_to_io)?;
    let listener_config = HardenedUnixListenerConfig {
        socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
        allowed_peer_uids: peer_policy.allowed_uids.clone(),
        max_concurrent_connections: limits.max_concurrent_clients,
        read_timeout: limits.idle_read_timeout,
        write_timeout,
    };
    let listener =
        HardenedUnixListener::bind(socket_path, listener_config).map_err(transport_error_to_io)?;

    let policy = Arc::new(peer_policy);
    let mut tasks = JoinSet::new();
    let mut accept_err: Option<std::io::Error> = None;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("encerramento recebido no socket IPC evidencial");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(conn) => {
                        let svc = Arc::clone(&service);
                        let pol = Arc::clone(&policy);
                        let max_line_bytes = limits.max_line_bytes;
                        tasks.spawn(async move {
                            let _ = handle_evidential_connection(
                                conn,
                                svc,
                                pol,
                                max_line_bytes,
                                write_timeout,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        accept_err = Some(transport_error_to_io(err));
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    drop(listener);

    if !tasks.is_empty() {
        let drained = tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    if let Err(err) = service.wal_checkpoint_truncate().await {
        tracing::warn!(error = %err, "falha no checkpoint WAL evidencial durante encerramento");
    }

    if let Some(err) = accept_err {
        return Err(err);
    }
    Ok(())
}

async fn write_evidential_response(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    response: &EvidentialIpcResponse,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let mut out = serde_json::to_vec(response).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error\":\"FAIL_CLOSED: erro de serializacao evidencial\"}".to_vec()
    });
    out.push(b'\n');
    write_bounded_ipc_line(write_half, &out, write_timeout).await
}

async fn handle_evidential_connection(
    conn: HardenedUnixConnection,
    service: Arc<EvidentialService>,
    peer_policy: Arc<PeerAuthPolicy>,
    max_line_bytes: usize,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let (read_half, mut write_half, conn_guard) = conn.into_split();
    let creds = conn_guard.peer_credentials();
    let auth_res = peer_policy.authorize(creds.uid, creds.pid);
    if let Err(auth_err) = auth_res {
        let resp = EvidentialIpcResponse {
            ok: false,
            mldsa65_public_key_hex: None,
            receipt: None,
            envelope: None,
            mmr_root: None,
            mmr_len: None,
            error: Some(auth_err.to_string()),
        };
        return write_evidential_response(&mut write_half, &resp, write_timeout).await;
    }

    let response = match read_bounded_ipc_line(read_half, max_line_bytes, conn_guard.read_timeout())
        .await
    {
        Ok(None) => return Ok(()),
        Err(BoundedIpcReadError::PayloadTooLarge { .. }) => EvidentialIpcResponse {
            ok: false,
            mldsa65_public_key_hex: None,
            receipt: None,
            envelope: None,
            mmr_root: None,
            mmr_len: None,
            error: Some("FAIL_CLOSED: payload IPC evidencial excede limite máximo".into()),
        },
        Err(BoundedIpcReadError::Timeout { timeout }) => {
            tracing::warn!(
                timeout_ms = timeout.as_millis(),
                "timeout de leitura no socket IPC evidencial; encerrando peer ocioso em modo fail-closed"
            );
            EvidentialIpcResponse {
                ok: false,
                mldsa65_public_key_hex: None,
                receipt: None,
                envelope: None,
                mmr_root: None,
                mmr_len: None,
                error: Some(format!(
                    "FAIL_CLOSED: timeout de leitura IPC evidencial após {} ms",
                    timeout.as_millis()
                )),
            }
        }
        Err(BoundedIpcReadError::Io(err)) => return Err(err),
        Ok(Some(line)) => {
            match arkhe_verify_core::from_json_str_strict::<EvidentialIpcCommand>(line.trim()) {
                Ok(EvidentialIpcCommand::Health) => {
                    let (mmr_root, mmr_len) = service.mmr_state().await;
                    match service.health_check_async().await {
                        Ok(()) => EvidentialIpcResponse {
                            ok: true,
                            mldsa65_public_key_hex: Some(hex::encode(service.public_key_bytes())),
                            receipt: None,
                            envelope: None,
                            mmr_root: Some(mmr_root),
                            mmr_len: Some(mmr_len),
                            error: None,
                        },
                        Err(err) => EvidentialIpcResponse {
                            ok: false,
                            mldsa65_public_key_hex: None,
                            receipt: None,
                            envelope: None,
                            mmr_root: None,
                            mmr_len: None,
                            error: Some(err.to_string()),
                        },
                    }
                }
                Ok(EvidentialIpcCommand::GetPublicKey) => {
                    let (mmr_root, mmr_len) = service.mmr_state().await;
                    EvidentialIpcResponse {
                        ok: true,
                        mldsa65_public_key_hex: Some(hex::encode(service.public_key_bytes())),
                        receipt: None,
                        envelope: None,
                        mmr_root: Some(mmr_root),
                        mmr_len: Some(mmr_len),
                        error: None,
                    }
                }
                Ok(EvidentialIpcCommand::Append {
                    envelope,
                    workload_identity,
                }) => match service.append(envelope, workload_identity).await {
                    Ok(receipt) => EvidentialIpcResponse {
                        ok: true,
                        mldsa65_public_key_hex: Some(receipt.public_key_hex.clone()),
                        mmr_root: Some(receipt.mmr_root),
                        mmr_len: Some(receipt.mmr_len),
                        receipt: Some(receipt),
                        envelope: None,
                        error: None,
                    },
                    Err(err) => EvidentialIpcResponse {
                        ok: false,
                        mldsa65_public_key_hex: None,
                        receipt: None,
                        envelope: None,
                        mmr_root: None,
                        mmr_len: None,
                        error: Some(err.to_string()),
                    },
                },
                Ok(EvidentialIpcCommand::Get { record_hash }) => {
                    let (mmr_root, mmr_len) = service.mmr_state().await;
                    match service.get(record_hash).await {
                        Ok(envelope) => EvidentialIpcResponse {
                            ok: true,
                            mldsa65_public_key_hex: Some(hex::encode(service.public_key_bytes())),
                            receipt: None,
                            envelope,
                            mmr_root: Some(mmr_root),
                            mmr_len: Some(mmr_len),
                            error: None,
                        },
                        Err(err) => EvidentialIpcResponse {
                            ok: false,
                            mldsa65_public_key_hex: None,
                            receipt: None,
                            envelope: None,
                            mmr_root: None,
                            mmr_len: None,
                            error: Some(err.to_string()),
                        },
                    }
                }
                Err(err) => EvidentialIpcResponse {
                    ok: false,
                    mldsa65_public_key_hex: None,
                    receipt: None,
                    envelope: None,
                    mmr_root: None,
                    mmr_len: None,
                    error: Some(format!(
                        "FAIL_CLOSED: comando IPC evidencial inválido: {err}"
                    )),
                },
            }
        }
    };

    write_evidential_response(&mut write_half, &response, write_timeout).await
}

/// Envia comando IPC ao socket evidencial validando recibos contra chaves `ML-DSA-65` pinadas.
pub async fn send_evidential_ipc_command_pinned(
    socket_path: &Path,
    cmd: &EvidentialIpcCommand,
    pinned_public_keys: &[Vec<u8>],
) -> Result<EvidentialIpcResponse, EvidentialError> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|err| EvidentialError::Ipc(format!("serviço evidencial indisponível: {err}")))?;
    let mut encoded = serde_json::to_vec(cmd).map_err(|err| {
        EvidentialError::Ipc(format!("falha ao serializar comando IPC evidencial: {err}"))
    })?;
    encoded.push(b'\n');
    write_bounded_ipc_line(&mut stream, &encoded, DEFAULT_IPC_WRITE_TIMEOUT)
        .await
        .map_err(|err| {
            EvidentialError::Ipc(format!("falha ao enviar comando IPC evidencial: {err}"))
        })?;

    let response_line = match read_bounded_ipc_line(
        stream,
        MAX_EVIDENTIAL_IPC_LINE_BYTES,
        DEFAULT_IPC_READ_TIMEOUT,
    )
    .await
    {
        Ok(Some(line)) => line,
        Ok(None) => {
            return Err(EvidentialError::Ipc(
                "serviço evidencial encerrou conexão antes de responder".into(),
            ));
        }
        Err(BoundedIpcReadError::PayloadTooLarge { max_bytes }) => {
            return Err(EvidentialError::Ipc(format!(
                "FAIL_CLOSED: resposta IPC evidencial excede limite máximo de {max_bytes} bytes"
            )));
        }
        Err(BoundedIpcReadError::Timeout { timeout }) => {
            return Err(EvidentialError::Ipc(format!(
                "FAIL_CLOSED: timeout de leitura ao aguardar resposta IPC evidencial ({} ms)",
                timeout.as_millis()
            )));
        }
        Err(BoundedIpcReadError::Io(err)) => {
            return Err(EvidentialError::Ipc(format!(
                "falha ao ler resposta IPC evidencial: {err}"
            )));
        }
    };
    let resp: EvidentialIpcResponse = arkhe_verify_core::from_json_str_strict(response_line.trim())
        .map_err(|err| EvidentialError::Ipc(format!("resposta IPC evidencial inválida: {err}")))?;

    if resp.ok {
        if let Some(ref receipt) = resp.receipt {
            match cmd {
                EvidentialIpcCommand::Append {
                    workload_identity: Some(ref expected_wi),
                    ..
                } => {
                    receipt
                        .verify_with_pinned_keys_and_workload(pinned_public_keys, expected_wi)?;
                }
                _ => {
                    receipt.verify_with_pinned_keys(pinned_public_keys)?;
                }
            }
        }
    }
    Ok(resp)
}
