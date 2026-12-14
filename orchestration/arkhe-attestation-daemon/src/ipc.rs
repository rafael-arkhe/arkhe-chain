//! Servidor e cliente IPC sobre Unix domain socket para o serviço verificador isolado.
//!
//! Protocolo JSON delimitado por nova linha (`NDJSON`). A chave privada Ed25519
//! nunca atravessa esta fronteira de IPC; somente a chave pública (`GetPublicKey`) e
//! pacotes assinados [`SignedConstitutionalAttestation`] são retornados.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_health::{ipc::HealthIpcResponse, HealthRegistry, SyncHealthCheck};
use arkhe_kernel::SignedConstitutionalAttestation;
use arkhe_supervisor::{serve_unix_ipc_with_lifecycle, ShutdownToken, UnixIpcLifecycleReport};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

use crate::verifier::{AttestationRequest, IsolatedAttestationService};

/// Limite máximo de tamanho de requisição IPC (1 MiB).
pub const MAX_IPC_LINE_BYTES: usize = 1_048_576;

/// Tempo limite padrão de drenagem de conexões IPC ativas no encerramento gracioso.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Comandos aceitos pelo `arkhe-attestation-daemon` via Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum AttestationIpcCommand {
    Health,
    GetPublicKey,
    Attest { request: Box<AttestationRequest> },
}

/// Resposta estruturada do `arkhe-attestation-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedConstitutionalAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthIpcResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` utilizando sinais do SO
/// (`SIGTERM`/`SIGINT`), drenagem limitada e `PRAGMA wal_checkpoint(TRUNCATE)` no encerramento.
pub async fn serve_unix_socket(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
) -> std::io::Result<()> {
    let drain_timeout = Duration::from_secs(
        std::env::var("ARKHE_ATTESTATION_SHUTDOWN_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_DRAIN_TIMEOUT.as_secs()),
    );
    let _ = serve_unix_socket_with_shutdown(
        socket_path,
        service,
        ShutdownToken::with_os_signals(),
        drain_timeout,
    )
    .await?;
    Ok(())
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com [`ShutdownToken`]
/// e timeout de drenagem explícitos.
pub async fn serve_unix_socket_with_shutdown(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
) -> std::io::Result<UnixIpcLifecycleReport> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let svc_for_health = Arc::clone(&service);
    let health = HealthRegistry::new("arkhe-attestation-daemon")
        .with_check(SyncHealthCheck::new("ledger", move || {
            svc_for_health.ledger().health_check().is_ok()
        }));

    let svc_for_handler = Arc::clone(&service);
    let svc_for_teardown = Arc::clone(&service);

    serve_unix_ipc_with_lifecycle(
        listener,
        health,
        shutdown,
        drain_timeout,
        move |stream, health_reg| {
            let svc = Arc::clone(&svc_for_handler);
            async move {
                let _ = handle_connection(stream, svc, health_reg).await;
            }
        },
        move || async move {
            if let Err(err) = svc_for_teardown.ledger().checkpoint_wal_truncate() {
                tracing::error!(error = %err, "falha ao executar PRAGMA wal_checkpoint(TRUNCATE)");
            } else {
                tracing::info!("PRAGMA wal_checkpoint(TRUNCATE) concluído no encerramento");
            }
        },
    )
    .await
}

async fn handle_connection(
    stream: UnixStream,
    service: Arc<IsolatedAttestationService>,
    health: Arc<HealthRegistry>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).await?;
    if bytes == 0 {
        return Ok(());
    }
    let response = if line.len() > MAX_IPC_LINE_BYTES {
        AttestationIpcResponse {
            ok: false,
            verifying_key_hex: None,
            attestation: None,
            health: None,
            error: Some("FAIL_CLOSED: payload IPC excede limite máximo".into()),
        }
    } else {
        match serde_json::from_str::<AttestationIpcCommand>(line.trim()) {
            Ok(AttestationIpcCommand::Health) => {
                let report = health.readiness().await;
                let ready = report.ready;
                AttestationIpcResponse {
                    ok: ready,
                    verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                    attestation: None,
                    health: Some(HealthIpcResponse::from_report(report)),
                    error: if ready {
                        None
                    } else {
                        Some("FAIL_CLOSED: serviço de atestação indisponível".into())
                    },
                }
            }
            Ok(AttestationIpcCommand::GetPublicKey) => AttestationIpcResponse {
                ok: true,
                verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                attestation: None,
                health: None,
                error: None,
            },
            Ok(AttestationIpcCommand::Attest { request }) => match service.attest(&request) {
                Ok(attestation) => AttestationIpcResponse {
                    ok: true,
                    verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                    attestation: Some(attestation),
                    health: None,
                    error: None,
                },
                Err(err) => AttestationIpcResponse {
                    ok: false,
                    verifying_key_hex: None,
                    attestation: None,
                    health: None,
                    error: Some(err.to_string()),
                },
            },
            Err(err) => AttestationIpcResponse {
                ok: false,
                verifying_key_hex: None,
                attestation: None,
                health: None,
                error: Some(format!("FAIL_CLOSED: comando IPC inválido: {err}")),
            },
        }
    };

    let mut out = serde_json::to_vec(&response).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error\":\"FAIL_CLOSED: erro de serializacao\"}".to_vec()
    });
    out.push(b'\n');
    write_half.write_all(&out).await?;
    write_half.shutdown().await?;
    Ok(())
}

/// Envia um comando IPC ao `arkhe-attestation-daemon` via Unix domain socket.
pub async fn send_ipc_command(
    socket_path: &Path,
    cmd: &AttestationIpcCommand,
) -> Result<AttestationIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|err| format!("FAIL_CLOSED: serviço de atestação indisponível: {err}"))?;
    let mut encoded = serde_json::to_vec(cmd)
        .map_err(|err| format!("FAIL_CLOSED: falha ao serializar comando IPC: {err}"))?;
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao enviar comando IPC: {err}"))?;
    stream
        .shutdown()
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao encerrar escrita IPC: {err}"))?;

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao ler resposta IPC: {err}"))?;
    serde_json::from_str::<AttestationIpcResponse>(response_line.trim())
        .map_err(|err| format!("FAIL_CLOSED: resposta IPC inválida: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::AttestationLedger;
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn unix_ipc_lifecycle_checks_ledger_health_checkpoints_wal_and_removes_socket() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("attestation.sqlite");
        let socket_path = dir.path().join("attestation.sock");

        let ledger = AttestationLedger::open(&db_path).unwrap();
        let service = Arc::new(IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x33u8; 32]),
            ledger,
            300,
        ));

        let (trigger, shutdown) = ShutdownToken::pair();
        let sock_clone = socket_path.clone();
        let svc_clone = Arc::clone(&service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_shutdown(
                &sock_clone,
                svc_clone,
                shutdown,
                Duration::from_secs(2),
            )
            .await
        });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(socket_path.exists());

        let resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .expect("health IPC command should succeed");
        assert!(resp.ok);
        let health = resp.health.expect("health report should be present");
        assert!(health.ready);
        assert_eq!(
            health.components.get("ledger"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );
        assert_eq!(
            health.components.get("lifecycle"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );

        trigger.trigger();
        let report = server.await.unwrap().unwrap();
        assert!(report.drained_cleanly);
        assert_eq!(report.aborted_tasks, 0);
        assert!(
            !socket_path.exists(),
            "socket Unix deve ser removido ao encerrar"
        );

        // Após PRAGMA wal_checkpoint(TRUNCATE), se o arquivo -wal existir, deve estar truncado (0 bytes).
        let wal_path = dir.path().join("attestation.sqlite-wal");
        if wal_path.exists() {
            assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);
        }
    }
}
