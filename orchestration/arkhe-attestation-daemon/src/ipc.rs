//! Servidor e cliente IPC sobre Unix domain socket para o serviço verificador isolado.
//!
//! Protocolo JSON delimitado por nova linha (`NDJSON`). A chave privada Ed25519
//! nunca atravessa esta fronteira de IPC; somente a chave pública (`GetPublicKey`) e
//! pacotes assinados [`SignedConstitutionalAttestation`] são retornados.

use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_health::ipc::HealthIpcResponse;
use arkhe_health::{HealthRegistry, SyncHealthCheck};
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

/// Tempo máximo padrão para drenar tarefas IPC ativas durante encerramento gracioso.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Constrói o registro `arkhe-health` avaliando o razão SQLite e o estado de drenagem.
pub fn build_health_registry(
    service: Arc<IsolatedAttestationService>,
    draining: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-attestation-daemon")
            .with_check(SyncHealthCheck::new("ledger", move || {
                service.ledger().health_check().is_ok()
            }))
            .with_check(SyncHealthCheck::new("draining", move || {
                !draining.load(Ordering::SeqCst)
            })),
    )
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
    let _ = serve_unix_socket_with_shutdown_token(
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
pub async fn serve_unix_socket_with_shutdown_token(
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
    let shutdown_for_draining = shutdown.clone();
    let health = HealthRegistry::new("arkhe-attestation-daemon")
        .with_check(SyncHealthCheck::new("ledger", move || {
            svc_for_health.ledger().health_check().is_ok()
        }))
        .with_check(SyncHealthCheck::new("draining", move || {
            !shutdown_for_draining.is_cancelled()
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

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com encerramento
/// gracioso controlado por `shutdown`, drenagem limitada via `arkhe-supervisor`,
/// checkpoint WAL e remoção automática do socket ao sair.
pub async fn serve_unix_socket_with_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<UnixIpcLifecycleReport>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (trigger, token) = ShutdownToken::pair();
    let bridge = tokio::spawn(async move {
        shutdown.await;
        trigger.trigger();
    });
    let result =
        serve_unix_socket_with_shutdown_token(socket_path, service, token, drain_timeout).await;
    bridge.abort();
    result
}

async fn handle_connection(
    stream: UnixStream,
    service: Arc<IsolatedAttestationService>,
    health_registry: Arc<HealthRegistry>,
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
                let report = health_registry.readiness().await;
                let health = HealthIpcResponse::from_report(report);
                let ok = health.ready;
                AttestationIpcResponse {
                    ok,
                    verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                    attestation: None,
                    health: Some(health),
                    error: if ok {
                        None
                    } else {
                        Some("service_unavailable".into())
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
    use crate::verifier::DEFAULT_WINDOW_SECS;
    use arkhe_health::ComponentStatus;
    use ed25519_dalek::SigningKey;
    use tokio::sync::oneshot;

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
            serve_unix_socket_with_shutdown_token(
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
            Some(&ComponentStatus::Ready)
        );
        assert_eq!(
            health.components.get("lifecycle"),
            Some(&ComponentStatus::Ready)
        );
        assert_eq!(
            health.components.get("draining"),
            Some(&ComponentStatus::Ready)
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

    #[tokio::test]
    async fn health_command_returns_not_ok_when_ledger_mutex_is_poisoned() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_path = tmp.path().join("poisoned.sock");
        let ledger = AttestationLedger::open_in_memory().unwrap();
        let service = Arc::new(IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x31u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        ));

        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = socket_path.clone();
        let svc_srv = Arc::clone(&service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_shutdown(
                &sock_srv,
                svc_srv,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(5),
            )
            .await
        });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Healthy before poisoning.
        let ok_resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .unwrap();
        assert!(ok_resp.ok);
        assert_eq!(
            ok_resp.health.as_ref().unwrap().components.get("ledger"),
            Some(&ComponentStatus::Ready)
        );

        // Poison SQLite mutex -> Health returns ok=false without leaking SQLite errors.
        service.ledger().poison_lock_for_test();
        assert!(service.ledger().health_check().is_err());

        let bad_resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .unwrap();
        assert!(!bad_resp.ok);
        let health = bad_resp.health.as_ref().expect("health payload");
        assert!(!health.ready);
        assert_eq!(health.status, ComponentStatus::Unavailable);
        assert_eq!(
            health.components.get("ledger"),
            Some(&ComponentStatus::Unavailable)
        );
        let raw = serde_json::to_string(&bad_resp).unwrap();
        assert!(!raw.contains("SQLite"));
        assert!(!raw.contains("SELECT 1"));

        let _ = tx.send(());
        server.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }
}
