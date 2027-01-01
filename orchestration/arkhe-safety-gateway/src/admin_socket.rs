//! Endpoint Unix autenticado via `SO_PEERCRED` (`0o600`) para que
//! `arkhe/lib/kernel_isolation_engine.py` consulte o estado global de E-stop
//! e envie comandos de parada emergencial (`trigger_e_stop`).

use crate::daemon_client::SafetyDaemonClient;
use arkhe_kernel::kill_switch_model::{EStopState, REJECTED_AUTHORITY_VIOLATION};
pub use arkhe_safety_daemon::ipc::MAX_SAFETY_IPC_LINE_BYTES;
use arkhe_safety_transport::{
    HardenedUnixConnection, HardenedUnixListener, HardenedUnixListenerConfig,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Código fail-closed emitido quando uma linha Unix IPC excede [`MAX_SAFETY_IPC_LINE_BYTES`].
pub const FAIL_CLOSED_PAYLOAD_TOO_LARGE: &str = "FAIL_CLOSED_PAYLOAD_TOO_LARGE";

/// Erro tipado para leitura limitada de linhas Unix IPC com timeout estrito.
#[derive(Debug, thiserror::Error)]
pub enum BoundedIpcReadError {
    #[error("ipc_payload_too_large: max={MAX_SAFETY_IPC_LINE_BYTES}")]
    PayloadTooLarge,
    #[error("ipc_read_timeout")]
    Timeout,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Lê uma linha delimitada por `\n` em um stream Unix IPC respeitando limite estrito
/// de [`MAX_SAFETY_IPC_LINE_BYTES`] bytes via [`AsyncReadExt::take`] e `read_timeout`.
///
/// Retorna `Ok(None)` em EOF limpo (`0` bytes lidos), `Ok(Some(line))` quando a linha
/// está dentro da cota, ou `Err(BoundedIpcReadError::PayloadTooLarge)` em modo fail-closed
/// assim que a leitura ultrapassa [`MAX_SAFETY_IPC_LINE_BYTES`].
pub async fn read_bounded_ipc_line<R>(
    reader: R,
    read_timeout: std::time::Duration,
) -> Result<Option<String>, BoundedIpcReadError>
where
    R: AsyncRead + Unpin,
{
    let mut limited = BufReader::new(reader.take(MAX_SAFETY_IPC_LINE_BYTES as u64 + 1));
    let mut line = String::new();
    let read_bytes = match tokio::time::timeout(read_timeout, limited.read_line(&mut line)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(BoundedIpcReadError::Io(e)),
        Err(_) => return Err(BoundedIpcReadError::Timeout),
    };
    if read_bytes == 0 {
        return Ok(None);
    }
    if read_bytes > MAX_SAFETY_IPC_LINE_BYTES {
        return Err(BoundedIpcReadError::PayloadTooLarge);
    }
    Ok(Some(line))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum GatewayAdminCommand {
    Status,
    TriggerEStop { reason: String },
}

/// Analisa um comando administrativo em modo estrito F0.1 (`from_strict_json_slice`),
/// rejeitando chaves duplicadas (literais, escapes Unicode ou colisões NFC), bytes residuais
/// e campos desconhecidos inclusive na variante unitária `status`.
pub fn parse_admin_command(raw: &str) -> Result<GatewayAdminCommand, String> {
    let map: serde_json::Map<String, serde_json::Value> =
        arkhe_core::canonical::from_strict_json_slice(raw.as_bytes()).map_err(|e| e.to_string())?;
    if let Some("status") = map.get("command").and_then(|v| v.as_str()) {
        if let Some(extra_key) = map.keys().find(|k| k.as_str() != "command") {
            return Err(format!(
                "unknown field `{extra_key}`, expected only `command` for `status`"
            ));
        }
    }
    serde_json::from_value::<GatewayAdminCommand>(serde_json::Value::Object(map))
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayAdminResponse {
    pub ok: bool,
    pub code: String,
    pub estop_active: bool,
    pub safety_state: EStopState,
    pub watchdog_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog_stage: Option<String>,
    pub hardware_estop_active: bool,
    pub external_heartbeat_fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_heartbeat_ttl_remaining_secs: Option<u64>,
    pub peer_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct AdminEndpoint {
    daemon: SafetyDaemonClient,
    allowed_uids: Vec<u32>,
}

impl AdminEndpoint {
    pub fn new(daemon: SafetyDaemonClient, allowed_uids: Vec<u32>) -> Self {
        Self {
            daemon,
            allowed_uids,
        }
    }

    pub fn is_authorized_uid(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }

    pub fn allowed_uids(&self) -> &[u32] {
        &self.allowed_uids
    }

    pub async fn handle_command(
        &self,
        peer_uid: u32,
        cmd: GatewayAdminCommand,
    ) -> GatewayAdminResponse {
        if !self.is_authorized_uid(peer_uid) {
            return GatewayAdminResponse {
                ok: false,
                code: REJECTED_AUTHORITY_VIOLATION.to_string(),
                estop_active: true,
                safety_state: EStopState::ActiveStop,
                watchdog_level: "UNKNOWN".to_string(),
                watchdog_stage: None,
                hardware_estop_active: false,
                external_heartbeat_fresh: false,
                external_heartbeat_ttl_remaining_secs: None,
                peer_uid: Some(peer_uid),
                error: Some("unauthorized_peer_uid".to_string()),
            };
        }

        match cmd {
            GatewayAdminCommand::Status => match self.daemon.query_status().await {
                Ok(status) => {
                    let estop_active = !status.is_nominal_for_actuation();
                    GatewayAdminResponse {
                        ok: !estop_active,
                        code: status.code,
                        estop_active,
                        safety_state: status.safety_state,
                        watchdog_level: status.watchdog_level,
                        watchdog_stage: status.watchdog_stage,
                        hardware_estop_active: status.hardware_estop_active,
                        external_heartbeat_fresh: status.external_heartbeat_fresh,
                        external_heartbeat_ttl_remaining_secs: status
                            .external_heartbeat_ttl_remaining_secs,
                        peer_uid: Some(peer_uid),
                        error: None,
                    }
                }
                Err(err) => GatewayAdminResponse {
                    ok: false,
                    code: "FAIL_CLOSED_DAEMON_UNAVAILABLE".to_string(),
                    estop_active: true,
                    safety_state: EStopState::ActiveStop,
                    watchdog_level: "UNAVAILABLE".to_string(),
                    watchdog_stage: None,
                    hardware_estop_active: false,
                    external_heartbeat_fresh: false,
                    external_heartbeat_ttl_remaining_secs: None,
                    peer_uid: Some(peer_uid),
                    error: Some(err.to_string()),
                },
            },
            GatewayAdminCommand::TriggerEStop { reason } => {
                match self.daemon.trigger_e_stop(&reason).await {
                    Ok(resp) => {
                        let watchdog_level = serde_json::to_value(resp.watchdog_level)
                            .ok()
                            .and_then(|v| v.as_str().map(ToString::to_string))
                            .unwrap_or_else(|| "UNKNOWN".to_string());
                        GatewayAdminResponse {
                            ok: resp.ok,
                            code: resp.code,
                            estop_active: resp.safety_state != EStopState::Nominal
                                || resp.hardware_estop_active
                                || resp.sto_latched,
                            safety_state: resp.safety_state,
                            watchdog_level,
                            watchdog_stage: resp.watchdog_stage,
                            hardware_estop_active: resp.hardware_estop_active,
                            external_heartbeat_fresh: resp.external_heartbeat_fresh,
                            external_heartbeat_ttl_remaining_secs: resp
                                .external_heartbeat_ttl_remaining_secs,
                            peer_uid: Some(peer_uid),
                            error: resp.error,
                        }
                    }
                    Err(err) => GatewayAdminResponse {
                        ok: false,
                        code: "FAIL_CLOSED_DAEMON_UNAVAILABLE".to_string(),
                        estop_active: true,
                        safety_state: EStopState::ActiveStop,
                        watchdog_level: "UNAVAILABLE".to_string(),
                        watchdog_stage: None,
                        hardware_estop_active: false,
                        external_heartbeat_fresh: false,
                        external_heartbeat_ttl_remaining_secs: None,
                        peer_uid: Some(peer_uid),
                        error: Some(err.to_string()),
                    },
                }
            }
        }
    }
}

/// Timeout padrão de leitura por conexão no socket admin.
pub const DEFAULT_ADMIN_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Timeout padrão de drenagem de conexões em andamento no encerramento gracioso.
pub const DEFAULT_ADMIN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Abre o socket Unix autenticado e endurecido (`0o600` + `SO_PEERCRED` + semáforo pré-spawn)
/// para clientes Python (`arkhe`).
pub async fn serve_admin_socket(
    socket_path: &Path,
    endpoint: Arc<AdminEndpoint>,
    allowed_peer_uids: Vec<u32>,
    max_concurrent_connections: usize,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    read_timeout: std::time::Duration,
    drain_timeout: std::time::Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let config = HardenedUnixListenerConfig {
        allowed_peer_uids,
        max_concurrent_connections,
        read_timeout,
        ..HardenedUnixListenerConfig::default()
    };
    serve_admin_socket_with_config(socket_path, endpoint, config, shutdown_rx, drain_timeout).await
}

/// Abre o socket Unix administrativo endurecido com configuração explícita de
/// [`HardenedUnixListenerConfig`].
pub async fn serve_admin_socket_with_config(
    socket_path: &Path,
    endpoint: Arc<AdminEndpoint>,
    listener_config: HardenedUnixListenerConfig,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    drain_timeout: std::time::Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let listener = HardenedUnixListener::bind(socket_path, listener_config).map_err(|e| {
        format!(
            "falha ao vincular socket admin endurecido {}: {e}",
            socket_path.display()
        )
    })?;

    let handle = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok(conn) = accepted else {
                        break;
                    };
                    let ep = Arc::clone(&endpoint);
                    tasks.spawn(async move {
                        let _ = handle_admin_peer(conn, &ep).await;
                    });
                }
            }
        }
        drop(listener);
        let _ = tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });

    Ok(handle)
}

async fn handle_admin_peer(
    conn: HardenedUnixConnection,
    endpoint: &AdminEndpoint,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let peer_uid = conn.peer_credentials().uid;
    let read_timeout = conn.read_timeout();

    let (reader_half, mut writer_half, guard) = conn.into_split();
    let (rpc_method, response) = match read_bounded_ipc_line(reader_half, read_timeout).await {
        Ok(Some(line)) => match parse_admin_command(line.trim()) {
            Ok(cmd) => {
                let method = match cmd {
                    GatewayAdminCommand::Status => "admin_status",
                    GatewayAdminCommand::TriggerEStop { .. } => "admin_trigger_estop",
                };
                (method, endpoint.handle_command(peer_uid, cmd).await)
            }
            Err(err) => (
                "admin_invalid",
                GatewayAdminResponse {
                    ok: false,
                    code: "FAIL_CLOSED_INVALID_COMMAND".to_string(),
                    estop_active: true,
                    safety_state: EStopState::ActiveStop,
                    watchdog_level: "UNKNOWN".to_string(),
                    watchdog_stage: None,
                    hardware_estop_active: false,
                    external_heartbeat_fresh: false,
                    external_heartbeat_ttl_remaining_secs: None,
                    peer_uid: Some(peer_uid),
                    error: Some(format!("invalid_admin_command: {err}")),
                },
            ),
        },
        Ok(None) => return Ok(()),
        Err(BoundedIpcReadError::PayloadTooLarge) => (
            "admin_payload_too_large",
            GatewayAdminResponse {
                ok: false,
                code: FAIL_CLOSED_PAYLOAD_TOO_LARGE.to_string(),
                estop_active: true,
                safety_state: EStopState::ActiveStop,
                watchdog_level: "UNKNOWN".to_string(),
                watchdog_stage: None,
                hardware_estop_active: false,
                external_heartbeat_fresh: false,
                external_heartbeat_ttl_remaining_secs: None,
                peer_uid: Some(peer_uid),
                error: Some(format!(
                    "ipc_payload_too_large: max={MAX_SAFETY_IPC_LINE_BYTES}"
                )),
            },
        ),
        Err(BoundedIpcReadError::Io(e)) => {
            let elapsed = started.elapsed();
            arkhe_telemetry::record_rpc_duration("admin_read", "error", elapsed);
            arkhe_observability::record_rpc_request(
                "arkhe-safety-gateway",
                "admin_read",
                "error",
                elapsed,
            );
            return Err(e.to_string());
        }
        Err(BoundedIpcReadError::Timeout) => {
            let elapsed = started.elapsed();
            arkhe_telemetry::record_rpc_duration("admin_read_timeout", "error", elapsed);
            arkhe_observability::record_rpc_request(
                "arkhe-safety-gateway",
                "admin_read_timeout",
                "error",
                elapsed,
            );
            tracing::warn!("timeout de leitura no socket admin do gateway; encerrando peer ocioso");
            return Err("timeout de leitura no socket admin".to_string());
        }
    };

    let mut out = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
    out.push(b'\n');
    let write_res = tokio::time::timeout(read_timeout, async {
        writer_half
            .write_all(&out)
            .await
            .map_err(|e| e.to_string())?;
        writer_half.flush().await.map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "timeout de escrita no socket admin".to_string())?;

    let elapsed = started.elapsed();
    let status = if write_res.is_ok() && response.ok {
        "ok"
    } else {
        "error"
    };
    arkhe_telemetry::record_rpc_duration(rpc_method, status, elapsed);
    arkhe_observability::record_rpc_request("arkhe-safety-gateway", rpc_method, status, elapsed);
    drop(guard);
    write_res
}

/// Helper cliente para enviar comandos ao endpoint Unix autenticado do gateway.
pub async fn send_admin_command(
    socket_path: &Path,
    cmd: &GatewayAdminCommand,
) -> Result<GatewayAdminResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("falha ao conectar ao socket admin do gateway: {e}"))?;
    let mut payload = serde_json::to_vec(cmd).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let line = match read_bounded_ipc_line(stream, DEFAULT_ADMIN_READ_TIMEOUT).await {
        Ok(Some(line)) => line,
        Ok(None) => return Err("gateway admin desconectou antes de responder".into()),
        Err(BoundedIpcReadError::PayloadTooLarge) => {
            return Err(format!(
                "{FAIL_CLOSED_PAYLOAD_TOO_LARGE}: max={MAX_SAFETY_IPC_LINE_BYTES}"
            ));
        }
        Err(BoundedIpcReadError::Timeout) => {
            return Err("timeout de leitura ao aguardar resposta do socket admin".into());
        }
        Err(BoundedIpcReadError::Io(e)) => return Err(e.to_string()),
    };
    arkhe_core::canonical::from_strict_json_slice(line.trim().as_bytes())
        .map_err(|e| format!("resposta JSON inválida: {e}"))
}
