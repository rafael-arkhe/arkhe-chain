//! Endpoint Unix autenticado via `SO_PEERCRED` (`0o600`) para que
//! `arkhe/lib/kernel_isolation_engine.py` consulte o estado global de E-stop
//! e envie comandos de parada emergencial (`trigger_e_stop`).

use crate::daemon_client::SafetyDaemonClient;
use arkhe_kernel::kill_switch_model::{EStopState, REJECTED_AUTHORITY_VIOLATION};
use arkhe_lease_distributor::SafetyPlaneEvmClient;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum GatewayAdminCommand {
    Status,
    TriggerEStop {
        reason: String,
    },
    PlaceProposalHold {
        proposal_hash_hex: String,
        reason_code_hex: String,
    },
    ApproveRecoveryAction {
        action_hash_hex: String,
    },
    ReleaseProposalHold {
        proposal_hash_hex: String,
    },
    DisarmCircuitBreaker,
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
    pub tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct AdminEndpoint {
    daemon: SafetyDaemonClient,
    allowed_uids: Vec<u32>,
    onchain: Option<Arc<dyn SafetyPlaneEvmClient>>,
}

impl AdminEndpoint {
    pub fn new(daemon: SafetyDaemonClient, allowed_uids: Vec<u32>) -> Self {
        Self {
            daemon,
            allowed_uids,
            onchain: None,
        }
    }

    #[must_use]
    pub fn with_safety_plane(mut self, onchain: Arc<dyn SafetyPlaneEvmClient>) -> Self {
        self.onchain = Some(onchain);
        self
    }

    pub fn is_authorized_uid(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }

    fn parse_bytes32_hex(field: &str, raw: &str) -> Result<[u8; 32], String> {
        let trimmed = raw.strip_prefix("0x").unwrap_or(raw);
        let decoded = hex::decode(trimmed)
            .map_err(|e| format!("campo {field} não é hexadecimal válido: {e}"))?;
        decoded
            .try_into()
            .map_err(|_| format!("campo {field} deve conter exatamente 32 bytes"))
    }

    fn l7_response(
        peer_uid: u32,
        ok: bool,
        code: &str,
        tx_hash: Option<String>,
        error: Option<String>,
    ) -> GatewayAdminResponse {
        GatewayAdminResponse {
            ok,
            code: code.to_string(),
            estop_active: !ok,
            safety_state: if ok {
                EStopState::Nominal
            } else {
                EStopState::ActiveStop
            },
            watchdog_level: "L7_SAFETY_PLANE".to_string(),
            watchdog_stage: None,
            hardware_estop_active: false,
            external_heartbeat_fresh: ok,
            external_heartbeat_ttl_remaining_secs: None,
            peer_uid: Some(peer_uid),
            tx_hash,
            error,
        }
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
                tx_hash: None,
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
                        tx_hash: None,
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
                    tx_hash: None,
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
                            tx_hash: None,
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
                        tx_hash: None,
                        error: Some(err.to_string()),
                    },
                }
            }
            GatewayAdminCommand::PlaceProposalHold {
                proposal_hash_hex,
                reason_code_hex,
            } => {
                let Some(onchain) = &self.onchain else {
                    return Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_UNCONFIGURED",
                        None,
                        Some("cliente SafetyPlaneEvmClient não configurado no gateway".into()),
                    );
                };
                let proposal_hash =
                    match Self::parse_bytes32_hex("proposal_hash_hex", &proposal_hash_hex) {
                        Ok(v) => v,
                        Err(e) => {
                            return Self::l7_response(
                                peer_uid,
                                false,
                                "FAIL_CLOSED_INVALID_ARGUMENT",
                                None,
                                Some(e),
                            );
                        }
                    };
                let reason_code = match Self::parse_bytes32_hex("reason_code_hex", &reason_code_hex)
                {
                    Ok(v) => v,
                    Err(e) => {
                        return Self::l7_response(
                            peer_uid,
                            false,
                            "FAIL_CLOSED_INVALID_ARGUMENT",
                            None,
                            Some(e),
                        );
                    }
                };
                match onchain
                    .place_proposal_hold(proposal_hash, reason_code)
                    .await
                {
                    Ok(tx) => Self::l7_response(
                        peer_uid,
                        true,
                        "OK_PROPOSAL_HOLD_PLACED",
                        Some(tx),
                        None,
                    ),
                    Err(err) => Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_TX_FAILED",
                        None,
                        Some(err.to_string()),
                    ),
                }
            }
            GatewayAdminCommand::ApproveRecoveryAction { action_hash_hex } => {
                let Some(onchain) = &self.onchain else {
                    return Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_UNCONFIGURED",
                        None,
                        Some("cliente SafetyPlaneEvmClient não configurado no gateway".into()),
                    );
                };
                let action_hash = match Self::parse_bytes32_hex("action_hash_hex", &action_hash_hex)
                {
                    Ok(v) => v,
                    Err(e) => {
                        return Self::l7_response(
                            peer_uid,
                            false,
                            "FAIL_CLOSED_INVALID_ARGUMENT",
                            None,
                            Some(e),
                        );
                    }
                };
                match onchain.approve_recovery_action(action_hash).await {
                    Ok(tx) => Self::l7_response(
                        peer_uid,
                        true,
                        "OK_RECOVERY_ACTION_APPROVED",
                        Some(tx),
                        None,
                    ),
                    Err(err) => Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_TX_FAILED",
                        None,
                        Some(err.to_string()),
                    ),
                }
            }
            GatewayAdminCommand::ReleaseProposalHold { proposal_hash_hex } => {
                let Some(onchain) = &self.onchain else {
                    return Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_UNCONFIGURED",
                        None,
                        Some("cliente SafetyPlaneEvmClient não configurado no gateway".into()),
                    );
                };
                let proposal_hash =
                    match Self::parse_bytes32_hex("proposal_hash_hex", &proposal_hash_hex) {
                        Ok(v) => v,
                        Err(e) => {
                            return Self::l7_response(
                                peer_uid,
                                false,
                                "FAIL_CLOSED_INVALID_ARGUMENT",
                                None,
                                Some(e),
                            );
                        }
                    };
                match onchain.release_proposal_hold(proposal_hash).await {
                    Ok(tx) => Self::l7_response(
                        peer_uid,
                        true,
                        "OK_PROPOSAL_HOLD_RELEASED",
                        Some(tx),
                        None,
                    ),
                    Err(err) => Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_TX_FAILED",
                        None,
                        Some(err.to_string()),
                    ),
                }
            }
            GatewayAdminCommand::DisarmCircuitBreaker => {
                let Some(onchain) = &self.onchain else {
                    return Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_UNCONFIGURED",
                        None,
                        Some("cliente SafetyPlaneEvmClient não configurado no gateway".into()),
                    );
                };
                match onchain.disarm_circuit_breaker().await {
                    Ok(tx) => Self::l7_response(
                        peer_uid,
                        true,
                        "OK_CIRCUIT_BREAKER_DISARMED",
                        Some(tx),
                        None,
                    ),
                    Err(err) => Self::l7_response(
                        peer_uid,
                        false,
                        "FAIL_CLOSED_SAFETY_PLANE_TX_FAILED",
                        None,
                        Some(err.to_string()),
                    ),
                }
            }
        }
    }
}

/// Timeout padrão de leitura por conexão no socket admin.
pub const DEFAULT_ADMIN_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Timeout padrão de drenagem de conexões em andamento no encerramento gracioso.
pub const DEFAULT_ADMIN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Abre o socket Unix autenticado (`0o600` + `SO_PEERCRED`) para clientes Python (`arkhe`).
pub async fn serve_admin_socket(
    socket_path: &Path,
    endpoint: Arc<AdminEndpoint>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    read_timeout: std::time::Duration,
    drain_timeout: std::time::Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("falha ao criar diretório do socket admin: {e}"))?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path).map_err(|e| {
        format!(
            "falha ao vincular socket admin {}: {e}",
            socket_path.display()
        )
    })?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("falha ao restringir permissões do socket admin: {e}"))?;

    let sock_cleanup = socket_path.to_path_buf();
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
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let ep = Arc::clone(&endpoint);
                    tasks.spawn(async move {
                        let _ = handle_admin_peer(stream, &ep, read_timeout).await;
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
        let _ = std::fs::remove_file(&sock_cleanup);
    });

    Ok(handle)
}

async fn handle_admin_peer(
    mut stream: UnixStream,
    endpoint: &AdminEndpoint,
    read_timeout: std::time::Duration,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("falha ao ler SO_PEERCRED: {e}"))?;
    let peer_uid = cred.uid();

    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half);
    let mut line = String::new();
    let read_bytes = match tokio::time::timeout(read_timeout, reader.read_line(&mut line)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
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
        Err(_) => {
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
    if read_bytes == 0 {
        return Ok(());
    }

    let (rpc_method, response) = match serde_json::from_str::<GatewayAdminCommand>(line.trim()) {
        Ok(cmd) => {
            let method = match cmd {
                GatewayAdminCommand::Status => "admin_status",
                GatewayAdminCommand::TriggerEStop { .. } => "admin_trigger_estop",
                GatewayAdminCommand::PlaceProposalHold { .. } => "admin_place_proposal_hold",
                GatewayAdminCommand::ApproveRecoveryAction { .. } => {
                    "admin_approve_recovery_action"
                }
                GatewayAdminCommand::ReleaseProposalHold { .. } => "admin_release_proposal_hold",
                GatewayAdminCommand::DisarmCircuitBreaker => "admin_disarm_circuit_breaker",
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
                tx_hash: None,
                error: Some(format!("invalid_admin_command: {err}")),
            },
        ),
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

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    if read == 0 {
        return Err("gateway admin desconectou antes de responder".into());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("resposta JSON inválida: {e}"))
}
