//! Ponte Unix com framing de 4 bytes para `arkhe-jules-daemon` -> `arkhe-safety-daemon`
//! -> `arkhe-jules-safety-sidecar`.
//!
//! Antes de encaminhar qualquer `SidecarEvalRequest` ao `SafetyPlaneSidecar`, o gateway
//! consulta ao vivo o estado nominal e executa `pre_dispatch` em `arkhe-safety-daemon`
//! (sem cache otimista). Em caso de E-stop, TTL expirado, falha de comunicação com o
//! daemon canônico ou queda abrupta do `SafetyPlaneSidecar`, devolve um
//! `SafetyRejectionReceipt` assinado em Ed25519.

use crate::daemon_client::SafetyDaemonClient;
use crate::jules_wire::{
    read_frame, sign_rejection_receipt, write_frame, ContentHash, SidecarEvalRequest,
    SidecarEvalResponse, MAX_IPC_FRAME_BYTES,
};
use arkhe_safety_transport::{HardenedUnixListener, HardenedUnixListenerConfig};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixStream;

pub const DEFAULT_SIDECAR_FORWARD_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_BRIDGE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

pub struct JulesBridge {
    daemon: SafetyDaemonClient,
    sidecar_socket: PathBuf,
    sidecar_timeout: Duration,
    signing_key: SigningKey,
    signer_key_id: String,
    model_weights_hash: ContentHash,
}

impl JulesBridge {
    pub fn new(
        daemon: SafetyDaemonClient,
        sidecar_socket: impl Into<PathBuf>,
        sidecar_timeout: Duration,
        signing_key: SigningKey,
        signer_key_id: impl Into<String>,
        model_weights_hash: ContentHash,
    ) -> Self {
        Self {
            daemon,
            sidecar_socket: sidecar_socket.into(),
            sidecar_timeout,
            signing_key,
            signer_key_id: signer_key_id.into(),
            model_weights_hash,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn signer_key_id(&self) -> &str {
        &self.signer_key_id
    }

    fn signed_rejection(
        &self,
        req: &SidecarEvalRequest,
        reason: impl Into<String>,
    ) -> SidecarEvalResponse {
        SidecarEvalResponse::Rejected(sign_rejection_receipt(
            &self.signing_key,
            &self.signer_key_id,
            self.model_weights_hash,
            req,
            reason,
            10_000,
        ))
    }

    /// Avalia uma requisição `SidecarEvalRequest` exigindo aprovação do daemon canônico
    /// `arkhe-safety-daemon` (ao vivo, sem cache otimista) E do `SafetyPlaneSidecar`.
    pub async fn evaluate_request(&self, req: &SidecarEvalRequest) -> SidecarEvalResponse {
        // 1. Validar estado nominal ao vivo em `arkhe-safety-daemon`.
        match self.daemon.query_status().await {
            Ok(status) if status.is_nominal_for_actuation() => {}
            Ok(status) => {
                return self.signed_rejection(
                    req,
                    format!(
                        "federated_estop_veto:state={:?},watchdog={},stage={:?},hw_estop={},sto={},heartbeat_fresh={}",
                        status.safety_state,
                        status.watchdog_level,
                        status.watchdog_stage,
                        status.hardware_estop_active,
                        status.sto_latched,
                        status.external_heartbeat_fresh
                    ),
                );
            }
            Err(err) => {
                return self
                    .signed_rejection(req, format!("safety_daemon_unreachable_fail_closed:{err}"));
            }
        }

        // 2. Registrar pre_dispatch no daemon canônico e validar recibo.
        let intent_digest = req.intent.operation_id().to_hex();
        if let Err(err) = self
            .daemon
            .pre_dispatch(
                &intent_digest,
                req.intent.action_label(),
                &req.intent.requested_by.0,
            )
            .await
        {
            return self
                .signed_rejection(req, format!("safety_daemon_pre_dispatch_rejected:{err}"));
        }

        // 3. Encaminhar para o SafetyPlaneSidecar preservando o framing de 4 bytes.
        match self.forward_to_sidecar(req).await {
            Ok(resp) => resp,
            Err(err) => self.signed_rejection(req, format!("safety_sidecar_unavailable:{err}")),
        }
    }

    async fn forward_to_sidecar(
        &self,
        req: &SidecarEvalRequest,
    ) -> Result<SidecarEvalResponse, String> {
        let mut stream = tokio::time::timeout(
            self.sidecar_timeout,
            UnixStream::connect(&self.sidecar_socket),
        )
        .await
        .map_err(|_| "sidecar_connect_timeout".to_string())?
        .map_err(|e| format!("sidecar_connect_failed:{e}"))?;

        let encoded = serde_json::to_vec(req).map_err(|e| format!("sidecar_encode_failed:{e}"))?;
        write_frame(
            &mut stream,
            &encoded,
            MAX_IPC_FRAME_BYTES,
            self.sidecar_timeout,
        )
        .await
        .map_err(|e| format!("sidecar_write_failed:{e}"))?;

        let raw_resp = read_frame(&mut stream, MAX_IPC_FRAME_BYTES, self.sidecar_timeout)
            .await
            .map_err(|e| format!("sidecar_read_failed:{e}"))?;

        arkhe_core::canonical::from_strict_json_slice::<SidecarEvalResponse>(&raw_resp)
            .map_err(|e| format!("sidecar_invalid_json:{e}"))
    }
}

/// Timeout padrão de drenagem de conexões em andamento no encerramento gracioso.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Abre o socket Unix endurecido (`0o600`, `SO_PEERCRED` obrigatório e semáforo pré-spawn)
/// do gateway federado para `arkhe-jules-daemon`.
pub async fn serve_jules_bridge(
    socket_path: &Path,
    bridge: Arc<JulesBridge>,
    allowed_peer_uids: Vec<u32>,
    max_concurrent_connections: usize,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let io_timeout = bridge.sidecar_timeout.max(Duration::from_millis(500));
    let config = HardenedUnixListenerConfig {
        allowed_peer_uids,
        max_concurrent_connections,
        read_timeout: io_timeout,
        ..HardenedUnixListenerConfig::default()
    };
    serve_jules_bridge_with_config(socket_path, bridge, config, shutdown_rx, drain_timeout).await
}

/// Abre o socket Unix endurecido do gateway federado com configuração explícita de
/// [`HardenedUnixListenerConfig`].
pub async fn serve_jules_bridge_with_config(
    socket_path: &Path,
    bridge: Arc<JulesBridge>,
    listener_config: HardenedUnixListenerConfig,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let listener = HardenedUnixListener::bind(socket_path, listener_config).map_err(|e| {
        format!(
            "falha ao vincular socket Unix endurecido do gateway {}: {e}",
            socket_path.display()
        )
    })?;

    let io_timeout = bridge.sidecar_timeout.max(Duration::from_millis(500));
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
                    let bridge = Arc::clone(&bridge);
                    tasks.spawn(async move {
                        let started = std::time::Instant::now();
                        let (mut reader, mut writer, guard) = conn.into_split();
                        let read_timeout = guard.read_timeout();
                        let Ok(raw_req) = read_frame(&mut reader, MAX_IPC_FRAME_BYTES, read_timeout).await
                        else {
                            let elapsed = started.elapsed();
                            arkhe_telemetry::record_rpc_duration("jules_evaluate", "error", elapsed);
                            arkhe_observability::record_rpc_request(
                                "arkhe-safety-gateway",
                                "jules_evaluate",
                                "error",
                                elapsed,
                            );
                            return;
                        };
                        let Ok(req) =
                            arkhe_core::canonical::from_strict_json_slice::<SidecarEvalRequest>(
                                &raw_req,
                            )
                        else {
                            let elapsed = started.elapsed();
                            arkhe_telemetry::record_rpc_duration("jules_evaluate", "error", elapsed);
                            arkhe_observability::record_rpc_request(
                                "arkhe-safety-gateway",
                                "jules_evaluate",
                                "error",
                                elapsed,
                            );
                            return;
                        };
                        let resp = bridge.evaluate_request(&req).await;
                        let status = if matches!(resp, SidecarEvalResponse::Cleared(_)) {
                            "ok"
                        } else {
                            "error"
                        };
                        if let Ok(encoded) = serde_json::to_vec(&resp) {
                            let _ =
                                write_frame(&mut writer, &encoded, MAX_IPC_FRAME_BYTES, io_timeout).await;
                        }
                        let elapsed = started.elapsed();
                        arkhe_telemetry::record_rpc_duration("jules_evaluate", status, elapsed);
                        arkhe_observability::record_rpc_request(
                            "arkhe-safety-gateway",
                            "jules_evaluate",
                            status,
                            elapsed,
                        );
                        drop(guard);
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
