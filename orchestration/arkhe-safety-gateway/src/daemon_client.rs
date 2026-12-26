//! Cliente Unix IPC fail-closed para o daemon canônico `arkhe-safety-daemon`.
//!
//! Garantia de segurança: nunca armazena cache otimista de estado nominal. Toda
//! operação consulta o estado ao vivo do daemon respeitando timeout estrito.

use crate::admin_socket::{read_bounded_ipc_line, BoundedIpcReadError};
use arkhe_kernel::{
    kill_switch_model::EStopState,
    safety_client::{SafetyClientError, SafetyPlaneStatus, SignedSafetyReceipt},
};
use arkhe_safety_daemon::ipc::{SafetyIpcCommand, SafetyIpcResponse};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

pub const DEFAULT_DAEMON_IPC_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct SafetyDaemonClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl SafetyDaemonClient {
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn send_command(
        &self,
        command: &SafetyIpcCommand,
    ) -> Result<SafetyIpcResponse, SafetyClientError> {
        let mut payload =
            serde_json::to_vec(command).map_err(|e| SafetyClientError::Transport(e.to_string()))?;
        payload.push(b'\n');

        let socket_path = self.socket_path.clone();
        let read_timeout = self.timeout;
        let fut = async move {
            let mut stream = UnixStream::connect(&socket_path)
                .await
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .write_all(&payload)
                .await
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .flush()
                .await
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;

            match read_bounded_ipc_line(stream, read_timeout).await {
                Ok(Some(line)) => serde_json::from_str::<SafetyIpcResponse>(line.trim())
                    .map_err(|e| SafetyClientError::InvalidResponse(e.to_string())),
                Ok(None) => Err(SafetyClientError::InvalidResponse("empty_response".into())),
                Err(BoundedIpcReadError::PayloadTooLarge) => Err(
                    SafetyClientError::InvalidResponse("ipc_payload_too_large".into()),
                ),
                Err(BoundedIpcReadError::Timeout) => Err(SafetyClientError::Timeout),
                Err(BoundedIpcReadError::Io(e)) => Err(SafetyClientError::Transport(e.to_string())),
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| SafetyClientError::Timeout)?
    }

    /// Consulta o estado ao vivo do `arkhe-safety-daemon` sem qualquer cache otimista.
    pub async fn query_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        let resp = self.send_command(&SafetyIpcCommand::Status).await?;
        let watchdog_level = serde_json::to_value(resp.watchdog_level)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| "UNKNOWN".to_string());
        Ok(SafetyPlaneStatus {
            ok: resp.ok,
            code: resp.code,
            safety_state: resp.safety_state,
            watchdog_level,
            watchdog_stage: resp.watchdog_stage,
            hardware_estop_active: resp.hardware_estop_active,
            sto_latched: resp.sto_latched,
            quick_stop_latched: resp.quick_stop_latched,
            audit_healthy: resp.audit_healthy,
            onchain_heartbeat_fresh: resp.onchain_heartbeat_fresh,
            audit_events: resp.audit_events,
            external_heartbeat_fresh: resp.external_heartbeat_fresh,
            external_heartbeat_ttl_remaining_secs: resp.external_heartbeat_ttl_remaining_secs,
        })
    }

    /// Executa `pre_dispatch` no daemon canônico e exige recibo assinado quando nominal.
    pub async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let resp = self
            .send_command(&SafetyIpcCommand::PreDispatch {
                intent_digest: intent_digest.to_string(),
                action: action.to_string(),
                principal: principal.to_string(),
                policy_digest: None,
                semantic_payload: None,
            })
            .await?;
        if !resp.ok
            || resp.safety_state != EStopState::Nominal
            || resp.hardware_estop_active
            || resp.sto_latched
            || !resp.external_heartbeat_fresh
        {
            return Err(SafetyClientError::Rejected(resp.error.unwrap_or(resp.code)));
        }
        resp.receipt.ok_or_else(|| {
            SafetyClientError::InvalidResponse("missing_pre_dispatch_receipt".into())
        })
    }

    /// Aciona parada emergencial (`trigger_e_stop`) no `arkhe-safety-daemon`.
    pub async fn trigger_e_stop(
        &self,
        reason: &str,
    ) -> Result<SafetyIpcResponse, SafetyClientError> {
        self.send_command(&SafetyIpcCommand::TriggerEStop {
            reason: reason.to_string(),
        })
        .await
    }

    /// Sincroniza o TTL de heartbeat externo proveniente do supervisor on-chain.
    pub async fn sync_external_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        ttl_secs: u64,
        proof_hash: &str,
    ) -> Result<SafetyIpcResponse, SafetyClientError> {
        self.send_command(&SafetyIpcCommand::SyncExternalHeartbeat {
            juno_height,
            juno_timestamp,
            ttl_secs,
            proof_hash: proof_hash.to_string(),
        })
        .await
    }
}
