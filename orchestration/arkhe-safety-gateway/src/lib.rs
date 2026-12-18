//! Gateway federado de E-stop (`arkhe-safety-gateway`).
//!
//! Unifica o bloqueio de segurança entre `arkhe-safety-daemon`, `arkhe-jules`
//! (traduzindo o framing de 4 bytes para `SafetyPlaneSidecar`), `SafetyPlane.sol`
//! via relayer de `xclock-heartbeat-supervisor` e o runtime Python `arkhe`.

pub mod admin_socket;
pub mod daemon_client;
pub mod jules_bridge;
pub mod jules_wire;
pub mod relayer;

use arkhe_health::{
    heartbeat::{DaemonReadinessCheck, DaemonReadinessHandle},
    AsyncHealthCheck, ComponentStatus, HealthRegistry,
};
use daemon_client::SafetyDaemonClient;
use std::sync::Arc;

/// Constrói o registro de prontidão do `arkhe-safety-gateway` combinando o
/// [`DaemonReadinessHandle`] dos sockets IPC com uma sonda assíncrona ao
/// `arkhe-safety-daemon` (`SafetyDaemonClient::query_status`).
pub fn build_readiness_registry(
    readiness: Arc<DaemonReadinessHandle>,
    daemon: SafetyDaemonClient,
) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-safety-gateway")
            .with_check(DaemonReadinessCheck::new("gateway_sockets", readiness))
            .with_check(AsyncHealthCheck::new("safety_daemon", move || {
                let daemon = daemon.clone();
                async move {
                    match daemon.query_status().await {
                        Ok(status) if status.ok => ComponentStatus::Ready,
                        _ => ComponentStatus::Unavailable,
                    }
                }
            })),
    )
}
