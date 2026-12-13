//! Tipos canônicos JSON para sondas de saúde via socket IPC Unix (`SO_PEERCRED`).

use crate::{ComponentStatus, HealthReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Requisição IPC padrão para consulta de saúde.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum HealthIpcRequest {
    Health,
}

/// Resposta JSON estruturada para consultas `health` via IPC Unix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthIpcResponse {
    pub service: String,
    pub alive: bool,
    pub ready: bool,
    pub status: ComponentStatus,
    pub components: BTreeMap<String, ComponentStatus>,
}

impl HealthIpcResponse {
    /// Constrói a resposta IPC a partir de um [`HealthReport`] avaliado.
    pub fn from_report(report: HealthReport) -> Self {
        Self {
            service: report.service,
            alive: true,
            ready: report.ready,
            status: report.status,
            components: report.components,
        }
    }
}

impl From<HealthReport> for HealthIpcResponse {
    fn from(report: HealthReport) -> Self {
        Self::from_report(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HealthRegistry, SyncHealthCheck};

    #[tokio::test]
    async fn ipc_response_roundtrips_json_with_ready_flag() {
        let registry =
            HealthRegistry::new("daemon-svc").with_check(SyncHealthCheck::new("watchdog", || true));
        let resp = HealthIpcResponse::from_report(registry.readiness().await);
        let raw = serde_json::to_string(&resp).unwrap();
        let decoded: HealthIpcResponse = serde_json::from_str(&raw).unwrap();
        assert!(decoded.alive);
        assert!(decoded.ready);
        assert_eq!(decoded.status, ComponentStatus::Ready);
        assert_eq!(
            decoded.components.get("watchdog"),
            Some(&ComponentStatus::Ready)
        );
    }
}
