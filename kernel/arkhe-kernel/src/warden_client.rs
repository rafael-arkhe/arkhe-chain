//! Cliente IPC Unix fail-closed para o daemon `arkhe-warden` (`W1–W4`) em `arkhe-kernel`.
//!
//! Expõe [`UnixSocketWardenClient`], o trait [`WardenClient`] e o adaptador
//! [`WardenCapabilityChecker`] que implementa [`crate::CapabilityChecker`] consultando `W1`
//! (`check_grant`) via socket Unix autenticado por `SO_PEERCRED`.

use crate::{CapabilityChecker, DenyReason, GateDecision};
pub use arkhe_warden::{
    canonical_grant_id, CheckGrantRequest, GrantCheckDecision, GrantDenyReason, RevokedGrantRecord,
    UnixSocketWardenClient, WardenClient, WardenError, WardenHaltState, DEFAULT_WARDEN_IPC_TIMEOUT,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Variável de ambiente que define o caminho do socket Unix do `arkhe-warden`.
pub const WARDEN_SOCKET_ENV: &str = "ARKHE_WARDEN_SOCKET";

/// Variável de ambiente opcional para configurar o timeout (em ms) das chamadas IPC ao Warden.
pub const WARDEN_TIMEOUT_MS_ENV: &str = "ARKHE_WARDEN_TIMEOUT_MS";

/// Timeout padrão (500 ms) para verificação fail-closed de concessão no Warden via IPC.
pub const DEFAULT_WARDEN_IPC_TIMEOUT_MS: u64 = 500;

/// Adaptador [`CapabilityChecker`] que consulta `W1` (`check_grant`) no daemon `arkhe-warden`.
///
/// Qualquer ausência de configuração, recusa (`GrantRevoked` ou `WardenHalted`), erro de transporte,
/// timeout ou resposta malformada resulta em `GateDecision::Deny` (fail-closed).
#[derive(Clone)]
pub struct WardenCapabilityChecker {
    client: Option<Arc<dyn WardenClient>>,
}

impl WardenCapabilityChecker {
    /// Cria um verificador conectado a `socket_path` com timeout explícito.
    pub fn new(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            client: Some(Arc::new(UnixSocketWardenClient::new(socket_path, timeout))),
        }
    }

    /// Cria um verificador a partir de uma implementação de [`WardenClient`].
    pub fn from_client(client: Arc<dyn WardenClient>) -> Self {
        Self {
            client: Some(client),
        }
    }

    /// Constrói um verificador sem socket configurado que falha fechado (`Deny`).
    pub fn unconfigured() -> Self {
        Self { client: None }
    }

    /// Constrói o verificador a partir de `ARKHE_WARDEN_SOCKET` e `ARKHE_WARDEN_TIMEOUT_MS`.
    /// Se `ARKHE_WARDEN_SOCKET` não estiver definido, falha fechado (`unconfigured`).
    pub fn from_env() -> Self {
        let timeout_ms = std::env::var(WARDEN_TIMEOUT_MS_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(DEFAULT_WARDEN_IPC_TIMEOUT_MS);
        let socket_path = std::env::var(WARDEN_SOCKET_ENV)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        match socket_path {
            Some(path) => Self::new(path, Duration::from_millis(timeout_ms)),
            None => Self::unconfigured(),
        }
    }

    pub fn client(&self) -> Option<&Arc<dyn WardenClient>> {
        self.client.as_ref()
    }
}

#[async_trait::async_trait]
impl CapabilityChecker for WardenCapabilityChecker {
    async fn check_capability(
        &self,
        principal: &str,
        action: &str,
        scope: &str,
        now: u64,
    ) -> GateDecision {
        let Some(client) = &self.client else {
            return GateDecision::Deny {
                reason: DenyReason::NoCapability,
            };
        };
        let req = CheckGrantRequest {
            grant_id: canonical_grant_id(principal, action, scope),
            principal: principal.to_owned(),
            action: action.to_owned(),
            scope: scope.to_owned(),
            now_unix: i64::try_from(now).unwrap_or(i64::MAX),
        };
        match client.check_grant(&req).await {
            Ok(GrantCheckDecision::Allow { .. }) => GateDecision::Allow {
                action: action.to_owned(),
            },
            Ok(GrantCheckDecision::Deny { .. }) | Err(_) => GateDecision::Deny {
                reason: DenyReason::NoCapability,
            },
        }
    }
}
