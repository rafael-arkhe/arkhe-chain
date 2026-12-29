//! Contratos IPC canônicos, políticas `SO_PEERCRED` e traits das operações `W1–W4` do `arkhe-warden`.
//!
//! Princípios estruturais (sem estado mutável reversível):
//! - **W1 (`CheckGrant`)**: verificação fail-closed de concessão (`grant_id`, `principal`, `action`, `scope`, `now_unix`).
//! - **W2 (`RevokeGrant`)**: revogação irreversível append-only gravada em `revoked_grants` (sem operação `unrevoke`).
//! - **W3 (`EngageHalt`)**: parada global (latch fail-closed) com incremento monotônico de época.
//! - **W4 (`Reset`)**: reset supervisionado restrito a UIDs de operador (`SO_PEERCRED`), limpando o latch de halt
//!   enquanto preserva integralmente a tabela `revoked_grants`.

use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

/// Teto máximo de bytes aceitos em uma única linha JSON do IPC Unix do Warden.
pub const MAX_WARDEN_IPC_LINE_BYTES: usize = 16_384;

/// Timeout padrão para leitura e escrita IPC no socket Unix do Warden.
pub const DEFAULT_WARDEN_IPC_TIMEOUT: Duration = Duration::from_secs(5);

pub const CODE_OK: &str = "OK";
pub const CODE_GRANT_REVOKED: &str = "GRANT_REVOKED";
pub const CODE_WARDEN_HALTED: &str = "WARDEN_HALTED";
pub const CODE_UNAUTHORIZED_PEER_UID: &str = "UNAUTHORIZED_PEER_UID";
pub const CODE_UNAUTHORIZED_PEER_PID: &str = "UNAUTHORIZED_PEER_PID";
pub const CODE_OPERATOR_REQUIRED: &str = "OPERATOR_REQUIRED";
pub const CODE_PEER_CRED_UNAVAILABLE: &str = "PEER_CRED_UNAVAILABLE";
pub const CODE_INVALID_REQUEST: &str = "INVALID_REQUEST";
pub const CODE_STORE_UNAVAILABLE: &str = "STORE_UNAVAILABLE";

/// Erros fail-closed da fronteira do `arkhe-warden`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WardenError {
    #[error(
        "política de UIDs SO_PEERCRED vazia: ao menos um UID de cliente ou operador é obrigatório"
    )]
    EmptyAllowedUids,
    #[error("política de PIDs SO_PEERCRED inválida: lista não pode conter PID <= 0")]
    InvalidAllowedPids,
    #[error("UID de peer não autorizado via SO_PEERCRED: {uid}")]
    UnauthorizedPeerUid { uid: u32 },
    #[error("PID de peer ausente ou não autorizado via SO_PEERCRED: {pid:?}")]
    UnauthorizedPeerPid { pid: Option<i32> },
    #[error("operação W4 (reset) restrita a UID de operador autorizado via SO_PEERCRED: {uid}")]
    OperatorRoleRequired { uid: u32 },
    #[error("identificador de concessão (grant_id) obrigatório e não vazio")]
    InvalidGrantId,
    #[error("campo obrigatório ausente ou vazio: {field}")]
    EmptyField { field: &'static str },
    #[error("isolamento de processo violado: {0}")]
    ProcessIsolation(String),
    #[error("falha no store SQLite WAL append-only do Warden: {0}")]
    Store(String),
    #[error("falha de transporte IPC do Warden: {0}")]
    Transport(String),
    #[error("tempo limite excedido na comunicação IPC com o Warden")]
    Timeout,
    #[error("falha de protocolo IPC do Warden: {0}")]
    Protocol(String),
}

/// Credenciais autenticadas pelo kernel via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenPeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

impl WardenPeerCredentials {
    /// Deriva o principal auditável exclusivamente das credenciais do kernel (`SO_PEERCRED`),
    /// nunca de campos JSON enviados pelo cliente.
    pub fn principal_label(&self) -> String {
        match self.pid {
            Some(pid) => format!("os-uid:{}:pid:{pid}", self.uid),
            None => format!("os-uid:{}", self.uid),
        }
    }
}

/// Papel de acesso derivado estritamente do UID autenticado via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WardenPeerRole {
    /// Cliente operacional autorizado (ex.: `arkhe-broker-daemon` ou `arkhe-kernel`):
    /// pode executar `W1` (`check_grant`), `W2` (`revoke_grant`), `W3` (`engage_halt`), `status` e `health`,
    /// mas NUNCA `W4` (`reset`).
    Client,
    /// Operador supervisionado autorizado: pode executar todas as operações `W1–W4`, incluindo `W4` (`reset`).
    Operator,
}

/// Política fail-closed de autorização via `SO_PEERCRED` (UID + PID positivo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WardenPeerPolicy {
    client_uids: Vec<u32>,
    operator_uids: Vec<u32>,
    allowed_pids: Option<Vec<i32>>,
}

impl WardenPeerPolicy {
    /// Cria uma política explícita de UIDs, falhando fechado se ambas as listas estiverem vazias
    /// ou se `allowed_pids` contiver lista vazia ou `PID <= 0`.
    pub fn new(
        client_uids: Vec<u32>,
        operator_uids: Vec<u32>,
        allowed_pids: Option<Vec<i32>>,
    ) -> Result<Self, WardenError> {
        if client_uids.is_empty() && operator_uids.is_empty() {
            return Err(WardenError::EmptyAllowedUids);
        }
        if let Some(ref pids) = allowed_pids {
            if pids.is_empty() || pids.iter().any(|&p| p <= 0) {
                return Err(WardenError::InvalidAllowedPids);
            }
        }
        Ok(Self {
            client_uids,
            operator_uids,
            allowed_pids,
        })
    }

    pub fn client_uids(&self) -> &[u32] {
        &self.client_uids
    }

    pub fn operator_uids(&self) -> &[u32] {
        &self.operator_uids
    }

    pub fn allowed_pids(&self) -> Option<&[i32]> {
        self.allowed_pids.as_deref()
    }

    /// Classifica o peer autenticado pelo kernel via `SO_PEERCRED`.
    /// Se o UID constar em `operator_uids`, recebe papel `Operator`; caso contrário, se constar em
    /// `client_uids`, recebe papel `Client`. Qualquer outro UID ou `PID <= 0` falha fechado.
    pub fn authorize(&self, creds: WardenPeerCredentials) -> Result<WardenPeerRole, WardenError> {
        let role = if self.operator_uids.contains(&creds.uid) {
            WardenPeerRole::Operator
        } else if self.client_uids.contains(&creds.uid) {
            WardenPeerRole::Client
        } else {
            return Err(WardenError::UnauthorizedPeerUid { uid: creds.uid });
        };

        let Some(pid) = creds.pid.filter(|&p| p > 0) else {
            return Err(WardenError::UnauthorizedPeerPid { pid: creds.pid });
        };
        if let Some(ref allowed) = self.allowed_pids {
            if !allowed.contains(&pid) {
                return Err(WardenError::UnauthorizedPeerPid { pid: Some(pid) });
            }
        }
        Ok(role)
    }
}

/// Deriva o identificador canônico e determinístico de concessão (`grant_id`) a partir de
/// `(principal, action, scope)`, compartilhado entre `arkhe-warden`, `arkhe-kernel` e `arkhe-broker-daemon`.
pub fn canonical_grant_id(principal: &str, action: &str, scope: &str) -> String {
    format!("{principal}:{action}:{scope}")
}

/// Parâmetros de entrada da operação `W1` (`CheckGrant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckGrantRequest {
    pub grant_id: String,
    pub principal: String,
    pub action: String,
    pub scope: String,
    pub now_unix: i64,
}

impl CheckGrantRequest {
    pub fn validate(&self) -> Result<(), WardenError> {
        if self.grant_id.trim().is_empty() {
            return Err(WardenError::InvalidGrantId);
        }
        if self.principal.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "principal" });
        }
        if self.action.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "action" });
        }
        if self.scope.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "scope" });
        }
        Ok(())
    }
}

/// Motivo determinístico de negação em `W1` (`CheckGrant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantDenyReason {
    /// A concessão consta na tabela append-only `revoked_grants` (irreversível mesmo após `reset`).
    GrantRevoked,
    /// O Warden está em estado de parada global (`halted`).
    WardenHalted,
}

/// Decisão fail-closed da operação `W1` (`CheckGrant`).
#[must_use = "decisões fail-closed do arkhe-warden não devem ser descartadas"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantCheckDecision {
    Allow {
        epoch: u64,
        checked_at_unix: i64,
    },
    Deny {
        reason: GrantDenyReason,
        detail: String,
        epoch: u64,
        revoked_at_unix: Option<i64>,
    },
}

impl GrantCheckDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Registro imutável persistido na tabela append-only `revoked_grants` pela operação `W2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedGrantRecord {
    pub grant_id: String,
    pub principal: String,
    pub reason: String,
    pub revoked_by: String,
    pub revoked_at_unix: i64,
    pub epoch: u64,
}

/// Estado persistido do latch de parada global (`W3` / `W4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenHaltState {
    pub halted: bool,
    pub epoch: u64,
    pub reason: String,
    pub updated_by: String,
    pub updated_at_unix: i64,
    pub revoked_grants_count: u64,
}

/// Comandos IPC NDJSON servidos pelo `arkhe-warden`.
///
/// Rejeita campos desconhecidos (`deny_unknown_fields`) e NÃO expõe nenhum comando
/// reversível para remover entradas de `revoked_grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum WardenCommand {
    /// `W1`: verifica se uma concessão está permitida (fail-closed em halt ou revogação).
    CheckGrant(CheckGrantRequest),
    /// `W2`: revoga irreversivelmente uma concessão na tabela append-only `revoked_grants`.
    RevokeGrant {
        grant_id: String,
        principal: String,
        reason: String,
    },
    /// `W3`: aciona a parada global (halt) do Warden.
    EngageHalt { reason: String },
    /// `W4`: reset supervisionado (restrito a `Operator` via `SO_PEERCRED`); limpa o latch de halt
    /// preservando integralmente `revoked_grants`.
    Reset { reason: String },
    /// Consulta somente-leitura do estado atual do Warden.
    Status {},
    /// Sonda de prontidão do daemon e acessibilidade do store SQLite WAL.
    Health {},
}

/// Resposta IPC NDJSON canônica do `arkhe-warden`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenResponse {
    pub ok: bool,
    pub code: String,
    pub peer_uid: Option<u32>,
    pub peer_pid: Option<i32>,
    pub decision: Option<GrantCheckDecision>,
    pub revocation: Option<RevokedGrantRecord>,
    pub state: Option<WardenHaltState>,
    pub error: Option<String>,
}

/// Serializa uma mensagem IPC do Warden em linha JSON terminada por `'\n'`.
pub fn encode_warden_line<T: Serialize>(value: &T) -> Result<Vec<u8>, WardenError> {
    let encoded = encode_json_line(value).map_err(|e| WardenError::Protocol(e.to_string()))?;
    if encoded.len() > MAX_WARDEN_IPC_LINE_BYTES {
        return Err(WardenError::Protocol(format!(
            "frame IPC excede limite de {MAX_WARDEN_IPC_LINE_BYTES} bytes ({} bytes)",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Desserializa uma linha JSON do IPC do Warden rejeitando chaves duplicadas e campos desconhecidos.
pub fn decode_warden_line<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, WardenError> {
    if line.len() > MAX_WARDEN_IPC_LINE_BYTES {
        return Err(WardenError::Protocol(format!(
            "frame IPC excede limite de {MAX_WARDEN_IPC_LINE_BYTES} bytes ({} bytes)",
            line.len()
        )));
    }
    decode_json_line(line).map_err(|e| WardenError::Protocol(e.to_string()))
}

/// Trait de serviço do servidor Warden (`W1–W4`) sem operações mutáveis reversíveis sobre `revoked_grants`.
#[async_trait]
pub trait WardenService: Send + Sync {
    /// `W1`: consulta fail-closed de concessão.
    async fn check_grant(
        &self,
        peer: WardenPeerCredentials,
        request: CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError>;

    /// `W2`: revogação irreversível append-only.
    async fn revoke_grant(
        &self,
        peer: WardenPeerCredentials,
        grant_id: String,
        principal: String,
        reason: String,
    ) -> Result<RevokedGrantRecord, WardenError>;

    /// `W3`: acionamento de parada global (halt).
    async fn engage_halt(
        &self,
        peer: WardenPeerCredentials,
        reason: String,
    ) -> Result<WardenHaltState, WardenError>;

    /// `W4`: reset supervisionado (restrito a `Operator`), preservando `revoked_grants`.
    async fn reset(
        &self,
        peer: WardenPeerCredentials,
        reason: String,
    ) -> Result<WardenHaltState, WardenError>;

    /// Consulta somente-leitura do estado atual.
    async fn status(&self, peer: WardenPeerCredentials) -> Result<WardenHaltState, WardenError>;

    /// Sonda de prontidão do store SQLite WAL.
    async fn health(&self, peer: WardenPeerCredentials) -> Result<WardenHaltState, WardenError>;
}

/// Trait de cliente IPC consumido por `arkhe-kernel` e `arkhe-broker-daemon`.
#[async_trait]
pub trait WardenClient: Send + Sync {
    /// `W1`: consulta fail-closed de concessão junto ao daemon Warden.
    async fn check_grant(
        &self,
        request: &CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError>;

    /// `W2`: solicita revogação irreversível append-only junto ao daemon Warden.
    async fn revoke_grant(
        &self,
        grant_id: &str,
        principal: &str,
        reason: &str,
    ) -> Result<RevokedGrantRecord, WardenError>;

    /// `W3`: aciona a parada global junto ao daemon Warden.
    async fn engage_halt(&self, reason: &str) -> Result<WardenHaltState, WardenError>;

    /// `W4`: solicita reset supervisionado junto ao daemon Warden (preservando `revoked_grants`).
    async fn reset(&self, reason: &str) -> Result<WardenHaltState, WardenError>;

    /// Consulta somente-leitura do estado atual do Warden.
    async fn status(&self) -> Result<WardenHaltState, WardenError>;

    /// Sonda de prontidão do Warden.
    async fn health(&self) -> Result<WardenHaltState, WardenError>;
}
