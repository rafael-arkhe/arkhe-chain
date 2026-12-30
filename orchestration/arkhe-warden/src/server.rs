//! Motor do `arkhe-warden` e servidor Unix domain socket `0o600` autenticado por `SO_PEERCRED`.

use crate::protocol::{
    decode_warden_line, encode_warden_line, AuthorityRole, CheckGrantRequest, GrantCheckDecision,
    GrantDenyReason, KillHookOutcome, OutcomeOrigin, OutcomeReportRecord, RevokedGrantRecord,
    WardenCommand, WardenError, WardenHaltState, WardenPeerCredentials, WardenPeerPolicy,
    WardenPeerRole, WardenResponse, WardenService, ZombieBoundConfig, ZombieBoundMonitor,
    CODE_GRANT_REVOKED, CODE_INVALID_REQUEST, CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OK,
    CODE_OPERATOR_REQUIRED, CODE_PEER_CRED_UNAVAILABLE, CODE_STORE_UNAVAILABLE,
    CODE_UNAUTHORIZED_PEER_PID, CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN,
    CODE_WARDEN_HALTED, CODE_WORKER_CANNOT_REPORT_UNKNOWN, CODE_ZOMBIE_BOUND_EXCEEDED,
    DEFAULT_WARDEN_IPC_TIMEOUT, MAX_WARDEN_IPC_LINE_BYTES,
};
use crate::store::{InitialWardenMode, SqliteWardenStore};
use arkhe_safety_transport::{bind_restricted_unix_listener, read_peer_credentials};
use async_trait::async_trait;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Lê o UID efetivo do processo atual no Linux sem `unsafe` via `/proc/self/status`.
pub fn current_effective_uid() -> Result<u32, WardenError> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").map_err(|e| {
            WardenError::ProcessIsolation(format!("falha ao ler /proc/self/status: {e}"))
        })?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff.parse::<u32>().map_err(|e| {
                        WardenError::ProcessIsolation(format!("UID efetivo inválido '{eff}': {e}"))
                    });
                }
            }
        }
        Err(WardenError::ProcessIsolation(
            "UID efetivo não encontrado em /proc/self/status".into(),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(WardenError::ProcessIsolation(
            "verificação de UID do processo requer Linux /proc/self/status".into(),
        ))
    }
}

/// Valida o isolamento de processo do daemon Warden (UID próprio não-root).
pub fn verify_process_isolation(
    expected_uid: Option<u32>,
    forbid_root: bool,
) -> Result<u32, WardenError> {
    let uid = current_effective_uid()?;
    if forbid_root && uid == 0 {
        return Err(WardenError::ProcessIsolation(
            "arkhe-warden recusa executar como root (UID 0)".into(),
        ));
    }
    if let Some(expected) = expected_uid {
        if uid != expected {
            return Err(WardenError::ProcessIsolation(format!(
                "divergência de UID do arkhe-warden: esperado {expected}, executando como {uid}"
            )));
        }
    }
    Ok(uid)
}

#[derive(Debug, Clone)]
struct PendingStopOrder {
    order_id: String,
    target_address: String,
    created_at: Instant,
    synthesized_unknown: Option<OutcomeReportRecord>,
}

/// Motor isolado do `arkhe-warden` servindo `W1–W4` sobre SQLite WAL append-only e `SO_PEERCRED`.
pub struct WardenEngine {
    store: Mutex<SqliteWardenStore>,
    peer_policy: WardenPeerPolicy,
    zombie_monitor: ZombieBoundMonitor,
    pending_orders: Mutex<Vec<PendingStopOrder>>,
}

impl WardenEngine {
    /// Abre o motor em modo conservador fail-closed (`InitialWardenMode::Halted`).
    pub fn open_halted(db_path: &Path, peer_policy: WardenPeerPolicy) -> Result<Self, WardenError> {
        Self::open_with_mode(db_path, peer_policy, InitialWardenMode::Halted)
    }

    /// Abre o motor com modo inicial explícito (`Halted` ou `Open`) e [`ZombieBoundMonitor`] padrão (`R-I37`).
    pub fn open_with_mode(
        db_path: &Path,
        peer_policy: WardenPeerPolicy,
        initial_mode: InitialWardenMode,
    ) -> Result<Self, WardenError> {
        let store = SqliteWardenStore::open_with_mode(db_path, initial_mode)?;
        Ok(Self {
            store: Mutex::new(store),
            peer_policy,
            zombie_monitor: ZombieBoundMonitor::new(ZombieBoundConfig::default()),
            pending_orders: Mutex::new(Vec::new()),
        })
    }

    /// Configura explicitamente o [`ZombieBoundMonitor`] ativo em runtime (`R-I37`).
    pub fn with_zombie_bound_monitor(mut self, monitor: ZombieBoundMonitor) -> Self {
        self.zombie_monitor = monitor;
        self
    }

    pub fn zombie_bound_monitor(&self) -> ZombieBoundMonitor {
        self.zombie_monitor
    }

    /// Consulta os outcomes persistidos no SQLite WAL para `order_id`.
    pub fn list_outcomes(&self, order_id: &str) -> Result<Vec<OutcomeReportRecord>, WardenError> {
        let store = self.lock_store()?;
        store.list_outcomes(order_id)
    }

    fn lock_store(&self) -> Result<MutexGuard<'_, SqliteWardenStore>, WardenError> {
        self.store.lock().map_err(|_| {
            WardenError::Store("mutex do store SQLite do Warden envenenado (fail-closed)".into())
        })
    }

    fn lock_pending_orders(&self) -> Result<MutexGuard<'_, Vec<PendingStopOrder>>, WardenError> {
        self.pending_orders.lock().map_err(|_| {
            WardenError::Store(
                "mutex de ordens pendentes do ZombieBoundMonitor envenenado (fail-closed)".into(),
            )
        })
    }

    fn register_pending_order(
        &self,
        order_id: String,
        target_address: String,
    ) -> Result<(), WardenError> {
        let mut pending = self.lock_pending_orders()?;
        if !pending.iter().any(|order| order.order_id == order_id) {
            pending.push(PendingStopOrder {
                order_id,
                target_address,
                created_at: Instant::now(),
                synthesized_unknown: None,
            });
        }
        Ok(())
    }

    fn clear_pending_order(&self, order_id: &str, target_address: &str) -> Result<(), WardenError> {
        let mut pending = self.lock_pending_orders()?;
        pending
            .retain(|order| order.order_id != order_id && order.target_address != target_address);
        Ok(())
    }

    /// Varre todas as ordens de parada pendentes contra o [`ZombieBoundMonitor`] (`R-I37`).
    ///
    /// Quando uma ordem excede `w_max_ms + delta_h_ms + epsilon_ms` sem outcome confirmado,
    /// o próprio `WardenEngine` sintetiza e persiste `OutcomeReportRecord { outcome: Unknown, origin: Warden }`
    /// uma única vez por ordem e retorna `WardenError::ZombieBoundExceeded` nesta e nas varreduras subsequentes.
    fn sweep_zombie_bounds(
        &self,
        peer: WardenPeerCredentials,
    ) -> Result<usize, (WardenError, Option<Box<OutcomeReportRecord>>)> {
        if let Err(err) = self.peer_policy.authorize(peer) {
            return Err((err, None));
        }
        let mut pending = self.lock_pending_orders().map_err(|e| (e, None))?;
        let mut first_violation: Option<(WardenError, OutcomeReportRecord)> = None;

        for order in pending.iter_mut() {
            let age_ms = u64::try_from(order.created_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Err(err) = self.zombie_monitor.check_age(age_ms) {
                let synthesized = if let Some(existing) = order.synthesized_unknown.clone() {
                    existing
                } else {
                    let bound_ms = self.zombie_monitor.config().bound_ms();
                    let detail =
                        format!("zombie_bound_exceeded:age_ms={age_ms};bound_ms={bound_ms}");
                    let mut store = self.lock_store().map_err(|e| (e, None))?;
                    let record = store
                        .record_outcome(
                            &order.order_id,
                            &order.target_address,
                            KillHookOutcome::Unknown,
                            OutcomeOrigin::Warden,
                            &detail,
                            "warden:zombie_bound_monitor",
                            unix_now(),
                        )
                        .map_err(|e| (e, None))?;
                    order.synthesized_unknown = Some(record.clone());
                    record
                };
                if first_violation.is_none() {
                    first_violation = Some((err, synthesized));
                }
            }
        }

        if let Some((err, record)) = first_violation {
            return Err((err, Some(Box::new(record))));
        }
        Ok(pending.len())
    }

    fn error_response(peer: Option<WardenPeerCredentials>, err: WardenError) -> WardenResponse {
        let code = match &err {
            WardenError::UnauthorizedPeerUid { .. } => CODE_UNAUTHORIZED_PEER_UID,
            WardenError::UnauthorizedPeerPid { .. } => CODE_UNAUTHORIZED_PEER_PID,
            WardenError::OperatorRoleRequired { .. } => CODE_OPERATOR_REQUIRED,
            WardenError::WorkerCannotReportUnknown => CODE_WORKER_CANNOT_REPORT_UNKNOWN,
            WardenError::UntrustedOutcomeOrigin { .. } => CODE_UNTRUSTED_OUTCOME_ORIGIN,
            WardenError::ZombieBoundExceeded { .. } => CODE_ZOMBIE_BOUND_EXCEEDED,
            WardenError::NonOperatorAuthorityRequired { .. } => {
                CODE_NON_OPERATOR_AUTHORITY_REQUIRED
            }
            WardenError::Store(_) => CODE_STORE_UNAVAILABLE,
            WardenError::InvalidGrantId
            | WardenError::EmptyField { .. }
            | WardenError::Protocol(_) => CODE_INVALID_REQUEST,
            _ => CODE_STORE_UNAVAILABLE,
        };
        WardenResponse {
            ok: false,
            code: code.to_owned(),
            peer_uid: peer.map(|c| c.uid),
            peer_pid: peer.and_then(|c| c.pid),
            decision: None,
            revocation: None,
            state: None,
            outcome_report: None,
            error: Some(err.to_string()),
        }
    }

    /// Processa uma linha JSON NDJSON já delimitada para um peer autenticado via `SO_PEERCRED`.
    pub async fn handle_line(&self, peer: WardenPeerCredentials, raw_line: &str) -> WardenResponse {
        let peer_role = match self.peer_policy.authorize(peer) {
            Ok(role) => role,
            Err(err) => return Self::error_response(Some(peer), err),
        };

        let cmd: WardenCommand = match decode_warden_line(raw_line) {
            Ok(cmd) => cmd,
            Err(err) => return Self::error_response(Some(peer), err),
        };

        match cmd {
            WardenCommand::CheckGrant(req) => match self.check_grant(peer, req).await {
                Ok(decision) => {
                    let (ok, code) = match &decision {
                        GrantCheckDecision::Allow { .. } => (true, CODE_OK),
                        GrantCheckDecision::Deny {
                            reason: GrantDenyReason::GrantRevoked,
                            ..
                        } => (true, CODE_GRANT_REVOKED),
                        GrantCheckDecision::Deny {
                            reason: GrantDenyReason::WardenHalted,
                            ..
                        } => (true, CODE_WARDEN_HALTED),
                    };
                    WardenResponse {
                        ok,
                        code: code.to_owned(),
                        peer_uid: Some(peer.uid),
                        peer_pid: peer.pid,
                        decision: Some(decision),
                        revocation: None,
                        state: None,
                        outcome_report: None,
                        error: None,
                    }
                }
                Err(err) => Self::error_response(Some(peer), err),
            },
            WardenCommand::RevokeGrant {
                grant_id,
                principal,
                reason,
            } => match self.revoke_grant(peer, grant_id, principal, reason).await {
                Ok(record) => WardenResponse {
                    ok: true,
                    code: CODE_OK.to_owned(),
                    peer_uid: Some(peer.uid),
                    peer_pid: peer.pid,
                    decision: None,
                    revocation: Some(record),
                    state: None,
                    outcome_report: None,
                    error: None,
                },
                Err(err) => Self::error_response(Some(peer), err),
            },
            WardenCommand::EngageHalt { reason } => match self.engage_halt(peer, reason).await {
                Ok(state) => WardenResponse {
                    ok: true,
                    code: CODE_OK.to_owned(),
                    peer_uid: Some(peer.uid),
                    peer_pid: peer.pid,
                    decision: None,
                    revocation: None,
                    state: Some(state),
                    outcome_report: None,
                    error: None,
                },
                Err(err) => Self::error_response(Some(peer), err),
            },
            WardenCommand::Reset {
                reason,
                authority_role,
            } => {
                let res = match authority_role {
                    Some(role) => self.reset_with_authority(peer, role, reason).await,
                    None => match peer_role {
                        WardenPeerRole::ResetAuthority => {
                            Err(WardenError::NonOperatorAuthorityRequired { role: None })
                        }
                        WardenPeerRole::Operator => {
                            Err(WardenError::NonOperatorAuthorityRequired {
                                role: Some(AuthorityRole::Operator),
                            })
                        }
                        WardenPeerRole::Client => {
                            Err(WardenError::OperatorRoleRequired { uid: peer.uid })
                        }
                    },
                };
                match res {
                    Ok(state) => WardenResponse {
                        ok: true,
                        code: CODE_OK.to_owned(),
                        peer_uid: Some(peer.uid),
                        peer_pid: peer.pid,
                        decision: None,
                        revocation: None,
                        state: Some(state),
                        outcome_report: None,
                        error: None,
                    },
                    Err(err) => Self::error_response(Some(peer), err),
                }
            }
            WardenCommand::RecordOutcome {
                order_id,
                target_address,
                outcome,
                origin,
                detail,
            } => {
                // R-I39: origem NUNCA é confiada ao JSON do peer; qualquer tentativa externa de
                // reivindicar `OutcomeOrigin::Warden` falha fechado imediatamente.
                if let Some(claimed_origin) = origin {
                    if claimed_origin != OutcomeOrigin::Worker {
                        return Self::error_response(
                            Some(peer),
                            WardenError::UntrustedOutcomeOrigin {
                                peer_role: Some(peer_role),
                                claimed_origin,
                            },
                        );
                    }
                }
                match self
                    .record_outcome(peer, order_id, target_address, outcome, detail)
                    .await
                {
                    Ok(report) => WardenResponse {
                        ok: true,
                        code: CODE_OK.to_owned(),
                        peer_uid: Some(peer.uid),
                        peer_pid: peer.pid,
                        decision: None,
                        revocation: None,
                        state: None,
                        outcome_report: Some(report),
                        error: None,
                    },
                    Err(err) => Self::error_response(Some(peer), err),
                }
            }
            WardenCommand::CheckZombieBounds {} => match self.sweep_zombie_bounds(peer) {
                Ok(_pending_count) => WardenResponse {
                    ok: true,
                    code: CODE_OK.to_owned(),
                    peer_uid: Some(peer.uid),
                    peer_pid: peer.pid,
                    decision: None,
                    revocation: None,
                    state: None,
                    outcome_report: None,
                    error: None,
                },
                Err((err, synthesized)) => {
                    let mut resp = Self::error_response(Some(peer), err);
                    resp.outcome_report = synthesized.map(|record| *record);
                    resp
                }
            },
            WardenCommand::Status {} => match self.status(peer).await {
                Ok(state) => WardenResponse {
                    ok: true,
                    code: CODE_OK.to_owned(),
                    peer_uid: Some(peer.uid),
                    peer_pid: peer.pid,
                    decision: None,
                    revocation: None,
                    state: Some(state),
                    outcome_report: None,
                    error: None,
                },
                Err(err) => Self::error_response(Some(peer), err),
            },
            WardenCommand::Health {} => match self.health(peer).await {
                Ok(state) => WardenResponse {
                    ok: true,
                    code: CODE_OK.to_owned(),
                    peer_uid: Some(peer.uid),
                    peer_pid: peer.pid,
                    decision: None,
                    revocation: None,
                    state: Some(state),
                    outcome_report: None,
                    error: None,
                },
                Err(err) => Self::error_response(Some(peer), err),
            },
        }
    }
}

#[async_trait]
impl WardenService for WardenEngine {
    async fn check_grant(
        &self,
        peer: WardenPeerCredentials,
        request: CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError> {
        let _role = self.peer_policy.authorize(peer)?;
        let mut store = self.lock_store()?;
        store.check_grant(&request)
    }

    async fn revoke_grant(
        &self,
        peer: WardenPeerCredentials,
        grant_id: String,
        principal: String,
        reason: String,
    ) -> Result<RevokedGrantRecord, WardenError> {
        let _role = self.peer_policy.authorize(peer)?;
        let actor = peer.principal_label();
        let now = unix_now();
        let record = {
            let mut store = self.lock_store()?;
            store.revoke_grant(&grant_id, &principal, &reason, &actor, now)?
        };
        self.register_pending_order(
            format!("revoke-epoch-{}-{}", record.epoch, record.grant_id),
            format!("grant:{}", record.grant_id),
        )?;
        Ok(record)
    }

    async fn engage_halt(
        &self,
        peer: WardenPeerCredentials,
        reason: String,
    ) -> Result<WardenHaltState, WardenError> {
        let _role = self.peer_policy.authorize(peer)?;
        let actor = peer.principal_label();
        let now = unix_now();
        let state = {
            let mut store = self.lock_store()?;
            store.engage_halt(&actor, &reason, now)?
        };
        self.register_pending_order(
            format!("halt-epoch-{}", state.epoch),
            "warden:global_halt".to_owned(),
        )?;
        Ok(state)
    }

    async fn reset_with_authority(
        &self,
        peer: WardenPeerCredentials,
        authority_role: AuthorityRole,
        reason: String,
    ) -> Result<WardenHaltState, WardenError> {
        let peer_role = self.peer_policy.authorize(peer)?;
        match peer_role {
            WardenPeerRole::ResetAuthority => {}
            WardenPeerRole::Operator => {
                return Err(WardenError::NonOperatorAuthorityRequired {
                    role: Some(AuthorityRole::Operator),
                });
            }
            WardenPeerRole::Client => {
                return Err(WardenError::OperatorRoleRequired { uid: peer.uid });
            }
        }
        if !authority_role.can_reset_latch() {
            return Err(WardenError::NonOperatorAuthorityRequired {
                role: Some(authority_role),
            });
        }
        let operator = peer.principal_label();
        let now = unix_now();
        let state = {
            let mut store = self.lock_store()?;
            store.reset_with_authority(&operator, authority_role, &reason, now)?
        };
        let mut pending = self.lock_pending_orders()?;
        pending.retain(|order| {
            order.target_address != "warden:global_halt" && order.synthesized_unknown.is_none()
        });
        Ok(state)
    }

    async fn record_outcome(
        &self,
        peer: WardenPeerCredentials,
        order_id: String,
        target_address: String,
        outcome: KillHookOutcome,
        detail: String,
    ) -> Result<OutcomeReportRecord, WardenError> {
        let peer_role = self.peer_policy.authorize(peer)?;
        // R-I39: peers externos autenticados via SO_PEERCRED sempre reportam como `Worker`;
        // `OutcomeOrigin::Warden` é exclusivo da síntese interna do `WardenEngine`.
        let origin = match peer_role {
            WardenPeerRole::Client | WardenPeerRole::Operator | WardenPeerRole::ResetAuthority => {
                OutcomeOrigin::Worker
            }
        };
        if outcome == KillHookOutcome::Unknown {
            return Err(WardenError::WorkerCannotReportUnknown);
        }
        let actor = peer.principal_label();
        let now = unix_now();
        let record = {
            let mut store = self.lock_store()?;
            store.record_outcome(
                &order_id,
                &target_address,
                outcome,
                origin,
                &detail,
                &actor,
                now,
            )?
        };
        self.clear_pending_order(&order_id, &target_address)?;
        Ok(record)
    }

    async fn check_zombie_bounds(&self, peer: WardenPeerCredentials) -> Result<usize, WardenError> {
        self.sweep_zombie_bounds(peer).map_err(|(err, _)| err)
    }

    async fn status(&self, peer: WardenPeerCredentials) -> Result<WardenHaltState, WardenError> {
        let _role = self.peer_policy.authorize(peer)?;
        let store = self.lock_store()?;
        store.status()
    }

    async fn health(&self, peer: WardenPeerCredentials) -> Result<WardenHaltState, WardenError> {
        let _role = self.peer_policy.authorize(peer)?;
        let store = self.lock_store()?;
        store.probe_health()
    }
}

async fn read_bounded_ipc_line<R>(
    reader: R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<String>, WardenError>
where
    R: AsyncRead + Unpin,
{
    let mut limited = BufReader::new(reader.take((max_bytes + 1) as u64));
    let mut buf = Vec::new();
    let read_bytes = tokio::time::timeout(timeout, limited.read_until(b'\n', &mut buf))
        .await
        .map_err(|_| WardenError::Timeout)?
        .map_err(|e| WardenError::Transport(format!("falha ao ler linha IPC do Warden: {e}")))?;
    if read_bytes == 0 {
        return Ok(None);
    }
    let line_bytes = match buf.strip_suffix(b"\n") {
        Some(stripped) => stripped,
        None => {
            if buf.len() > max_bytes {
                return Err(WardenError::Protocol(format!(
                    "linha IPC do Warden excede o limite de {max_bytes} bytes"
                )));
            }
            buf.as_slice()
        }
    };
    if line_bytes.len() > max_bytes {
        return Err(WardenError::Protocol(format!(
            "linha IPC do Warden excede o limite de {max_bytes} bytes"
        )));
    }
    let line = String::from_utf8(line_bytes.to_vec()).map_err(|e| {
        WardenError::Protocol(format!("UTF-8 inválido na linha IPC do Warden: {e}"))
    })?;
    Ok(Some(line))
}

async fn handle_connection(mut stream: UnixStream, engine: Arc<WardenEngine>) {
    let creds = match read_peer_credentials(&stream) {
        Ok(c) => WardenPeerCredentials {
            uid: c.uid,
            gid: c.gid,
            pid: c.pid,
        },
        Err(err) => {
            let resp = WardenResponse {
                ok: false,
                code: CODE_PEER_CRED_UNAVAILABLE.to_owned(),
                peer_uid: None,
                peer_pid: None,
                decision: None,
                revocation: None,
                state: None,
                outcome_report: None,
                error: Some(err.to_string()),
            };
            if let Ok(encoded) = encode_warden_line(&resp) {
                let _ = stream.write_all(&encoded).await;
                let _ = stream.flush().await;
            }
            return;
        }
    };

    let (reader, mut writer) = stream.split();
    let response = match read_bounded_ipc_line(
        reader,
        MAX_WARDEN_IPC_LINE_BYTES,
        DEFAULT_WARDEN_IPC_TIMEOUT,
    )
    .await
    {
        Ok(Some(line)) => engine.handle_line(creds, &line).await,
        Ok(None) => return,
        Err(err) => WardenEngine::error_response(Some(creds), err),
    };

    if let Ok(encoded) = encode_warden_line(&response) {
        let _ = writer.write_all(&encoded).await;
        let _ = writer.flush().await;
    }
}

/// Serve o `arkhe-warden` em um socket Unix restrito (`0o600`) com autenticação `SO_PEERCRED`
/// até que o sinal `shutdown` seja emitido.
pub async fn serve_unix_socket(
    socket_path: &Path,
    engine: Arc<WardenEngine>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), WardenError> {
    let listener = bind_restricted_unix_listener(socket_path)
        .map_err(|e| WardenError::Transport(e.to_string()))?;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let eng = Arc::clone(&engine);
                        tokio::spawn(async move {
                            handle_connection(stream, eng).await;
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "falha ao aceitar conexão Unix no arkhe-warden");
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}
