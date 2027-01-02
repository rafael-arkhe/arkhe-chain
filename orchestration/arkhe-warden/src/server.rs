//! Motor do `arkhe-warden` e servidor Unix domain socket `0o600` autenticado por `SO_PEERCRED`.

use crate::protocol::{
    decode_warden_line, encode_warden_line, AuthorityRole, CheckGrantRequest, CogSubversionAttempt,
    CogSubversionTransition, Ed25519WardenOrderValidator, GrantCheckDecision, GrantDenyReason,
    HybridWardenOrderValidator, KillHookOutcome, OutcomeOrigin, OutcomeReportRecord,
    RevokedGrantRecord, SignedWardenOrder, TrustedWardenAuthorityKey, ValidatedWardenOrder,
    WardenCommand, WardenError, WardenHaltState, WardenOrderKind, WardenOrderValidator,
    WardenPeerCredentials, WardenPeerPolicy, WardenPeerRole, WardenPqcPolicy, WardenResponse,
    WardenService, ZombieBoundConfig, ZombieBoundMonitor, CODE_COG_SUBVERSION_QUARANTINED,
    CODE_FUTURE_ORDER_TIMESTAMP, CODE_GRANT_REVOKED, CODE_INVALID_ORDER_PAYLOAD,
    CODE_INVALID_ORDER_SIGNATURE, CODE_INVALID_REQUEST, CODE_NON_OPERATOR_AUTHORITY_REQUIRED,
    CODE_OK, CODE_OPERATOR_REQUIRED, CODE_PRINCIPAL_QUARANTINED, CODE_REPLAYED_ORDER,
    CODE_STALE_ORDER, CODE_STORE_UNAVAILABLE, CODE_UNAUTHORIZED_ISSUER, CODE_UNAUTHORIZED_PEER_PID,
    CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN, CODE_WARDEN_HALTED,
    CODE_WORKER_CANNOT_REPORT_UNKNOWN, CODE_ZOMBIE_BOUND_EXCEEDED, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_ORDER_MAX_AGE_SECS, DEFAULT_WARDEN_IPC_TIMEOUT, DEFAULT_WARDEN_IPC_WRITE_TIMEOUT,
    MAX_WARDEN_IPC_LINE_BYTES,
};
use crate::store::{InitialWardenMode, SqliteWardenStore};
use arkhe_safety_transport::{
    read_strict_json_line_with_timeout, write_strict_line_with_timeout, HardenedConnectionGuard,
    HardenedUnixConnection, HardenedUnixListener, HardenedUnixListenerConfig, TransportError,
    UdsServerLimits, DEFAULT_HARDENED_SOCKET_MODE, DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::watch;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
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

/// Valida fail-closed que `ZombieBoundConfig` possui `w_max_ms > 0` (`R-I37`).
pub fn validate_positive_zombie_bound_config(
    config: ZombieBoundConfig,
) -> Result<ZombieBoundConfig, WardenError> {
    if config.w_max_ms == 0 {
        return Err(WardenError::Protocol(
            "configuração ZombieBoundConfig inválida (fail-closed): zombie_w_max_ms deve ser > 0 (R-I37)"
                .into(),
        ));
    }
    Ok(config)
}

enum ActiveWardenOrderValidator {
    Ed25519(Ed25519WardenOrderValidator),
    Hybrid(HybridWardenOrderValidator),
}

impl ActiveWardenOrderValidator {
    fn validate_order(
        &self,
        order: &SignedWardenOrder,
        now_secs: u64,
    ) -> Result<ValidatedWardenOrder, WardenError> {
        match self {
            Self::Ed25519(v) => v.validate_order(order, now_secs),
            Self::Hybrid(v) => v.validate_order(order, now_secs),
        }
    }

    fn issuer_role(&self, issuer: &str) -> Option<AuthorityRole> {
        match self {
            Self::Ed25519(v) => v.issuer_role(issuer),
            Self::Hybrid(v) => v.issuer_role(issuer),
        }
    }
}

/// Motor isolado do `arkhe-warden` servindo `W1–W4` sobre SQLite WAL append-only,
/// validação criptográfica Ed25519/ML-DSA-65/Híbrida (`SignedWardenOrder`),
/// `ZombieBoundMonitor` (`R-I37`) e `SO_PEERCRED` (`Client` / `Operator` / `ResetAuthority`)
/// como camada de defesa em profundidade.
pub struct WardenEngine {
    store: Mutex<SqliteWardenStore>,
    peer_policy: WardenPeerPolicy,
    order_validator: ActiveWardenOrderValidator,
    zombie_bound_monitor: ZombieBoundMonitor,
}

impl WardenEngine {
    /// Abre o motor em modo conservador fail-closed (`InitialWardenMode::Halted`).
    pub fn open_halted(db_path: &Path, peer_policy: WardenPeerPolicy) -> Result<Self, WardenError> {
        Self::open_with_mode(db_path, peer_policy, InitialWardenMode::Halted)
    }

    /// Abre o motor com modo inicial explícito (`Halted` ou `Open`).
    ///
    /// Por padrão inicia fail-closed sem autoridades de reset confiáveis configuradas e com
    /// `ZombieBoundConfig::default()`; configure ambos via [`Self::with_trusted_hybrid_authorities`],
    /// [`Self::with_hybrid_order_validator`], [`Self::with_trusted_authorities`]
    /// (ou [`Self::with_order_validator`]) e [`Self::with_zombie_bound_monitor`].
    pub fn open_with_mode(
        db_path: &Path,
        peer_policy: WardenPeerPolicy,
        initial_mode: InitialWardenMode,
    ) -> Result<Self, WardenError> {
        let store = SqliteWardenStore::open_with_mode(db_path, initial_mode)?;
        Ok(Self {
            store: Mutex::new(store),
            peer_policy,
            order_validator: ActiveWardenOrderValidator::Ed25519(
                Ed25519WardenOrderValidator::with_trusted_authorities(
                    BTreeMap::new(),
                    DEFAULT_ORDER_MAX_AGE_SECS,
                    DEFAULT_MAX_CLOCK_SKEW_SECS,
                ),
            ),
            zombie_bound_monitor: ZombieBoundMonitor::new(ZombieBoundConfig::default()),
        })
    }

    /// Configura um validador legado [`Ed25519WardenOrderValidator`] explícito para ordens assinadas (`R-I40`).
    pub fn with_order_validator(mut self, order_validator: Ed25519WardenOrderValidator) -> Self {
        self.order_validator = ActiveWardenOrderValidator::Ed25519(order_validator);
        self
    }

    /// Configura um validador híbrido/PQC [`HybridWardenOrderValidator`] fail-closed para ordens assinadas.
    pub fn with_hybrid_order_validator(
        mut self,
        order_validator: HybridWardenOrderValidator,
    ) -> Self {
        self.order_validator = ActiveWardenOrderValidator::Hybrid(order_validator);
        self
    }

    /// Configura autoridades híbridas/PQC confiáveis sob a política [`WardenPqcPolicy`] informada.
    pub fn with_trusted_hybrid_authorities(
        mut self,
        trusted_authorities: BTreeMap<String, TrustedWardenAuthorityKey>,
        pqc_policy: WardenPqcPolicy,
    ) -> Self {
        self.order_validator = ActiveWardenOrderValidator::Hybrid(
            HybridWardenOrderValidator::new(
                trusted_authorities,
                DEFAULT_ORDER_MAX_AGE_SECS,
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            )
            .with_pqc_policy(pqc_policy),
        );
        self
    }

    /// Configura o mapa de autoridades Ed25519 confiáveis `(issuer -> (VerifyingKey, AuthorityRole))`
    /// com janelas padrão de frescor e clock skew.
    pub fn with_trusted_authorities(
        mut self,
        trusted_authorities: BTreeMap<String, (VerifyingKey, AuthorityRole)>,
    ) -> Self {
        self.order_validator = ActiveWardenOrderValidator::Ed25519(
            Ed25519WardenOrderValidator::with_trusted_authorities(
                trusted_authorities,
                DEFAULT_ORDER_MAX_AGE_SECS,
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            ),
        );
        self
    }

    /// Configura o [`ZombieBoundMonitor`] ativo no daemon Warden (`R-I37`).
    pub fn with_zombie_bound_monitor(mut self, monitor: ZombieBoundMonitor) -> Self {
        self.zombie_bound_monitor = monitor;
        self
    }

    /// Retorna o [`ZombieBoundMonitor`] configurado no motor.
    pub const fn zombie_bound_monitor(&self) -> ZombieBoundMonitor {
        self.zombie_bound_monitor
    }

    /// Consulta os outcomes persistidos no SQLite WAL para `order_id`.
    pub fn list_outcomes(&self, order_id: &str) -> Result<Vec<OutcomeReportRecord>, WardenError> {
        let store = self.lock_store()?;
        store.list_outcomes(order_id)
    }

    fn evaluate_zombie_bound_internal(
        &self,
        peer: WardenPeerCredentials,
        order_id: &str,
        target_address: &str,
        age_ms: u64,
    ) -> Result<(), Box<(WardenError, Option<OutcomeReportRecord>)>> {
        if let Err(err) = self.peer_policy.authorize(peer) {
            return Err(Box::new((err, None)));
        }
        if order_id.trim().is_empty() {
            return Err(Box::new((
                WardenError::EmptyField { field: "order_id" },
                None,
            )));
        }
        if target_address.trim().is_empty() {
            return Err(Box::new((
                WardenError::EmptyField {
                    field: "target_address",
                },
                None,
            )));
        }

        match self.zombie_bound_monitor.check_age(age_ms) {
            Ok(()) => Ok(()),
            Err(err @ WardenError::ZombieBoundExceeded { age_ms, bound_ms }) => {
                let actor = format!(
                    "warden:zombie_bound_monitor|peer:{}",
                    peer.principal_label()
                );
                let detail = format!(
                    "FAIL_CLOSED: limite de vida zumbi excedido em W4 (age_ms={age_ms}, bound_ms={bound_ms}) (R-I37)"
                );
                let now = unix_now();
                let mut store = match self.lock_store() {
                    Ok(guard) => guard,
                    Err(store_err) => return Err(Box::new((store_err, None))),
                };
                match store.record_outcome(
                    order_id,
                    target_address,
                    KillHookOutcome::Unknown,
                    OutcomeOrigin::Warden,
                    &detail,
                    &actor,
                    now,
                ) {
                    Ok(report) => Err(Box::new((err, Some(report)))),
                    Err(store_err) => Err(Box::new((store_err, None))),
                }
            }
            Err(other) => Err(Box::new((other, None))),
        }
    }

    fn lock_store(&self) -> Result<MutexGuard<'_, SqliteWardenStore>, WardenError> {
        self.store.lock().map_err(|_| {
            WardenError::Store("mutex do store SQLite do Warden envenenado (fail-closed)".into())
        })
    }

    /// Executa varredura autônoma de ordens pendentes expiradas no SQLite WAL contra o
    /// [`ZombieBoundMonitor`] (`R-I37`, `R-I39`).
    ///
    /// Quando uma ordem excede `w_max_ms + delta_h_ms + epsilon_ms` sem outcome confirmado,
    /// o próprio `WardenEngine` sintetiza e persiste `OutcomeReportRecord { outcome: Unknown, origin: Warden }`
    /// uma única vez por ordem e retorna `WardenError::ZombieBoundExceeded` nesta e nas varreduras subsequentes.
    pub fn sweep_zombie_bounds_autonomous(
        &self,
    ) -> Result<usize, (WardenError, Option<Box<OutcomeReportRecord>>)> {
        let now_ms = unix_now_ms();
        let now_unix = unix_now();
        let cfg = self.zombie_bound_monitor.config();
        let bound_ms = cfg.bound_ms();
        let (query_now_ms, query_bound_ms) = if cfg.w_max_ms == 0 {
            (now_ms.saturating_add(1), 0)
        } else {
            (now_ms, bound_ms)
        };

        let mut store = self.lock_store().map_err(|e| (e, None))?;
        let expired = store
            .list_expired_pending_orders(query_now_ms, query_bound_ms)
            .map_err(|e| (e, None))?;
        let mut first_violation: Option<(WardenError, OutcomeReportRecord)> = None;

        for order in expired {
            let age_ms = now_ms.saturating_sub(order.created_at_ms);
            if let Err(err) = self.zombie_bound_monitor.check_age(age_ms) {
                let synthesized = if let Some(existing) = order.synthesized_unknown {
                    existing
                } else {
                    let detail =
                        format!("zombie_bound_exceeded:age_ms={age_ms};bound_ms={bound_ms}");
                    store
                        .mark_pending_order_unknown(
                            &order.order_id,
                            &detail,
                            "warden:zombie_bound_monitor",
                            now_unix,
                        )
                        .map_err(|e| (e, None))?
                };
                if first_violation.is_none() {
                    first_violation = Some((err, synthesized));
                }
            }
        }

        if let Some((err, record)) = first_violation {
            return Err((err, Some(Box::new(record))));
        }
        let remaining = store.count_pending_orders().map_err(|e| (e, None))?;
        Ok(remaining)
    }

    /// Varre todas as ordens de parada pendentes contra o [`ZombieBoundMonitor`] (`R-I37`)
    /// para um peer autenticado via `SO_PEERCRED`.
    fn sweep_zombie_bounds(
        &self,
        peer: WardenPeerCredentials,
    ) -> Result<usize, (WardenError, Option<Box<OutcomeReportRecord>>)> {
        if let Err(err) = self.peer_policy.authorize(peer) {
            return Err((err, None));
        }
        self.sweep_zombie_bounds_autonomous()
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
            WardenError::InvalidOrderSignature { .. } => CODE_INVALID_ORDER_SIGNATURE,
            WardenError::StaleOrder { .. } => CODE_STALE_ORDER,
            WardenError::FutureOrderTimestamp { .. } => CODE_FUTURE_ORDER_TIMESTAMP,
            WardenError::ReplayedOrder { .. } => CODE_REPLAYED_ORDER,
            WardenError::UnauthorizedIssuer { .. } => CODE_UNAUTHORIZED_ISSUER,
            WardenError::InvalidOrderPayload { .. } => CODE_INVALID_ORDER_PAYLOAD,
            WardenError::CogSubversionQuarantined { .. } => CODE_COG_SUBVERSION_QUARANTINED,
            WardenError::Store(_) | WardenError::LockPoisoned => CODE_STORE_UNAVAILABLE,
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
            subversion_transition: None,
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

        self.handle_command(peer, peer_role, cmd).await
    }

    async fn handle_command(
        &self,
        peer: WardenPeerCredentials,
        peer_role: WardenPeerRole,
        cmd: WardenCommand,
    ) -> WardenResponse {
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
                            reason: GrantDenyReason::PrincipalQuarantined,
                            ..
                        } => (true, CODE_PRINCIPAL_QUARANTINED),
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
                        subversion_transition: None,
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
                    subversion_transition: None,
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
                    subversion_transition: None,
                    error: None,
                },
                Err(err) => Self::error_response(Some(peer), err),
            },
            WardenCommand::Reset { signed_order } => {
                match self.reset_with_signed_order(peer, signed_order).await {
                    Ok(state) => WardenResponse {
                        ok: true,
                        code: CODE_OK.to_owned(),
                        peer_uid: Some(peer.uid),
                        peer_pid: peer.pid,
                        decision: None,
                        revocation: None,
                        state: Some(state),
                        outcome_report: None,
                        subversion_transition: None,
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
                        subversion_transition: None,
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
                    subversion_transition: None,
                    error: None,
                },
                Err((err, synthesized)) => {
                    let mut resp = Self::error_response(Some(peer), err);
                    resp.outcome_report = synthesized.map(|record| *record);
                    resp
                }
            },
            WardenCommand::CheckZombieBound {
                order_id,
                target_address,
                age_ms,
            } => {
                match self.evaluate_zombie_bound_internal(peer, &order_id, &target_address, age_ms)
                {
                    Ok(()) => WardenResponse {
                        ok: true,
                        code: CODE_OK.to_owned(),
                        peer_uid: Some(peer.uid),
                        peer_pid: peer.pid,
                        decision: None,
                        revocation: None,
                        state: None,
                        outcome_report: None,
                        subversion_transition: None,
                        error: None,
                    },
                    Err(boxed) => {
                        let (err, report) = *boxed;
                        let mut resp = Self::error_response(Some(peer), err);
                        resp.outcome_report = report;
                        resp
                    }
                }
            }
            WardenCommand::ReportCogSubversion(attempt) => {
                match self.report_cog_subversion(peer, attempt).await {
                    Ok(transition) => {
                        let err = WardenError::CogSubversionQuarantined {
                            principal: transition.quarantine.principal.clone(),
                            kind: transition.quarantine.subversion_kind,
                            epoch: transition.freeze_gate_state.epoch,
                            freeze_gate_active: transition.freeze_gate_state.freeze_gate_active,
                        };
                        WardenResponse {
                            ok: false,
                            code: CODE_COG_SUBVERSION_QUARANTINED.to_owned(),
                            peer_uid: Some(peer.uid),
                            peer_pid: peer.pid,
                            decision: None,
                            revocation: None,
                            state: Some(transition.freeze_gate_state.clone()),
                            outcome_report: None,
                            subversion_transition: Some(transition),
                            error: Some(err.to_string()),
                        }
                    }
                    Err(err) => Self::error_response(Some(peer), err),
                }
            }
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
                    subversion_transition: None,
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
                    subversion_transition: None,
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
            let record = store.revoke_grant(&grant_id, &principal, &reason, &actor, now)?;
            store.register_pending_order(
                &format!("revoke-epoch-{}-{}", record.epoch, record.grant_id),
                &format!("grant:{}", record.grant_id),
                unix_now_ms(),
            )?;
            record
        };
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
            let state = store.engage_halt(&actor, &reason, now)?;
            store.register_pending_order(
                &format!("halt-epoch-{}", state.epoch),
                "warden:global_halt",
                unix_now_ms(),
            )?;
            state
        };
        Ok(state)
    }

    async fn reset_with_signed_order(
        &self,
        peer: WardenPeerCredentials,
        signed_order: SignedWardenOrder,
    ) -> Result<WardenHaltState, WardenError> {
        // 1. Defesa em profundidade (R-I40): exige peer ResetAuthority via SO_PEERCRED
        //    (estritamente disjunto de Client e Operator).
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

        // 2. Validação criptográfica Ed25519 + frescor/skew + anti-replay de order_id (W1).
        let now = unix_now();
        let now_u64 = u64::try_from(now).unwrap_or(0);
        let validated = self
            .order_validator
            .validate_order(&signed_order, now_u64)?;
        let payload = validated.payload();

        if payload.kind != WardenOrderKind::ResetLatch {
            return Err(WardenError::InvalidOrderPayload {
                reason: format!(
                    "W4 reset exige WardenOrderKind::ResetLatch, recebido {:?}",
                    payload.kind
                ),
            });
        }

        // 3. R-I40: papel derivado da vinculação criptográfica da chave do emissor (nunca auto-declarado).
        let bound_role = match self.order_validator.issuer_role(&payload.issuer) {
            Some(role) if role.can_reset_latch() => role,
            other => {
                return Err(WardenError::NonOperatorAuthorityRequired { role: other });
            }
        };
        if payload.authority_role != Some(bound_role) {
            return Err(WardenError::NonOperatorAuthorityRequired {
                role: payload.authority_role,
            });
        }

        let actor = format!(
            "{}|issuer:{}|order:{}",
            peer.principal_label(),
            payload.issuer,
            payload.order_id
        );
        let state = {
            let mut store = self.lock_store()?;
            let state =
                store.reset_with_authority_and_order(&actor, bound_role, &validated, now)?;
            store.clear_halt_and_synthesized_pending_orders()?;
            state
        };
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
        // Invariante R-I39: origem derivada estritamente no servidor via SO_PEERCRED;
        // peers externos IPC são sempre `OutcomeOrigin::Worker` e nunca podem reportar `Unknown`.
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
            let record = store.record_outcome(
                &order_id,
                &target_address,
                outcome,
                origin,
                &detail,
                &actor,
                now,
            )?;
            store.clear_pending_order(&order_id, &target_address)?;
            record
        };
        Ok(record)
    }

    async fn check_zombie_bounds(&self, peer: WardenPeerCredentials) -> Result<usize, WardenError> {
        self.sweep_zombie_bounds(peer).map_err(|(err, _)| err)
    }

    async fn check_zombie_bound(
        &self,
        peer: WardenPeerCredentials,
        order_id: String,
        target_address: String,
        age_ms: u64,
    ) -> Result<(), WardenError> {
        self.evaluate_zombie_bound_internal(peer, &order_id, &target_address, age_ms)
            .map_err(|boxed| boxed.0)
    }

    async fn report_cog_subversion(
        &self,
        peer: WardenPeerCredentials,
        attempt: CogSubversionAttempt,
    ) -> Result<CogSubversionTransition, WardenError> {
        let _role = self.peer_policy.authorize(peer)?;
        attempt.validate()?;
        let actor = peer.principal_label();
        let now = unix_now();
        let transition = {
            let mut store = self.lock_store()?;
            let transition =
                store.quarantine_cog_subversion_and_engage_freeze_gate(&attempt, &actor, now)?;
            store.register_pending_order(
                &format!("freeze-gate-epoch-{}", transition.freeze_gate_state.epoch),
                "warden:freeze_gate",
                unix_now_ms(),
            )?;
            transition
        };
        Ok(transition)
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

/// Limites operacionais padrão do servidor UDS do `arkhe-warden`.
pub const fn default_warden_uds_limits() -> UdsServerLimits {
    UdsServerLimits {
        max_concurrent_clients: DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        idle_read_timeout: DEFAULT_WARDEN_IPC_TIMEOUT,
        max_line_bytes: MAX_WARDEN_IPC_LINE_BYTES,
    }
}

/// Mapeia erros fail-closed de [`arkhe_safety_transport::TransportError`] para [`WardenError`].
pub fn map_transport_error(err: TransportError) -> WardenError {
    match err {
        TransportError::ReadTimeout { .. } | TransportError::WriteTimeout { .. } => {
            WardenError::Timeout
        }
        TransportError::LineTooLargeOrUnterminated { .. }
        | TransportError::InvalidJsonLine(_)
        | TransportError::InvalidLimits(_) => WardenError::Protocol(err.to_string()),
        other => WardenError::Transport(other.to_string()),
    }
}

/// Escreve uma [`WardenResponse`] serializada em NDJSON com timeout explícito fail-closed (`R-I25`, `R-I26`).
pub async fn write_warden_response_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &WardenResponse,
    timeout: Duration,
) -> Result<(), WardenError> {
    let encoded = encode_warden_line(response)?;
    write_strict_line_with_timeout(writer, &encoded, timeout)
        .await
        .map_err(map_transport_error)
}

/// Processa uma única requisição/resposta IPC sobre pares `(reader, writer)` sob um
/// [`HardenedConnectionGuard`] já autenticado pelo kernel (`SO_PEERCRED`) e vinculado ao semáforo.
pub async fn handle_connection_io<R, W>(
    read_half: R,
    mut writer: W,
    guard: HardenedConnectionGuard,
    engine: Arc<WardenEngine>,
    max_line_bytes: usize,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let raw_creds = guard.peer_credentials();
    let creds = WardenPeerCredentials {
        uid: raw_creds.uid,
        gid: raw_creds.gid,
        pid: raw_creds.pid,
    };

    let peer_role = match engine.peer_policy.authorize(creds) {
        Ok(role) => role,
        Err(err) => {
            let resp = WardenEngine::error_response(Some(creds), err);
            if let Ok(encoded) = encode_warden_line(&resp) {
                let _ = guard.write_line(&mut writer, &encoded).await;
            }
            return;
        }
    };

    let mut reader = BufReader::new(read_half);
    let mut line_buf = String::new();
    let response = match read_strict_json_line_with_timeout::<_, WardenCommand>(
        &mut reader,
        &mut line_buf,
        max_line_bytes,
        guard.read_timeout(),
    )
    .await
    {
        Ok(Some(cmd)) => engine.handle_command(creds, peer_role, cmd).await,
        Ok(None) => return,
        Err(err) => WardenEngine::error_response(Some(creds), map_transport_error(err)),
    };

    if let Ok(encoded) = encode_warden_line(&response) {
        let _ = guard.write_line(&mut writer, &encoded).await;
    }
}

async fn handle_connection(
    conn: HardenedUnixConnection,
    engine: Arc<WardenEngine>,
    max_line_bytes: usize,
) {
    let (read_half, writer, guard) = conn.into_split();
    handle_connection_io(read_half, writer, guard, engine, max_line_bytes).await;
}

/// Serve o `arkhe-warden` em um socket Unix restrito (`0o600`) com autenticação `SO_PEERCRED`,
/// semáforo de concorrência e limites [`UdsServerLimits`] fail-closed via [`HardenedUnixListener`],
/// e varredura periódica autônoma do `ZombieBoundMonitor` (`R-I37`) até o sinal `shutdown`.
pub async fn serve_unix_socket_with_limits(
    socket_path: &Path,
    engine: Arc<WardenEngine>,
    mut shutdown: watch::Receiver<bool>,
    sweep_interval: Duration,
    limits: UdsServerLimits,
) -> Result<(), WardenError> {
    if sweep_interval.is_zero() {
        return Err(WardenError::Protocol(
            "intervalo de varredura zumbi do arkhe-warden deve ser maior que zero".into(),
        ));
    }
    limits.validate().map_err(map_transport_error)?;
    let listener_config = HardenedUnixListenerConfig {
        socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
        allowed_peer_uids: engine.peer_policy.all_allowed_uids(),
        max_concurrent_connections: limits.max_concurrent_clients,
        read_timeout: limits.idle_read_timeout,
        write_timeout: limits
            .idle_read_timeout
            .min(DEFAULT_WARDEN_IPC_WRITE_TIMEOUT),
    };
    let listener =
        HardenedUnixListener::bind(socket_path, listener_config).map_err(map_transport_error)?;
    let mut sweep_timer = tokio::time::interval(sweep_interval);
    sweep_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = sweep_timer.tick() => {
                match engine.sweep_zombie_bounds_autonomous() {
                    Ok(_) => {}
                    Err((WardenError::ZombieBoundExceeded { age_ms, bound_ms }, Some(record))) => {
                        tracing::warn!(
                            order_id = %record.order_id,
                            target_address = %record.target_address,
                            age_ms,
                            bound_ms,
                            "varredura autônoma W4 sintetizou KillHookOutcome::Unknown (Origin::Warden)"
                        );
                    }
                    Err((err, _)) => {
                        tracing::error!(
                            error = %err,
                            "falha na varredura autônoma de limite zumbi no arkhe-warden"
                        );
                    }
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(conn) => {
                        let eng = Arc::clone(&engine);
                        let max_line_bytes = limits.max_line_bytes;
                        tokio::spawn(async move {
                            handle_connection(conn, eng, max_line_bytes).await;
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "falha ao aceitar conexão Unix no arkhe-warden");
                    }
                }
            }
        }
    }

    Ok(())
}

/// Serve o `arkhe-warden` em um socket Unix restrito (`0o600`) com autenticação `SO_PEERCRED`
/// e varredura periódica autônoma do `ZombieBoundMonitor` (`R-I37`) até o sinal `shutdown`.
pub async fn serve_unix_socket_with_sweep_interval(
    socket_path: &Path,
    engine: Arc<WardenEngine>,
    shutdown: watch::Receiver<bool>,
    sweep_interval: Duration,
) -> Result<(), WardenError> {
    serve_unix_socket_with_limits(
        socket_path,
        engine,
        shutdown,
        sweep_interval,
        default_warden_uds_limits(),
    )
    .await
}

/// Serve o `arkhe-warden` em um socket Unix restrito (`0o600`) com autenticação `SO_PEERCRED`
/// e varredura periódica autônoma do `ZombieBoundMonitor` (`R-I37`) até o sinal `shutdown`.
pub async fn serve_unix_socket(
    socket_path: &Path,
    engine: Arc<WardenEngine>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), WardenError> {
    let bound_ms = engine.zombie_bound_monitor().config().bound_ms();
    let sweep_interval = Duration::from_millis((bound_ms / 2).clamp(10, 500));
    serve_unix_socket_with_sweep_interval(socket_path, engine, shutdown, sweep_interval).await
}

#[cfg(test)]
mod pqc_hybrid_tests {
    use super::*;
    use crate::protocol::{
        ResetLatchOrder, WardenPqcPolicy, WardenSignatureAlgorithm, WARDEN_GLOBAL_ADDRESS,
    };
    use ed25519_dalek::SigningKey;

    fn test_reset_order(order_id: &str, now_secs: u64) -> ResetLatchOrder {
        ResetLatchOrder {
            order_id: order_id.to_string(),
            issuer: "safety-officer-pqc".to_string(),
            target_address: WARDEN_GLOBAL_ADDRESS.to_string(),
            role: AuthorityRole::SafetyOfficer,
            reason: "reset auditado com assinatura PQC".to_string(),
            issued_at: now_secs,
            ttl_secs: 120,
        }
    }

    fn test_peer_policy() -> (WardenPeerPolicy, WardenPeerCredentials) {
        let policy = WardenPeerPolicy::new(vec![1000], vec![1500], vec![2000], None)
            .expect("valid peer policy");
        let peer = WardenPeerCredentials {
            uid: 2000,
            gid: 2000,
            pid: Some(4242),
        };
        (policy, peer)
    }

    #[tokio::test]
    async fn warden_engine_pqc_strict_accepts_hybrid_and_ml_dsa_65_and_rejects_downgrade_and_partial(
    ) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("warden-pqc-strict.sqlite");
        let (policy, peer) = test_peer_policy();

        let ed_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let (ml_pk, ml_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x22u8; 32]);

        let mut authorities = BTreeMap::new();
        authorities.insert(
            "safety-officer-pqc".to_string(),
            TrustedWardenAuthorityKey::hybrid(
                ed_sk.verifying_key(),
                ml_pk.to_bytes().to_vec(),
                Some(AuthorityRole::SafetyOfficer),
            ),
        );

        let engine = WardenEngine::open_halted(&db_path, policy)
            .expect("open halted")
            .with_trusted_hybrid_authorities(authorities, WardenPqcPolicy::PqcStrict);

        let now = u64::try_from(unix_now()).unwrap_or(1_700_000_000);

        // 1. Downgrade clássico ED25519 isolado DEVE falhar fail-closed sob PqcStrict.
        let legacy_ed = test_reset_order("ord-downgrade-ed", now)
            .sign(&ed_sk)
            .expect("sign ed25519");
        let downgrade_err = engine
            .reset_with_signed_order(peer, legacy_ed)
            .await
            .expect_err("ED25519 isolado deve ser rejeitado sob PqcStrict");
        assert!(
            matches!(downgrade_err, WardenError::InvalidOrderSignature { .. }),
            "erro inesperado em downgrade: {downgrade_err:?}"
        );

        // 2. Assinatura híbrida parcial (sem componente ML-DSA-65) DEVE falhar fail-closed.
        let mut partial_missing_ml = test_reset_order("ord-partial-missing-ml", now)
            .sign_hybrid(&ed_sk, &ml_sk)
            .expect("sign hybrid");
        partial_missing_ml.ml_dsa_65_signature_hex = None;
        let partial_err = engine
            .reset_with_signed_order(peer, partial_missing_ml)
            .await
            .expect_err("híbrida sem ML-DSA-65 deve falhar");
        assert!(matches!(
            partial_err,
            WardenError::InvalidOrderSignature { .. }
        ));

        // 3. Assinatura híbrida com componente ML-DSA-65 corrompido DEVE falhar fail-closed.
        let mut corrupted_ml = test_reset_order("ord-corrupted-ml", now)
            .sign_hybrid(&ed_sk, &ml_sk)
            .expect("sign hybrid");
        let mut ml_bytes = hex::decode(corrupted_ml.ml_dsa_65_signature_hex.as_ref().unwrap())
            .expect("decode ml sig");
        ml_bytes[0] ^= 0xff;
        corrupted_ml.ml_dsa_65_signature_hex = Some(hex::encode(ml_bytes));
        let corrupted_ml_err = engine
            .reset_with_signed_order(peer, corrupted_ml)
            .await
            .expect_err("híbrida com ML-DSA-65 corrompido deve falhar");
        assert!(matches!(
            corrupted_ml_err,
            WardenError::InvalidOrderSignature { .. }
        ));

        // 4. Assinatura híbrida com componente Ed25519 corrompido DEVE falhar fail-closed.
        let mut corrupted_ed = test_reset_order("ord-corrupted-ed", now)
            .sign_hybrid(&ed_sk, &ml_sk)
            .expect("sign hybrid");
        let mut ed_bytes = hex::decode(&corrupted_ed.signature_hex).expect("decode ed sig");
        ed_bytes[0] ^= 0xff;
        corrupted_ed.signature_hex = hex::encode(ed_bytes);
        let corrupted_ed_err = engine
            .reset_with_signed_order(peer, corrupted_ed)
            .await
            .expect_err("híbrida com Ed25519 corrompido deve falhar");
        assert!(matches!(
            corrupted_ed_err,
            WardenError::InvalidOrderSignature { .. }
        ));

        // 5. Contexto FIPS 204 vazio DEVE falhar fail-closed.
        let mut empty_ctx = test_reset_order("ord-empty-ctx", now)
            .sign_ml_dsa_65(&ml_sk)
            .expect("sign ml-dsa-65");
        empty_ctx.fips204_context = Some(String::new());
        let empty_ctx_err = engine
            .reset_with_signed_order(peer, empty_ctx)
            .await
            .expect_err("contexto FIPS 204 vazio deve falhar");
        assert!(matches!(
            empty_ctx_err,
            WardenError::InvalidOrderSignature { .. }
        ));

        // 6. Assinatura válida HYBRID_ED25519_ML_DSA_65 DEVE ser aceita.
        let valid_hybrid = test_reset_order("ord-valid-hybrid", now)
            .sign_hybrid(&ed_sk, &ml_sk)
            .expect("sign hybrid");
        assert_eq!(
            valid_hybrid.algorithm,
            WardenSignatureAlgorithm::HybridEd25519MlDsa65
        );
        let state = engine
            .reset_with_signed_order(peer, valid_hybrid)
            .await
            .expect("assinatura híbrida válida deve resetar latch");
        assert!(!state.halted);

        // 7. Assinatura válida ML_DSA_65 pura DEVE ser aceita.
        let valid_ml = test_reset_order("ord-valid-ml-dsa-65", now)
            .sign_ml_dsa_65(&ml_sk)
            .expect("sign ml-dsa-65");
        assert_eq!(valid_ml.algorithm, WardenSignatureAlgorithm::MlDsa65);
        let state = engine
            .reset_with_signed_order(peer, valid_ml)
            .await
            .expect("assinatura ML-DSA-65 válida deve ser aceita");
        assert!(!state.halted);
    }

    #[tokio::test]
    async fn warden_engine_legacy_policy_explicitly_allows_ed25519_pre_2028() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("warden-pqc-legacy.sqlite");
        let (policy, peer) = test_peer_policy();

        let ed_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let mut authorities = BTreeMap::new();
        authorities.insert(
            "safety-officer-pqc".to_string(),
            TrustedWardenAuthorityKey::legacy_ed25519(
                ed_sk.verifying_key(),
                Some(AuthorityRole::SafetyOfficer),
            ),
        );

        let engine = WardenEngine::open_halted(&db_path, policy)
            .expect("open halted")
            .with_trusted_hybrid_authorities(authorities, WardenPqcPolicy::LegacyAllowEd25519);

        let now = u64::try_from(unix_now()).unwrap_or(1_700_000_000);
        let legacy_ed = test_reset_order("ord-legacy-ok", now)
            .sign(&ed_sk)
            .expect("sign ed25519");
        let state = engine
            .reset_with_signed_order(peer, legacy_ed)
            .await
            .expect("ED25519 deve ser aceito apenas sob política legada explícita");
        assert!(!state.halted);
    }
}
