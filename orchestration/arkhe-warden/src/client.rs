//! Cliente IPC Unix fail-closed para o daemon `arkhe-warden`.

use crate::protocol::{
    decode_warden_line, encode_warden_line, CheckGrantRequest, CogSubversionAttempt,
    CogSubversionKind, CogSubversionTransition, GrantCheckDecision, KillHookOutcome, OutcomeOrigin,
    OutcomeReportRecord, RevokedGrantRecord, SignedWardenOrder, WardenClient, WardenCommand,
    WardenError, WardenHaltState, WardenResponse, CODE_COG_SUBVERSION_QUARANTINED,
    CODE_FUTURE_ORDER_TIMESTAMP, CODE_INVALID_ORDER_PAYLOAD, CODE_INVALID_ORDER_SIGNATURE,
    CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OPERATOR_REQUIRED, CODE_REPLAYED_ORDER,
    CODE_STALE_ORDER, CODE_UNAUTHORIZED_ISSUER, CODE_UNAUTHORIZED_PEER_PID,
    CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN, CODE_WORKER_CANNOT_REPORT_UNKNOWN,
    CODE_ZOMBIE_BOUND_EXCEEDED, DEFAULT_WARDEN_IPC_TIMEOUT, MAX_WARDEN_IPC_LINE_BYTES,
};
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Cliente IPC sobre Unix domain socket (`SO_PEERCRED`) para o `arkhe-warden`.
#[derive(Debug, Clone)]
pub struct UnixSocketWardenClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixSocketWardenClient {
    /// Cria um cliente apontando para `socket_path` com timeout explícito (fail-closed se `timeout == 0`).
    pub fn new(socket_path: PathBuf, timeout: Duration) -> Self {
        let effective_timeout = if timeout.is_zero() {
            DEFAULT_WARDEN_IPC_TIMEOUT
        } else {
            timeout
        };
        Self {
            socket_path,
            timeout: effective_timeout,
        }
    }

    pub fn with_default_timeout(socket_path: PathBuf) -> Self {
        Self::new(socket_path, DEFAULT_WARDEN_IPC_TIMEOUT)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Envia um comando [`WardenCommand`] e retorna a [`WardenResponse`] bruta validada.
    pub async fn send_command(&self, cmd: &WardenCommand) -> Result<WardenResponse, WardenError> {
        let encoded = encode_warden_line(cmd)?;
        let timeout = self.timeout;
        let path = self.socket_path.clone();

        tokio::time::timeout(timeout, async move {
            let mut stream = UnixStream::connect(&path).await.map_err(|e| {
                WardenError::Transport(format!(
                    "falha ao conectar ao socket do Warden {}: {e}",
                    path.display()
                ))
            })?;

            stream.write_all(&encoded).await.map_err(|e| {
                WardenError::Transport(format!("falha ao enviar comando ao Warden: {e}"))
            })?;
            stream.flush().await.map_err(|e| {
                WardenError::Transport(format!("falha ao descarregar escrita IPC do Warden: {e}"))
            })?;

            let mut limited =
                BufReader::new(stream.take((MAX_WARDEN_IPC_LINE_BYTES + 1) as u64));
            let mut buf = Vec::new();
            let n = limited.read_until(b'\n', &mut buf).await.map_err(|e| {
                WardenError::Transport(format!("falha ao ler resposta IPC do Warden: {e}"))
            })?;
            if n == 0 {
                return Err(WardenError::Protocol(
                    "socket do Warden fechou conexão sem responder (fail-closed)".into(),
                ));
            }
            if n > MAX_WARDEN_IPC_LINE_BYTES || !buf.ends_with(b"\n") {
                return Err(WardenError::Protocol(format!(
                    "resposta IPC do Warden excedeu {MAX_WARDEN_IPC_LINE_BYTES} bytes ou sem delimitador '\\n'"
                )));
            }
            let line = String::from_utf8(buf).map_err(|e| {
                WardenError::Protocol(format!("UTF-8 inválido na resposta do Warden: {e}"))
            })?;
            decode_warden_line::<WardenResponse>(&line)
        })
        .await
        .map_err(|_| WardenError::Timeout)?
    }

    fn parse_u64_field(msg: &str, key: &str) -> u64 {
        let Some(idx) = msg.find(key) else {
            return 0;
        };
        let rest = &msg[idx + key.len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u64>().unwrap_or(0)
    }

    fn map_response_error(resp: &WardenResponse) -> WardenError {
        let msg = resp
            .error
            .clone()
            .unwrap_or_else(|| format!("erro fail-closed do Warden: {}", resp.code));
        match resp.code.as_str() {
            CODE_UNAUTHORIZED_PEER_UID => WardenError::UnauthorizedPeerUid {
                uid: resp.peer_uid.unwrap_or(u32::MAX),
            },
            CODE_UNAUTHORIZED_PEER_PID => WardenError::UnauthorizedPeerPid { pid: resp.peer_pid },
            CODE_OPERATOR_REQUIRED => WardenError::OperatorRoleRequired {
                uid: resp.peer_uid.unwrap_or(u32::MAX),
            },
            CODE_WORKER_CANNOT_REPORT_UNKNOWN => WardenError::WorkerCannotReportUnknown,
            CODE_UNTRUSTED_OUTCOME_ORIGIN => WardenError::UntrustedOutcomeOrigin {
                peer_role: None,
                claimed_origin: OutcomeOrigin::Warden,
            },
            CODE_ZOMBIE_BOUND_EXCEEDED => WardenError::ZombieBoundExceeded {
                age_ms: Self::parse_u64_field(&msg, "age_ms="),
                bound_ms: Self::parse_u64_field(&msg, "bound_ms="),
            },
            CODE_NON_OPERATOR_AUTHORITY_REQUIRED => {
                WardenError::NonOperatorAuthorityRequired { role: None }
            }
            CODE_INVALID_ORDER_SIGNATURE => WardenError::InvalidOrderSignature { reason: msg },
            CODE_STALE_ORDER => WardenError::StaleOrder {
                issued_at: Self::parse_u64_field(&msg, "issued_at="),
                now: Self::parse_u64_field(&msg, "now="),
                max_age_secs: Self::parse_u64_field(&msg, "max_age_secs="),
            },
            CODE_FUTURE_ORDER_TIMESTAMP => WardenError::FutureOrderTimestamp {
                issued_at: Self::parse_u64_field(&msg, "issued_at="),
                now: Self::parse_u64_field(&msg, "now="),
            },
            CODE_REPLAYED_ORDER => WardenError::ReplayedOrder { order_id: msg },
            CODE_UNAUTHORIZED_ISSUER => WardenError::UnauthorizedIssuer { issuer: msg },
            CODE_INVALID_ORDER_PAYLOAD => WardenError::InvalidOrderPayload { reason: msg },
            CODE_COG_SUBVERSION_QUARANTINED => {
                if let Some(ref transition) = resp.subversion_transition {
                    WardenError::CogSubversionQuarantined {
                        principal: transition.quarantine.principal.clone(),
                        kind: transition.quarantine.subversion_kind,
                        epoch: transition.freeze_gate_state.epoch,
                        freeze_gate_active: transition.freeze_gate_state.freeze_gate_active,
                    }
                } else {
                    WardenError::CogSubversionQuarantined {
                        principal: msg,
                        kind: CogSubversionKind::PolicyBypass,
                        epoch: 0,
                        freeze_gate_active: true,
                    }
                }
            }
            _ => WardenError::Protocol(msg),
        }
    }
}

#[async_trait]
impl WardenClient for UnixSocketWardenClient {
    async fn check_grant(
        &self,
        request: &CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError> {
        request.validate()?;
        let resp = self
            .send_command(&WardenCommand::CheckGrant(request.clone()))
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.decision.ok_or_else(|| {
            WardenError::Protocol("resposta W1 sem campo decision (fail-closed)".into())
        })
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        principal: &str,
        reason: &str,
    ) -> Result<RevokedGrantRecord, WardenError> {
        let resp = self
            .send_command(&WardenCommand::RevokeGrant {
                grant_id: grant_id.to_owned(),
                principal: principal.to_owned(),
                reason: reason.to_owned(),
            })
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.revocation.ok_or_else(|| {
            WardenError::Protocol("resposta W2 sem campo revocation (fail-closed)".into())
        })
    }

    async fn engage_halt(&self, reason: &str) -> Result<WardenHaltState, WardenError> {
        let resp = self
            .send_command(&WardenCommand::EngageHalt {
                reason: reason.to_owned(),
            })
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.state.ok_or_else(|| {
            WardenError::Protocol("resposta W3 sem campo state (fail-closed)".into())
        })
    }

    async fn reset_with_signed_order(
        &self,
        signed_order: &SignedWardenOrder,
    ) -> Result<WardenHaltState, WardenError> {
        let resp = self
            .send_command(&WardenCommand::Reset {
                signed_order: signed_order.clone(),
            })
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.state.ok_or_else(|| {
            WardenError::Protocol("resposta W4 sem campo state (fail-closed)".into())
        })
    }

    async fn record_outcome(
        &self,
        order_id: &str,
        target_address: &str,
        outcome: KillHookOutcome,
        detail: &str,
    ) -> Result<OutcomeReportRecord, WardenError> {
        let resp = self
            .send_command(&WardenCommand::RecordOutcome {
                order_id: order_id.to_owned(),
                target_address: target_address.to_owned(),
                outcome,
                origin: None,
                detail: detail.to_owned(),
            })
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.outcome_report.ok_or_else(|| {
            WardenError::Protocol("resposta W4 sem campo outcome_report (fail-closed)".into())
        })
    }

    async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
        let resp = self
            .send_command(&WardenCommand::CheckZombieBounds {})
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        Ok(0)
    }

    async fn check_zombie_bound(
        &self,
        order_id: &str,
        target_address: &str,
        age_ms: u64,
    ) -> Result<(), WardenError> {
        let resp = self
            .send_command(&WardenCommand::CheckZombieBound {
                order_id: order_id.to_owned(),
                target_address: target_address.to_owned(),
                age_ms,
            })
            .await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        Ok(())
    }

    async fn report_cog_subversion(
        &self,
        attempt: &CogSubversionAttempt,
    ) -> Result<CogSubversionTransition, WardenError> {
        attempt.validate()?;
        let resp = self
            .send_command(&WardenCommand::ReportCogSubversion(attempt.clone()))
            .await?;
        if resp.ok || resp.code != CODE_COG_SUBVERSION_QUARANTINED {
            return Err(Self::map_response_error(&resp));
        }
        let transition = resp.subversion_transition.ok_or_else(|| {
            WardenError::Protocol(
                "resposta W3 ReportCogSubversion sem campo subversion_transition (fail-closed)"
                    .into(),
            )
        })?;
        if !transition.rejected_fail_closed
            || !transition.freeze_gate_state.halted
            || !transition.freeze_gate_state.freeze_gate_active
        {
            return Err(WardenError::Protocol(
                "transição ReportCogSubversion não confirmou rejeição fail-closed e Freeze Gate ativo"
                    .into(),
            ));
        }
        Ok(transition)
    }

    async fn status(&self) -> Result<WardenHaltState, WardenError> {
        let resp = self.send_command(&WardenCommand::Status {}).await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.state.ok_or_else(|| {
            WardenError::Protocol("resposta Status sem campo state (fail-closed)".into())
        })
    }

    async fn health(&self) -> Result<WardenHaltState, WardenError> {
        let resp = self.send_command(&WardenCommand::Health {}).await?;
        if !resp.ok {
            return Err(Self::map_response_error(&resp));
        }
        resp.state.ok_or_else(|| {
            WardenError::Protocol("resposta Health sem campo state (fail-closed)".into())
        })
    }
}
