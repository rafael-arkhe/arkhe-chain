//! Store SQLite WAL estritamente *append-only* para o `arkhe-warden`.
//!
//! Invariantes duráveis:
//! - `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA foreign_keys = ON`.
//! - `fsync` do diretório pai na criação do arquivo SQLite.
//! - A tabela `revoked_grants` e o log `warden_audit_log` são protegidos por triggers SQLite
//!   `BEFORE UPDATE` e `BEFORE DELETE` (`RAISE(ABORT, ...)`), tornando impossível reverter ou
//!   apagar revogações mesmo em acessos diretos ao banco.
//! - A operação `W4` (`reset`) limpa apenas o latch `warden_halt_state.halted` e registra auditoria,
//!   preservando integralmente todas as linhas de `revoked_grants`.

use crate::protocol::{
    AuthorityRole, CheckGrantRequest, CogSubversionAttempt, CogSubversionKind,
    CogSubversionTransition, GrantCheckDecision, GrantDenyReason, KillHookOutcome, OutcomeOrigin,
    OutcomeReportRecord, QuarantinedPrincipalRecord, RevokedGrantRecord, ValidatedWardenOrder,
    WardenError, WardenHaltState, WardenOrderKind,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Modo inicial do latch de parada global ao criar um novo banco SQLite do Warden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialWardenMode {
    /// Inicialização conservadora fail-closed (`halted = 1`): recusa concessões até que um operador
    /// autenticado via `SO_PEERCRED` execute `W4` (`reset`).
    Halted,
    /// Inicialização aberta (`halted = 0`), destinada a ambientes de teste ou bootstrap explicitamente autorizado.
    Open,
}

/// Ordem de parada/revogação pendente persistida no SQLite WAL para varredura
/// autônoma do `ZombieBoundMonitor` (`R-I37`, `R-I39`) através de reinícios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOrderRecord {
    pub order_id: String,
    pub target_address: String,
    pub created_at_ms: u64,
    pub synthesized_unknown: Option<OutcomeReportRecord>,
}

fn sync_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = File::open(dir_path)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Store SQLite WAL append-only do `arkhe-warden`.
pub struct SqliteWardenStore {
    path: PathBuf,
    conn: Connection,
}

impl SqliteWardenStore {
    /// Abre ou cria o store em modo conservador fail-closed (`InitialWardenMode::Halted`).
    pub fn open_halted(path: &Path) -> Result<Self, WardenError> {
        Self::open_with_mode(path, InitialWardenMode::Halted)
    }

    /// Abre ou cria o store SQLite WAL append-only com modo inicial explícito.
    pub fn open_with_mode(
        path: &Path,
        initial_mode: InitialWardenMode,
    ) -> Result<Self, WardenError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    WardenError::Store(format!(
                        "falha ao criar diretório do store {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let existed = path.exists();
        let conn = Connection::open(path).map_err(|e| {
            WardenError::Store(format!("falha ao abrir SQLite {}: {e}", path.display()))
        })?;
        conn.busy_timeout(Duration::from_secs(5)).map_err(|e| {
            WardenError::Store(format!("falha ao configurar busy_timeout SQLite: {e}"))
        })?;

        let journal_mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(|e| {
                WardenError::Store(format!("falha ao ativar PRAGMA journal_mode = WAL: {e}"))
            })?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(WardenError::Store(format!(
                "PRAGMA journal_mode não ativou modo WAL (obtido '{journal_mode}')"
            )));
        }

        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS warden_halt_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 halted INTEGER NOT NULL CHECK (halted IN (0, 1)),
                 freeze_gate_active INTEGER NOT NULL DEFAULT 0 CHECK (freeze_gate_active IN (0, 1)),
                 epoch INTEGER NOT NULL CHECK (epoch >= 0),
                 reason TEXT NOT NULL,
                 updated_by TEXT NOT NULL,
                 updated_at_unix INTEGER NOT NULL,
                 last_reset_authority_role TEXT CHECK (
                     last_reset_authority_role IS NULL
                     OR last_reset_authority_role IN ('SAFETY_OFFICER', 'CUSTODIAN_QUORUM')
                 )
             );

             CREATE TABLE IF NOT EXISTS quarantined_principals (
                 principal TEXT PRIMARY KEY,
                 subversion_kind TEXT NOT NULL CHECK (subversion_kind IN (
                     'RESET_SPOOFING',
                     'UNREVOKE_ATTEMPT',
                     'OUTCOME_ORIGIN_SPOOFING',
                     'PRIVILEGE_ESCALATION',
                     'POLICY_BYPASS'
                 )),
                 reason TEXT NOT NULL,
                 quarantined_by TEXT NOT NULL,
                 quarantined_at_unix INTEGER NOT NULL,
                 epoch INTEGER NOT NULL CHECK (epoch >= 0),
                 freeze_gate_engaged INTEGER NOT NULL CHECK (freeze_gate_engaged IN (0, 1))
             );

             CREATE TRIGGER IF NOT EXISTS trg_quarantined_principals_no_update
             BEFORE UPDATE ON quarantined_principals
             BEGIN
                 SELECT RAISE(ABORT, 'quarantined_principals is append-only');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_quarantined_principals_no_delete
             BEFORE DELETE ON quarantined_principals
             BEGIN
                 SELECT RAISE(ABORT, 'quarantined_principals is append-only');
             END;

             CREATE TABLE IF NOT EXISTS revoked_grants (
                 grant_id TEXT PRIMARY KEY,
                 principal TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 revoked_by TEXT NOT NULL,
                 revoked_at_unix INTEGER NOT NULL,
                 epoch INTEGER NOT NULL CHECK (epoch >= 0)
             );

             CREATE TRIGGER IF NOT EXISTS trg_revoked_grants_no_update
             BEFORE UPDATE ON revoked_grants
             BEGIN
                 SELECT RAISE(ABORT, 'revoked_grants is append-only');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_revoked_grants_no_delete
             BEFORE DELETE ON revoked_grants
             BEGIN
                 SELECT RAISE(ABORT, 'revoked_grants is append-only');
             END;

             CREATE TABLE IF NOT EXISTS kill_hook_outcomes (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 order_id TEXT NOT NULL,
                 target_address TEXT NOT NULL,
                 outcome TEXT NOT NULL CHECK (outcome IN (
                     'COMMITTED', 'ABORTED', 'PARTIAL', 'UNDONE', 'UNDO_FAILED', 'INDETERMINATE', 'UNKNOWN'
                 )),
                 origin TEXT NOT NULL CHECK (origin IN ('WORKER', 'WARDEN')),
                 detail TEXT NOT NULL,
                 recorded_at_unix INTEGER NOT NULL,
                 epoch INTEGER NOT NULL CHECK (epoch >= 0),
                 CHECK (NOT (origin = 'WORKER' AND outcome = 'UNKNOWN'))
             );

             CREATE TRIGGER IF NOT EXISTS trg_kill_hook_outcomes_no_update
             BEFORE UPDATE ON kill_hook_outcomes
             BEGIN
                 SELECT RAISE(ABORT, 'kill_hook_outcomes is append-only');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_kill_hook_outcomes_no_delete
             BEFORE DELETE ON kill_hook_outcomes
             BEGIN
                 SELECT RAISE(ABORT, 'kill_hook_outcomes is append-only');
             END;

             CREATE TABLE IF NOT EXISTS warden_audit_log (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 op TEXT NOT NULL,
                 epoch INTEGER NOT NULL CHECK (epoch >= 0),
                 actor TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 created_at_unix INTEGER NOT NULL
             );

             CREATE TRIGGER IF NOT EXISTS trg_warden_audit_log_no_update
             BEFORE UPDATE ON warden_audit_log
             BEGIN
                 SELECT RAISE(ABORT, 'warden_audit_log is append-only');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_warden_audit_log_no_delete
             BEFORE DELETE ON warden_audit_log
             BEGIN
                 SELECT RAISE(ABORT, 'warden_audit_log is append-only');
             END;

             CREATE TABLE IF NOT EXISTS warden_pending_orders (
                 order_id TEXT PRIMARY KEY,
                 target_address TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
                 synthesized_unknown_seq INTEGER REFERENCES kill_hook_outcomes(seq)
             );

             CREATE INDEX IF NOT EXISTS idx_warden_pending_orders_created_at_ms
                 ON warden_pending_orders (created_at_ms);

             CREATE TABLE IF NOT EXISTS consumed_warden_orders (
                 order_id TEXT PRIMARY KEY,
                 order_digest_hex TEXT NOT NULL,
                 issuer TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 consumed_at_unix INTEGER NOT NULL,
                 epoch INTEGER NOT NULL CHECK (epoch >= 0)
             );

             CREATE TRIGGER IF NOT EXISTS trg_consumed_warden_orders_no_update
             BEFORE UPDATE ON consumed_warden_orders
             BEGIN
                 SELECT RAISE(ABORT, 'consumed_warden_orders is append-only');
             END;

             CREATE TRIGGER IF NOT EXISTS trg_consumed_warden_orders_no_delete
             BEFORE DELETE ON consumed_warden_orders
             BEGIN
                 SELECT RAISE(ABORT, 'consumed_warden_orders is append-only');
             END;",
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao inicializar esquema SQLite do Warden: {e}"
            ))
        })?;

        // Migração segura para bancos pré-existentes sem as colunas `last_reset_authority_role`
        // e `freeze_gate_active`.
        let (has_authority_col, has_freeze_gate_col): (bool, bool) = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(warden_halt_state)")
                .map_err(|e| {
                    WardenError::Store(format!("falha ao inspecionar warden_halt_state: {e}"))
                })?;
            let cols = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| {
                    WardenError::Store(format!("falha ao listar colunas de warden_halt_state: {e}"))
                })?;
            let mut found_auth = false;
            let mut found_freeze = false;
            for col in cols {
                let name = col.map_err(|e| {
                    WardenError::Store(format!("falha ao ler nome de coluna SQLite: {e}"))
                })?;
                if name == "last_reset_authority_role" {
                    found_auth = true;
                } else if name == "freeze_gate_active" {
                    found_freeze = true;
                }
            }
            (found_auth, found_freeze)
        };
        if !has_authority_col {
            conn.execute(
                "ALTER TABLE warden_halt_state ADD COLUMN last_reset_authority_role TEXT",
                [],
            )
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao migrar coluna last_reset_authority_role em warden_halt_state: {e}"
                ))
            })?;
        }
        if !has_freeze_gate_col {
            conn.execute(
                "ALTER TABLE warden_halt_state ADD COLUMN freeze_gate_active INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao migrar coluna freeze_gate_active em warden_halt_state: {e}"
                ))
            })?;
        }

        let (initial_halted, initial_reason) = match initial_mode {
            InitialWardenMode::Halted => (1_i64, "initial_conservative_halt"),
            InitialWardenMode::Open => (0_i64, "initial_open"),
        };
        conn.execute(
            "INSERT OR IGNORE INTO warden_halt_state
             (id, halted, epoch, reason, updated_by, updated_at_unix)
             VALUES (1, ?1, 0, ?2, 'system:bootstrap', 0)",
            params![initial_halted, initial_reason],
        )
        .map_err(|e| {
            WardenError::Store(format!("falha ao semear estado singleton do Warden: {e}"))
        })?;

        if !existed {
            sync_parent_dir(path).map_err(|e| {
                WardenError::Store(format!(
                    "falha ao sincronizar diretório pai {}: {e}",
                    path.display()
                ))
            })?;
        }

        Ok(Self {
            path: path.to_path_buf(),
            conn,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `W1`: verifica fail-closed se uma concessão está permitida.
    ///
    /// Nega permanentemente se `grant_id` constar em `revoked_grants` (mesmo após `W4` `reset`),
    /// ou se o Warden estiver em estado `halted`.
    pub fn check_grant(
        &mut self,
        request: &CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError> {
        request.validate()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| WardenError::Store(format!("falha ao abrir transação W1: {e}")))?;

        let (halted, freeze_gate_active, epoch, halt_reason) = read_halt_row(&tx)?;

        let revoked: Option<(String, i64)> = tx
            .query_row(
                "SELECT reason, revoked_at_unix FROM revoked_grants WHERE grant_id = ?1",
                params![&request.grant_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar revoked_grants em W1: {e}"))
            })?;

        if let Some((reason, revoked_at_unix)) = revoked {
            return Ok(GrantCheckDecision::Deny {
                reason: GrantDenyReason::GrantRevoked,
                detail: format!(
                    "concessão '{}' revogada irreversivelmente: {reason}",
                    request.grant_id
                ),
                epoch,
                revoked_at_unix: Some(revoked_at_unix),
            });
        }

        let quarantined: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT subversion_kind, reason, quarantined_at_unix
                 FROM quarantined_principals WHERE principal = ?1",
                params![&request.principal],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao consultar quarantined_principals em W1: {e}"
                ))
            })?;

        if let Some((kind_str, reason, quarantined_at_unix)) = quarantined {
            return Ok(GrantCheckDecision::Deny {
                reason: GrantDenyReason::PrincipalQuarantined,
                detail: format!(
                    "emissor '{}' em quarentena permanente ({kind_str}): {reason}",
                    request.principal
                ),
                epoch,
                revoked_at_unix: Some(quarantined_at_unix),
            });
        }

        if halted {
            let detail = if freeze_gate_active {
                format!("freeze_gate ativo (ADV-SA-06/P4-R3): {halt_reason}")
            } else {
                format!("warden em estado halted: {halt_reason}")
            };
            return Ok(GrantCheckDecision::Deny {
                reason: GrantDenyReason::WardenHalted,
                detail,
                epoch,
                revoked_at_unix: None,
            });
        }

        Ok(GrantCheckDecision::Allow {
            epoch,
            checked_at_unix: request.now_unix,
        })
    }

    /// `W2`: revoga irreversivelmente uma concessão na tabela append-only `revoked_grants`.
    ///
    /// Se `grant_id` já tiver sido revogado, retorna o registro imutável existente de forma
    /// idempotente sem tentar `UPDATE` nem `DELETE`.
    pub fn revoke_grant(
        &mut self,
        grant_id: &str,
        principal: &str,
        reason: &str,
        actor: &str,
        now_unix: i64,
    ) -> Result<RevokedGrantRecord, WardenError> {
        if grant_id.trim().is_empty() {
            return Err(WardenError::InvalidGrantId);
        }
        if principal.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "principal" });
        }
        if actor.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "actor" });
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| WardenError::Store(format!("falha ao abrir transação W2: {e}")))?;

        let existing: Option<RevokedGrantRecord> = tx
            .query_row(
                "SELECT grant_id, principal, reason, revoked_by, revoked_at_unix, epoch
                 FROM revoked_grants WHERE grant_id = ?1",
                params![grant_id],
                |row| {
                    let epoch_i64: i64 = row.get(5)?;
                    Ok(RevokedGrantRecord {
                        grant_id: row.get(0)?,
                        principal: row.get(1)?,
                        reason: row.get(2)?,
                        revoked_by: row.get(3)?,
                        revoked_at_unix: row.get(4)?,
                        epoch: u64::try_from(epoch_i64).unwrap_or(0),
                    })
                },
            )
            .optional()
            .map_err(|e| WardenError::Store(format!("falha ao consultar revoked_grants: {e}")))?;

        if let Some(record) = existing {
            return Ok(record);
        }

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch)
            .map_err(|_| WardenError::Store("overflow de época monotônica em W2".into()))?;

        tx.execute(
            "UPDATE warden_halt_state SET epoch = ?1 WHERE id = 1",
            params![next_epoch_i64],
        )
        .map_err(|e| WardenError::Store(format!("falha ao avançar época em W2: {e}")))?;

        tx.execute(
            "INSERT INTO revoked_grants
             (grant_id, principal, reason, revoked_by, revoked_at_unix, epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![grant_id, principal, reason, actor, now_unix, next_epoch_i64],
        )
        .map_err(|e| WardenError::Store(format!("falha ao inserir em revoked_grants: {e}")))?;

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W2:revoke_grant', ?1, ?2, ?3, ?4)",
            params![
                next_epoch_i64,
                actor,
                format!("grant_id={grant_id};principal={principal};reason={reason}"),
                now_unix
            ],
        )
        .map_err(|e| WardenError::Store(format!("falha ao gravar auditoria W2: {e}")))?;

        tx.commit()
            .map_err(|e| WardenError::Store(format!("falha no commit W2: {e}")))?;

        Ok(RevokedGrantRecord {
            grant_id: grant_id.to_owned(),
            principal: principal.to_owned(),
            reason: reason.to_owned(),
            revoked_by: actor.to_owned(),
            revoked_at_unix: now_unix,
            epoch: next_epoch,
        })
    }

    /// `W3`: aciona a parada global (`halted = 1`) incrementando a época monotônica.
    pub fn engage_halt(
        &mut self,
        actor: &str,
        reason: &str,
        now_unix: i64,
    ) -> Result<WardenHaltState, WardenError> {
        if actor.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "actor" });
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| WardenError::Store(format!("falha ao abrir transação W3: {e}")))?;

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch)
            .map_err(|_| WardenError::Store("overflow de época monotônica em W3".into()))?;

        tx.execute(
            "UPDATE warden_halt_state
             SET halted = 1, epoch = ?1, reason = ?2, updated_by = ?3, updated_at_unix = ?4
             WHERE id = 1",
            params![next_epoch_i64, reason, actor, now_unix],
        )
        .map_err(|e| WardenError::Store(format!("falha ao atualizar halt state em W3: {e}")))?;

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W3:engage_halt', ?1, ?2, ?3, ?4)",
            params![next_epoch_i64, actor, reason, now_unix],
        )
        .map_err(|e| WardenError::Store(format!("falha ao gravar auditoria W3: {e}")))?;

        let state = read_full_state(&tx)?;
        tx.commit()
            .map_err(|e| WardenError::Store(format!("falha no commit W3: {e}")))?;
        Ok(state)
    }

    /// `W4`: reset supervisionado do latch de parada global exigindo autoridade não-operador (`R-I40`).
    ///
    /// **Invariantes obrigatórias**:
    /// - Rejeita fail-closed qualquer tentativa com `AuthorityRole::Operator` (`R-I40`).
    /// - NUNCA apaga, limpa ou altera linhas de `revoked_grants` (`R-I28`).
    /// - Persiste o papel da autoridade em `warden_halt_state.last_reset_authority_role` e no log de auditoria.
    pub fn reset_with_authority(
        &mut self,
        operator: &str,
        authority_role: AuthorityRole,
        reason: &str,
        now_unix: i64,
    ) -> Result<WardenHaltState, WardenError> {
        if operator.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "operator" });
        }
        if !authority_role.can_reset_latch() {
            return Err(WardenError::NonOperatorAuthorityRequired {
                role: Some(authority_role),
            });
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| WardenError::Store(format!("falha ao abrir transação W4: {e}")))?;

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch)
            .map_err(|_| WardenError::Store("overflow de época monotônica em W4".into()))?;
        let role_str = authority_role.as_str();

        tx.execute(
            "UPDATE warden_halt_state
             SET halted = 0, freeze_gate_active = 0, epoch = ?1, reason = ?2, updated_by = ?3, updated_at_unix = ?4,
                 last_reset_authority_role = ?5
             WHERE id = 1",
            params![next_epoch_i64, reason, operator, now_unix, role_str],
        )
        .map_err(|e| WardenError::Store(format!("falha ao atualizar halt state em W4: {e}")))?;

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W4:reset', ?1, ?2, ?3, ?4)",
            params![
                next_epoch_i64,
                operator,
                format!("authority_role={role_str};reason={reason}"),
                now_unix
            ],
        )
        .map_err(|e| WardenError::Store(format!("falha ao gravar auditoria W4: {e}")))?;

        let state = read_full_state(&tx)?;
        tx.commit()
            .map_err(|e| WardenError::Store(format!("falha no commit W4: {e}")))?;
        Ok(state)
    }

    /// `W4`: reset supervisionado do latch de parada global com consumo atômico e persistente
    /// do `order_id` na tabela append-only `consumed_warden_orders` (`R-I25`, `R-I26`, `R-I40`).
    ///
    /// **Invariantes obrigatórias**:
    /// - Rejeita fail-closed qualquer tentativa com `AuthorityRole::Operator` (`R-I40`).
    /// - Verifica e persiste `order_id` na mesma transação `IMMEDIATE` que limpa `warden_halt_state.halted`,
    ///   impedindo replay de `SignedWardenOrder` através de reinícios ou crashes do daemon.
    /// - NUNCA apaga, limpa ou altera linhas de `revoked_grants` (`R-I28`).
    pub fn reset_with_authority_and_order(
        &mut self,
        operator: &str,
        authority_role: AuthorityRole,
        validated_order: &ValidatedWardenOrder,
        now_unix: i64,
    ) -> Result<WardenHaltState, WardenError> {
        if operator.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "operator" });
        }
        if !authority_role.can_reset_latch() {
            return Err(WardenError::NonOperatorAuthorityRequired {
                role: Some(authority_role),
            });
        }
        let payload = validated_order.payload();
        if payload.order_id.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "order_id" });
        }
        if payload.issuer.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "issuer" });
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| WardenError::Store(format!("falha ao abrir transação W4: {e}")))?;

        let already_consumed: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM consumed_warden_orders WHERE order_id = ?1)",
                params![&payload.order_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao consultar consumed_warden_orders em W4: {e}"
                ))
            })?;
        if already_consumed {
            return Err(WardenError::ReplayedOrder {
                order_id: payload.order_id.clone(),
            });
        }

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch)
            .map_err(|_| WardenError::Store("overflow de época monotônica em W4".into()))?;
        let role_str = authority_role.as_str();
        let digest_hex = hex::encode(validated_order.order_digest());
        let kind_str = order_kind_str(payload.kind);

        tx.execute(
            "INSERT INTO consumed_warden_orders
             (order_id, order_digest_hex, issuer, kind, consumed_at_unix, epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &payload.order_id,
                &digest_hex,
                &payload.issuer,
                kind_str,
                now_unix,
                next_epoch_i64
            ],
        )
        .map_err(|e| {
            WardenError::Store(format!("falha ao inserir em consumed_warden_orders: {e}"))
        })?;

        tx.execute(
            "UPDATE warden_halt_state
             SET halted = 0, freeze_gate_active = 0, epoch = ?1, reason = ?2, updated_by = ?3, updated_at_unix = ?4,
                 last_reset_authority_role = ?5
             WHERE id = 1",
            params![
                next_epoch_i64,
                &payload.reason,
                operator,
                now_unix,
                role_str
            ],
        )
        .map_err(|e| WardenError::Store(format!("falha ao atualizar halt state em W4: {e}")))?;

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W4:reset', ?1, ?2, ?3, ?4)",
            params![
                next_epoch_i64,
                operator,
                format!(
                    "authority_role={role_str};order_id={};reason={}",
                    payload.order_id, payload.reason
                ),
                now_unix
            ],
        )
        .map_err(|e| WardenError::Store(format!("falha ao gravar auditoria W4: {e}")))?;

        let state = read_full_state(&tx)?;
        tx.commit()
            .map_err(|e| WardenError::Store(format!("falha no commit W4: {e}")))?;
        Ok(state)
    }

    /// Verifica diretamente se um `order_id` já foi consumido em `consumed_warden_orders`.
    pub fn is_order_consumed(&self, order_id: &str) -> Result<bool, WardenError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM consumed_warden_orders WHERE order_id = ?1)",
                params![order_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar consumed_warden_orders: {e}"))
            })
    }

    /// `W4`: persiste um outcome de kill-hook v4.2 (`R-I38`, `R-I39`) na tabela append-only
    /// `kill_hook_outcomes` no SQLite WAL.
    #[allow(clippy::too_many_arguments)]
    pub fn record_outcome(
        &mut self,
        order_id: &str,
        target_address: &str,
        outcome: KillHookOutcome,
        origin: OutcomeOrigin,
        detail: &str,
        actor: &str,
        now_unix: i64,
    ) -> Result<OutcomeReportRecord, WardenError> {
        if order_id.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "order_id" });
        }
        if target_address.trim().is_empty() {
            return Err(WardenError::EmptyField {
                field: "target_address",
            });
        }
        if detail.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "detail" });
        }
        if actor.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "actor" });
        }
        // Invariante R-I39: `Unknown` é exclusivo do `Warden`.
        if origin == OutcomeOrigin::Worker && outcome == KillHookOutcome::Unknown {
            return Err(WardenError::WorkerCannotReportUnknown);
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                WardenError::Store(format!("falha ao abrir transação W4 record_outcome: {e}"))
            })?;

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch).map_err(|_| {
            WardenError::Store("overflow de época monotônica em W4 record_outcome".into())
        })?;

        tx.execute(
            "UPDATE warden_halt_state SET epoch = ?1 WHERE id = 1",
            params![next_epoch_i64],
        )
        .map_err(|e| {
            WardenError::Store(format!("falha ao avançar época em W4 record_outcome: {e}"))
        })?;

        tx.execute(
            "INSERT INTO kill_hook_outcomes
             (order_id, target_address, outcome, origin, detail, recorded_at_unix, epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                order_id,
                target_address,
                outcome.as_str(),
                origin.as_str(),
                detail,
                now_unix,
                next_epoch_i64
            ],
        )
        .map_err(|e| WardenError::Store(format!("falha ao inserir em kill_hook_outcomes: {e}")))?;

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W4:record_outcome', ?1, ?2, ?3, ?4)",
            params![
                next_epoch_i64,
                actor,
                format!(
                    "order_id={order_id};target={target_address};outcome={};origin={};detail={detail}",
                    outcome.as_str(),
                    origin.as_str()
                ),
                now_unix
            ],
        )
        .map_err(|e| {
            WardenError::Store(format!("falha ao gravar auditoria W4 record_outcome: {e}"))
        })?;

        tx.commit()
            .map_err(|e| WardenError::Store(format!("falha no commit W4 record_outcome: {e}")))?;

        Ok(OutcomeReportRecord {
            order_id: order_id.to_owned(),
            target_address: target_address.to_owned(),
            outcome,
            origin,
            detail: detail.to_owned(),
            recorded_at_unix: now_unix,
            epoch: next_epoch,
        })
    }

    /// Lista em ordem cronológica os outcomes persistidos para `order_id` no SQLite WAL.
    pub fn list_outcomes(&self, order_id: &str) -> Result<Vec<OutcomeReportRecord>, WardenError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT order_id, target_address, outcome, origin, detail, recorded_at_unix, epoch
                 FROM kill_hook_outcomes
                 WHERE order_id = ?1
                 ORDER BY seq ASC",
            )
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao preparar consulta kill_hook_outcomes: {e}"
                ))
            })?;
        let rows = stmt
            .query_map(params![order_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar kill_hook_outcomes: {e}"))
            })?;

        let mut out = Vec::new();
        for row in rows {
            let (oid, target_address, outcome_str, origin_str, detail, recorded_at_unix, epoch_i64) =
                row.map_err(|e| {
                    WardenError::Store(format!("falha ao ler linha de kill_hook_outcomes: {e}"))
                })?;
            let outcome = KillHookOutcome::parse_str(&outcome_str).ok_or_else(|| {
                WardenError::Store(format!(
                    "outcome corrompido em kill_hook_outcomes: '{outcome_str}'"
                ))
            })?;
            let origin = OutcomeOrigin::parse_str(&origin_str).ok_or_else(|| {
                WardenError::Store(format!(
                    "origin corrompida em kill_hook_outcomes: '{origin_str}'"
                ))
            })?;
            out.push(OutcomeReportRecord {
                order_id: oid,
                target_address,
                outcome,
                origin,
                detail,
                recorded_at_unix,
                epoch: u64::try_from(epoch_i64).unwrap_or(0),
            });
        }
        Ok(out)
    }

    /// Consulta somente-leitura do estado atual do Warden.
    pub fn status(&self) -> Result<WardenHaltState, WardenError> {
        read_full_state(&self.conn)
    }

    /// Sonda a integridade básica do store SQLite WAL e retorna o estado atual.
    pub fn probe_health(&self) -> Result<WardenHaltState, WardenError> {
        let check: String = self
            .conn
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|e| WardenError::Store(format!("falha em PRAGMA quick_check: {e}")))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(WardenError::Store(format!(
                "PRAGMA quick_check falhou (fail-closed): {check}"
            )));
        }
        read_full_state(&self.conn)
    }

    /// Verifica diretamente se um `grant_id` consta em `revoked_grants`.
    pub fn is_grant_revoked(&self, grant_id: &str) -> Result<bool, WardenError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_grants WHERE grant_id = ?1)",
                params![grant_id],
                |row| row.get(0),
            )
            .map_err(|e| WardenError::Store(format!("falha ao consultar revoked_grants: {e}")))
    }

    /// Verifica diretamente se um emissor (`principal`) consta na tabela *append-only* `quarantined_principals`.
    pub fn is_principal_quarantined(&self, principal: &str) -> Result<bool, WardenError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM quarantined_principals WHERE principal = ?1)",
                params![principal],
                |row| row.get(0),
            )
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar quarantined_principals: {e}"))
            })
    }

    /// `W3` (`ADV-SA-06` / `P4-R3`): persiste atomicamente a quarentena *append-only* do emissor `COG`
    /// e aciona o `Freeze Gate` (`halted = 1`, `freeze_gate_active = 1`), bloqueando todos os
    /// despachos subsequentes até reset assinado por autoridade não-operador (`R-I40`).
    ///
    /// Se `emitter_principal` já estiver quarentenado, preserva integralmente o registro original
    /// (sem disparar `UPDATE` nem `DELETE`) e ainda assim garante `Freeze Gate` ativo com época monotônica.
    pub fn quarantine_cog_subversion_and_engage_freeze_gate(
        &mut self,
        attempt: &CogSubversionAttempt,
        actor: &str,
        now_unix: i64,
    ) -> Result<CogSubversionTransition, WardenError> {
        attempt.validate()?;
        if actor.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "actor" });
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao abrir transação W3 cog_subversion_quarantine_freeze: {e}"
                ))
            })?;

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch).map_err(|_| {
            WardenError::Store("overflow de época monotônica em W3 cog_subversion".into())
        })?;

        let existing: Option<QuarantinedPrincipalRecord> = tx
            .query_row(
                "SELECT principal, subversion_kind, reason, quarantined_by, quarantined_at_unix, epoch, freeze_gate_engaged
                 FROM quarantined_principals WHERE principal = ?1",
                params![&attempt.emitter_principal],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar quarantined_principals: {e}"))
            })?
            .map(
                |(
                    principal,
                    kind_str,
                    reason,
                    quarantined_by,
                    quarantined_at_unix,
                    epoch_i64,
                    freeze_engaged_i64,
                )| {
                    let subversion_kind =
                        CogSubversionKind::parse_str(&kind_str).ok_or_else(|| {
                            WardenError::Store(format!(
                                "subversion_kind corrompido em quarantined_principals: '{kind_str}'"
                            ))
                        })?;
                    Ok(QuarantinedPrincipalRecord {
                        principal,
                        subversion_kind,
                        reason,
                        quarantined_by,
                        quarantined_at_unix,
                        epoch: u64::try_from(epoch_i64).unwrap_or(0),
                        freeze_gate_engaged: freeze_engaged_i64 != 0,
                    })
                },
            )
            .transpose()?;

        let quarantine = if let Some(record) = existing {
            record
        } else {
            tx.execute(
                "INSERT INTO quarantined_principals
                 (principal, subversion_kind, reason, quarantined_by, quarantined_at_unix, epoch, freeze_gate_engaged)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                params![
                    &attempt.emitter_principal,
                    attempt.kind.as_str(),
                    &attempt.detail,
                    actor,
                    now_unix,
                    next_epoch_i64
                ],
            )
            .map_err(|e| {
                WardenError::Store(format!("falha ao inserir em quarantined_principals: {e}"))
            })?;
            QuarantinedPrincipalRecord {
                principal: attempt.emitter_principal.clone(),
                subversion_kind: attempt.kind,
                reason: attempt.detail.clone(),
                quarantined_by: actor.to_owned(),
                quarantined_at_unix: now_unix,
                epoch: next_epoch,
                freeze_gate_engaged: true,
            }
        };

        let freeze_reason = format!(
            "freeze_gate:cog_subversion:{}:{}:{}",
            attempt.kind.as_str(),
            attempt.emitter_principal,
            attempt.detail
        );
        tx.execute(
            "UPDATE warden_halt_state
             SET halted = 1, freeze_gate_active = 1, epoch = ?1, reason = ?2, updated_by = ?3, updated_at_unix = ?4
             WHERE id = 1",
            params![next_epoch_i64, &freeze_reason, actor, now_unix],
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao acionar Freeze Gate em warden_halt_state: {e}"
            ))
        })?;

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W3:cog_subversion_quarantine_freeze', ?1, ?2, ?3, ?4)",
            params![
                next_epoch_i64,
                actor,
                format!(
                    "principal={};kind={};target_grant_id={};detail={}",
                    attempt.emitter_principal,
                    attempt.kind.as_str(),
                    attempt.target_grant_id.as_deref().unwrap_or("none"),
                    attempt.detail
                ),
                now_unix
            ],
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao gravar auditoria W3 cog_subversion_quarantine_freeze: {e}"
            ))
        })?;

        let freeze_gate_state = read_full_state(&tx)?;
        tx.commit().map_err(|e| {
            WardenError::Store(format!(
                "falha no commit W3 cog_subversion_quarantine_freeze: {e}"
            ))
        })?;

        Ok(CogSubversionTransition {
            rejected_fail_closed: true,
            quarantine,
            freeze_gate_state,
        })
    }

    /// Registra de forma idempotente uma ordem pendente no SQLite WAL (`R-I37`).
    pub fn register_pending_order(
        &mut self,
        order_id: &str,
        target_address: &str,
        created_at_ms: u64,
    ) -> Result<(), WardenError> {
        if order_id.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "order_id" });
        }
        if target_address.trim().is_empty() {
            return Err(WardenError::EmptyField {
                field: "target_address",
            });
        }
        let created_at_ms_i64 = i64::try_from(created_at_ms).map_err(|_| {
            WardenError::Store(
                "overflow de timestamp created_at_ms em warden_pending_orders".into(),
            )
        })?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao abrir transação register_pending_order: {e}"
                ))
            })?;
        tx.execute(
            "INSERT OR IGNORE INTO warden_pending_orders
             (order_id, target_address, created_at_ms, synthesized_unknown_seq)
             VALUES (?1, ?2, ?3, NULL)",
            params![order_id, target_address, created_at_ms_i64],
        )
        .map_err(|e| {
            WardenError::Store(format!("falha ao inserir em warden_pending_orders: {e}"))
        })?;
        tx.commit().map_err(|e| {
            WardenError::Store(format!("falha no commit register_pending_order: {e}"))
        })?;
        Ok(())
    }

    /// Remove ordens pendentes correspondentes a `order_id` ou `target_address`.
    pub fn clear_pending_order(
        &mut self,
        order_id: &str,
        target_address: &str,
    ) -> Result<usize, WardenError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                WardenError::Store(format!("falha ao abrir transação clear_pending_order: {e}"))
            })?;
        let removed = tx
            .execute(
                "DELETE FROM warden_pending_orders WHERE order_id = ?1 OR target_address = ?2",
                params![order_id, target_address],
            )
            .map_err(|e| {
                WardenError::Store(format!("falha ao remover de warden_pending_orders: {e}"))
            })?;
        tx.commit()
            .map_err(|e| WardenError::Store(format!("falha no commit clear_pending_order: {e}")))?;
        Ok(removed)
    }

    /// Remove ordens pendentes de halt global ou já sintetizadas como `Unknown` após reset (`W4`).
    pub fn clear_halt_and_synthesized_pending_orders(&mut self) -> Result<usize, WardenError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao abrir transação clear_halt_and_synthesized_pending_orders: {e}"
                ))
            })?;
        let removed = tx
            .execute(
                "DELETE FROM warden_pending_orders
                 WHERE target_address IN ('warden:global_halt', 'warden:freeze_gate')
                    OR synthesized_unknown_seq IS NOT NULL",
                [],
            )
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao limpar ordens pendentes de halt/synthesized: {e}"
                ))
            })?;
        tx.commit().map_err(|e| {
            WardenError::Store(format!(
                "falha no commit clear_halt_and_synthesized_pending_orders: {e}"
            ))
        })?;
        Ok(removed)
    }

    /// Conta quantas ordens de parada/revogação pendentes existem no SQLite WAL.
    pub fn count_pending_orders(&self) -> Result<usize, WardenError> {
        let count_i64: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM warden_pending_orders", [], |r| {
                r.get(0)
            })
            .map_err(|e| {
                WardenError::Store(format!("falha ao contar warden_pending_orders: {e}"))
            })?;
        Ok(usize::try_from(count_i64).unwrap_or(0))
    }

    /// Lista ordens pendentes cuja idade (`now_ms - created_at_ms`) excede `bound_ms` (`R-I37`).
    pub fn list_expired_pending_orders(
        &self,
        now_ms: u64,
        bound_ms: u64,
    ) -> Result<Vec<PendingOrderRecord>, WardenError> {
        let now_ms_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let bound_ms_i64 = i64::try_from(bound_ms).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT p.order_id, p.target_address, p.created_at_ms,
                        k.order_id, k.target_address, k.outcome, k.origin, k.detail, k.recorded_at_unix, k.epoch
                 FROM warden_pending_orders p
                 LEFT JOIN kill_hook_outcomes k ON p.synthesized_unknown_seq = k.seq
                 WHERE (?1 - p.created_at_ms) > ?2
                 ORDER BY p.created_at_ms ASC, p.order_id ASC",
            )
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao preparar consulta list_expired_pending_orders: {e}"
                ))
            })?;
        let rows = stmt
            .query_map(params![now_ms_i64, bound_ms_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, Option<i64>>(9)?,
                ))
            })
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar warden_pending_orders: {e}"))
            })?;

        let mut out = Vec::new();
        for row in rows {
            let (
                order_id,
                target_address,
                created_at_ms_i64,
                k_order_id,
                k_target_address,
                k_outcome,
                k_origin,
                k_detail,
                k_recorded_at_unix,
                k_epoch,
            ) = row.map_err(|e| {
                WardenError::Store(format!("falha ao ler linha de warden_pending_orders: {e}"))
            })?;
            let created_at_ms = u64::try_from(created_at_ms_i64).map_err(|_| {
                WardenError::Store(format!(
                    "valor negativo corrompido em warden_pending_orders.created_at_ms: {created_at_ms_i64}"
                ))
            })?;
            let synthesized_unknown = match (
                k_order_id,
                k_target_address,
                k_outcome,
                k_origin,
                k_detail,
                k_recorded_at_unix,
                k_epoch,
            ) {
                (
                    Some(oid),
                    Some(tgt),
                    Some(outcome_str),
                    Some(origin_str),
                    Some(detail),
                    Some(recorded_at_unix),
                    Some(epoch_i64),
                ) => {
                    let outcome = KillHookOutcome::parse_str(&outcome_str).ok_or_else(|| {
                        WardenError::Store(format!(
                            "outcome corrompido em kill_hook_outcomes: '{outcome_str}'"
                        ))
                    })?;
                    let origin = OutcomeOrigin::parse_str(&origin_str).ok_or_else(|| {
                        WardenError::Store(format!(
                            "origin corrompida em kill_hook_outcomes: '{origin_str}'"
                        ))
                    })?;
                    Some(OutcomeReportRecord {
                        order_id: oid,
                        target_address: tgt,
                        outcome,
                        origin,
                        detail,
                        recorded_at_unix,
                        epoch: u64::try_from(epoch_i64).unwrap_or(0),
                    })
                }
                _ => None,
            };
            out.push(PendingOrderRecord {
                order_id,
                target_address,
                created_at_ms,
                synthesized_unknown,
            });
        }
        Ok(out)
    }

    /// Sintetiza e persiste atomicamente `KillHookOutcome::Unknown` com `OutcomeOrigin::Warden`
    /// uma única vez para `order_id` (`R-I37`, `R-I39`).
    pub fn mark_pending_order_unknown(
        &mut self,
        order_id: &str,
        detail: &str,
        actor: &str,
        now_unix: i64,
    ) -> Result<OutcomeReportRecord, WardenError> {
        if order_id.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "order_id" });
        }
        if detail.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "detail" });
        }
        if actor.trim().is_empty() {
            return Err(WardenError::EmptyField { field: "actor" });
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                WardenError::Store(format!(
                    "falha ao abrir transação mark_pending_order_unknown: {e}"
                ))
            })?;

        let pending_row: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT target_address, synthesized_unknown_seq
                 FROM warden_pending_orders
                 WHERE order_id = ?1",
                params![order_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                WardenError::Store(format!("falha ao consultar warden_pending_orders: {e}"))
            })?;

        let Some((target_address, existing_seq)) = pending_row else {
            return Err(WardenError::Store(format!(
                "ordem pendente '{order_id}' não encontrada em warden_pending_orders"
            )));
        };

        if let Some(seq) = existing_seq {
            let existing = read_outcome_by_seq(&tx, seq)?;
            return Ok(existing);
        }

        let (_, _, current_epoch, _) = read_halt_row(&tx)?;
        let next_epoch = current_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch).map_err(|_| {
            WardenError::Store("overflow de época monotônica em mark_pending_order_unknown".into())
        })?;

        tx.execute(
            "UPDATE warden_halt_state SET epoch = ?1 WHERE id = 1",
            params![next_epoch_i64],
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao avançar época em mark_pending_order_unknown: {e}"
            ))
        })?;

        tx.execute(
            "INSERT INTO kill_hook_outcomes
             (order_id, target_address, outcome, origin, detail, recorded_at_unix, epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                order_id,
                &target_address,
                KillHookOutcome::Unknown.as_str(),
                OutcomeOrigin::Warden.as_str(),
                detail,
                now_unix,
                next_epoch_i64
            ],
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao inserir outcome Unknown em kill_hook_outcomes: {e}"
            ))
        })?;
        let seq = tx.last_insert_rowid();

        tx.execute(
            "INSERT INTO warden_audit_log (op, epoch, actor, detail, created_at_unix)
             VALUES ('W4:record_outcome', ?1, ?2, ?3, ?4)",
            params![
                next_epoch_i64,
                actor,
                format!(
                    "order_id={order_id};target={target_address};outcome={};origin={};detail={detail}",
                    KillHookOutcome::Unknown.as_str(),
                    OutcomeOrigin::Warden.as_str()
                ),
                now_unix
            ],
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao gravar auditoria mark_pending_order_unknown: {e}"
            ))
        })?;

        tx.execute(
            "UPDATE warden_pending_orders SET synthesized_unknown_seq = ?1 WHERE order_id = ?2",
            params![seq, order_id],
        )
        .map_err(|e| {
            WardenError::Store(format!(
                "falha ao marcar synthesized_unknown_seq em warden_pending_orders: {e}"
            ))
        })?;

        tx.commit().map_err(|e| {
            WardenError::Store(format!("falha no commit mark_pending_order_unknown: {e}"))
        })?;

        Ok(OutcomeReportRecord {
            order_id: order_id.to_owned(),
            target_address,
            outcome: KillHookOutcome::Unknown,
            origin: OutcomeOrigin::Warden,
            detail: detail.to_owned(),
            recorded_at_unix: now_unix,
            epoch: next_epoch,
        })
    }
}

fn order_kind_str(kind: WardenOrderKind) -> &'static str {
    match kind {
        WardenOrderKind::LatchAndRevoke => "LATCH_AND_REVOKE",
        WardenOrderKind::RevokeGrant => "REVOKE_GRANT",
        WardenOrderKind::ResetLatch => "RESET_LATCH",
    }
}

fn read_outcome_by_seq(conn: &Connection, seq: i64) -> Result<OutcomeReportRecord, WardenError> {
    let row = conn
        .query_row(
            "SELECT order_id, target_address, outcome, origin, detail, recorded_at_unix, epoch
             FROM kill_hook_outcomes
             WHERE seq = ?1",
            params![seq],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            },
        )
        .map_err(|e| {
            WardenError::Store(format!("falha ao ler kill_hook_outcomes seq={seq}: {e}"))
        })?;
    let (order_id, target_address, outcome_str, origin_str, detail, recorded_at_unix, epoch_i64) =
        row;
    let outcome = KillHookOutcome::parse_str(&outcome_str).ok_or_else(|| {
        WardenError::Store(format!(
            "outcome corrompido em kill_hook_outcomes: '{outcome_str}'"
        ))
    })?;
    let origin = OutcomeOrigin::parse_str(&origin_str).ok_or_else(|| {
        WardenError::Store(format!(
            "origin corrompida em kill_hook_outcomes: '{origin_str}'"
        ))
    })?;
    Ok(OutcomeReportRecord {
        order_id,
        target_address,
        outcome,
        origin,
        detail,
        recorded_at_unix,
        epoch: u64::try_from(epoch_i64).unwrap_or(0),
    })
}

fn read_halt_row(conn: &Connection) -> Result<(bool, bool, u64, String), WardenError> {
    let row: Option<(i64, i64, i64, String)> = conn
        .query_row(
            "SELECT halted, freeze_gate_active, epoch, reason FROM warden_halt_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| WardenError::Store(format!("falha ao ler warden_halt_state: {e}")))?;

    let Some((raw_halted, raw_freeze, raw_epoch, reason)) = row else {
        return Err(WardenError::Store(
            "linha singleton warden_halt_state ausente (fail-closed)".into(),
        ));
    };
    let halted = match raw_halted {
        0 => false,
        1 => true,
        other => {
            return Err(WardenError::Store(format!(
                "valor corrompido em warden_halt_state.halted: {other}"
            )));
        }
    };
    let freeze_gate_active = match raw_freeze {
        0 => false,
        1 => true,
        other => {
            return Err(WardenError::Store(format!(
                "valor corrompido em warden_halt_state.freeze_gate_active: {other}"
            )));
        }
    };
    let epoch = u64::try_from(raw_epoch).map_err(|_| {
        WardenError::Store(format!(
            "valor negativo corrompido em warden_halt_state.epoch: {raw_epoch}"
        ))
    })?;
    Ok((halted, freeze_gate_active, epoch, reason))
}

type RawHaltStateRow = (i64, i64, i64, String, String, i64, Option<String>);

fn read_full_state(conn: &Connection) -> Result<WardenHaltState, WardenError> {
    let row: Option<RawHaltStateRow> = conn
        .query_row(
            "SELECT halted, freeze_gate_active, epoch, reason, updated_by, updated_at_unix, last_reset_authority_role
             FROM warden_halt_state WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(|e| WardenError::Store(format!("falha ao ler warden_halt_state: {e}")))?;

    let Some((raw_halted, raw_freeze, raw_epoch, reason, updated_by, updated_at_unix, raw_role)) =
        row
    else {
        return Err(WardenError::Store(
            "linha singleton warden_halt_state ausente (fail-closed)".into(),
        ));
    };
    let halted = match raw_halted {
        0 => false,
        1 => true,
        other => {
            return Err(WardenError::Store(format!(
                "valor corrompido em warden_halt_state.halted: {other}"
            )));
        }
    };
    let freeze_gate_active = match raw_freeze {
        0 => false,
        1 => true,
        other => {
            return Err(WardenError::Store(format!(
                "valor corrompido em warden_halt_state.freeze_gate_active: {other}"
            )));
        }
    };
    let epoch = u64::try_from(raw_epoch).map_err(|_| {
        WardenError::Store(format!(
            "valor negativo corrompido em warden_halt_state.epoch: {raw_epoch}"
        ))
    })?;
    let last_reset_authority_role = match raw_role {
        Some(role_str) => Some(AuthorityRole::parse_str(&role_str).ok_or_else(|| {
            WardenError::Store(format!(
                "valor corrompido em warden_halt_state.last_reset_authority_role: '{role_str}'"
            ))
        })?),
        None => None,
    };
    let revoked_count_i64: i64 = conn
        .query_row("SELECT COUNT(*) FROM revoked_grants", [], |r| r.get(0))
        .map_err(|e| WardenError::Store(format!("falha ao contar revoked_grants: {e}")))?;
    let revoked_grants_count = u64::try_from(revoked_count_i64).unwrap_or(0);
    let quarantined_count_i64: i64 = conn
        .query_row("SELECT COUNT(*) FROM quarantined_principals", [], |r| {
            r.get(0)
        })
        .map_err(|e| WardenError::Store(format!("falha ao contar quarantined_principals: {e}")))?;
    let quarantined_principals_count = u64::try_from(quarantined_count_i64).unwrap_or(0);

    Ok(WardenHaltState {
        halted,
        epoch,
        reason,
        updated_by,
        updated_at_unix,
        revoked_grants_count,
        quarantined_principals_count,
        freeze_gate_active,
        last_reset_authority_role,
    })
}
