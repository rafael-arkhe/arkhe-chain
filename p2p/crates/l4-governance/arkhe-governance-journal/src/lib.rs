//! Diário transacional SQLite WAL compartilhado por `governance-sidecar` e
//! `l4-governance-gateway` para bloqueio atômico de ataques de repetição.
//!
//! Mantém a persistência SQLite fora do crate puro `arkhe-openclaw`, aplicando
//! restrições `UNIQUE(chain_id, proposal_id)` e `UNIQUE(envelope_hash)` sob
//! `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL` e transações
//! `BEGIN IMMEDIATE`.

use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

const BUSY_TIMEOUT_MS: u64 = 5_000;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ReplayJournalError {
    #[error("ataque de repetição detectado: proposta já consumida para chain_id='{chain_id}', proposal_id='{proposal_id}'")]
    DuplicateProposal {
        chain_id: String,
        proposal_id: String,
    },
    #[error("ataque de repetição detectado: envelope_hash já consumido ({0})")]
    DuplicateEnvelopeHash(String),
    #[error("ataque de repetição detectado: event_id já verificado ({0})")]
    DuplicateEventId(String),
    #[error("ataque de repetição detectado: final_accumulator_hash já registrado ({0})")]
    DuplicateAccumulatorCheckpoint(String),
    #[error(
        "ataque de repetição detectado: rotação emergencial SLH-DSA já consumida para chain_id='{chain_id}', rotation_epoch={rotation_epoch}"
    )]
    DuplicateSlhDsaRotationEpoch {
        chain_id: String,
        rotation_epoch: u64,
    },
    #[error(
        "marca d'água temporal não monotônica para publicador {publisher}: created_at ({created_at}) <= watermark ({watermark})"
    )]
    StaleTimestampWatermark {
        publisher: String,
        created_at: u64,
        watermark: u64,
    },
    #[error("campo obrigatório inválido ou vazio no diário de repetição: {0}")]
    InvalidInput(&'static str),
    #[error("falha de persistência no diário SQLite WAL: {0}")]
    Persistence(String),
}

/// Registro persistido de emissão de permissão/lease de governança.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayJournalEntry {
    pub chain_id: String,
    pub proposal_id: String,
    pub envelope_hash: String,
    pub epoch: u64,
    pub recorded_at: u64,
    pub issuer: String,
}

/// Registro persistido de rotação emergencial constitucional via quórum SLH-DSA (I-WG-06).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaEmergencyRotationEntry {
    pub chain_id: String,
    pub rotation_epoch: u64,
    pub envelope_hash: String,
    pub slh_dsa_quorum_root: String,
    pub new_validator_set_hash: String,
    pub recorded_at: u64,
    pub issuer: String,
}

/// Diário transacional SQLite WAL de proteção contra repetição compartilhado
/// entre múltiplos processos (`governance-sidecar` e `l4-governance-gateway`).
pub struct GovernanceReplayJournal {
    path: Option<PathBuf>,
    conn: Connection,
}

impl GovernanceReplayJournal {
    /// Abre (ou cria) o diário SQLite WAL em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayJournalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    /// Cria um diário SQLite em memória (útil para testes unitários efêmeros).
    pub fn in_memory() -> Result<Self, ReplayJournalError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
    ) -> Result<Self, ReplayJournalError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        // Em bancos em memória, journal_mode=WAL retorna "memory", o que é esperado.
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            ",
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS governance_replay_journal (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chain_id TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                envelope_hash TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                recorded_at INTEGER NOT NULL,
                issuer TEXT NOT NULL,
                UNIQUE(chain_id, proposal_id),
                UNIQUE(envelope_hash)
            );

            CREATE TABLE IF NOT EXISTS gateway_rsi_events (
                event_id TEXT PRIMARY KEY,
                final_accumulator_hash TEXT NOT NULL UNIQUE,
                publisher_pubkey TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                chain_id TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                envelope_hash TEXT,
                recorded_at INTEGER NOT NULL,
                UNIQUE(chain_id, proposal_id),
                UNIQUE(envelope_hash)
            );

            CREATE TABLE IF NOT EXISTS gateway_publisher_watermarks (
                publisher_pubkey TEXT PRIMARY KEY,
                max_created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS slh_dsa_emergency_rotations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chain_id TEXT NOT NULL,
                rotation_epoch INTEGER NOT NULL,
                envelope_hash TEXT NOT NULL,
                slh_dsa_quorum_root TEXT NOT NULL,
                new_validator_set_hash TEXT NOT NULL,
                recorded_at INTEGER NOT NULL,
                issuer TEXT NOT NULL,
                UNIQUE(envelope_hash),
                UNIQUE(chain_id, rotation_epoch)
            );
            ",
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        Ok(Self { path, conn })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Executa uma verificação rápida de prontidão no banco SQLite.
    pub fn health_check(&self) -> Result<(), ReplayJournalError> {
        let _: i64 = self
            .conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    /// Registra atomicamente `(chain_id, proposal_id, envelope_hash)` antes da emissão
    /// de qualquer `GovernanceExecutionPermit` ou `GateDecisionLease`.
    ///
    /// Falha de forma determinística e atômica em caso de repetição concorrente ou pós-reinício.
    pub fn record_execution_permit(
        &mut self,
        chain_id: &str,
        proposal_id: &str,
        envelope_hash: &str,
        epoch: u64,
        recorded_at: u64,
        issuer: &str,
    ) -> Result<(), ReplayJournalError> {
        if chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if proposal_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("proposal_id"));
        }
        if envelope_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("envelope_hash"));
        }
        if issuer.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("issuer"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let existing_proposal: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE chain_id = ?1 AND proposal_id = ?2",
                params![chain_id, proposal_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if existing_proposal.is_some() {
            return Err(ReplayJournalError::DuplicateProposal {
                chain_id: chain_id.to_string(),
                proposal_id: proposal_id.to_string(),
            });
        }

        let existing_envelope: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if existing_envelope.is_some() {
            return Err(ReplayJournalError::DuplicateEnvelopeHash(
                envelope_hash.to_string(),
            ));
        }

        let insert_res = tx.execute(
            "INSERT INTO governance_replay_journal (chain_id, proposal_id, envelope_hash, epoch, recorded_at, issuer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                chain_id,
                proposal_id,
                envelope_hash,
                epoch as i64,
                recorded_at as i64,
                issuer,
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                let detail = msg.unwrap_or_default();
                if detail.contains("envelope_hash") {
                    return Err(ReplayJournalError::DuplicateEnvelopeHash(
                        envelope_hash.to_string(),
                    ));
                }
                return Err(ReplayJournalError::DuplicateProposal {
                    chain_id: chain_id.to_string(),
                    proposal_id: proposal_id.to_string(),
                });
            }
            Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
        }

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    /// Verifica e persiste atomicamente um evento RSI do `l4-governance-gateway`,
    /// impondo unicidade em `event_id`, `final_accumulator_hash`, `(chain_id, proposal_id)`,
    /// `envelope_hash` opcional e monotonicidade estrita de `created_at` por publicador.
    #[allow(clippy::too_many_arguments)]
    pub fn record_gateway_rsi_event(
        &mut self,
        event_id: &str,
        final_accumulator_hash: &str,
        publisher_pubkey: &str,
        created_at: u64,
        chain_id: &str,
        proposal_id: &str,
        envelope_hash: Option<&str>,
        recorded_at: u64,
    ) -> Result<(), ReplayJournalError> {
        if event_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("event_id"));
        }
        if final_accumulator_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("final_accumulator_hash"));
        }
        if publisher_pubkey.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("publisher_pubkey"));
        }
        if chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if proposal_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("proposal_id"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let dup_event: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_event.is_some() {
            return Err(ReplayJournalError::DuplicateEventId(event_id.to_string()));
        }

        let dup_acc: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE final_accumulator_hash = ?1",
                params![final_accumulator_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_acc.is_some() {
            return Err(ReplayJournalError::DuplicateAccumulatorCheckpoint(
                final_accumulator_hash.to_string(),
            ));
        }

        let dup_prop: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE chain_id = ?1 AND proposal_id = ?2",
                params![chain_id, proposal_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_prop.is_some() {
            return Err(ReplayJournalError::DuplicateProposal {
                chain_id: chain_id.to_string(),
                proposal_id: proposal_id.to_string(),
            });
        }

        if let Some(env_hash) = envelope_hash {
            let dup_env: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM gateway_rsi_events WHERE envelope_hash = ?1",
                    params![env_hash],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
            if dup_env.is_some() {
                return Err(ReplayJournalError::DuplicateEnvelopeHash(
                    env_hash.to_string(),
                ));
            }
        }

        let existing_watermark: Option<i64> = tx
            .query_row(
                "SELECT max_created_at FROM gateway_publisher_watermarks WHERE publisher_pubkey = ?1",
                params![publisher_pubkey],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if let Some(wm) = existing_watermark {
            let wm_u64 = wm.max(0) as u64;
            if created_at <= wm_u64 {
                return Err(ReplayJournalError::StaleTimestampWatermark {
                    publisher: publisher_pubkey.to_string(),
                    created_at,
                    watermark: wm_u64,
                });
            }
        }

        tx.execute(
            "INSERT INTO gateway_rsi_events
             (event_id, final_accumulator_hash, publisher_pubkey, created_at, chain_id, proposal_id, envelope_hash, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event_id,
                final_accumulator_hash,
                publisher_pubkey,
                created_at as i64,
                chain_id,
                proposal_id,
                envelope_hash,
                recorded_at as i64,
            ],
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        tx.execute(
            "INSERT INTO gateway_publisher_watermarks (publisher_pubkey, max_created_at)
             VALUES (?1, ?2)
             ON CONFLICT(publisher_pubkey) DO UPDATE SET max_created_at = excluded.max_created_at",
            params![publisher_pubkey, created_at as i64],
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    pub fn has_proposal(
        &self,
        chain_id: &str,
        proposal_id: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE chain_id = ?1 AND proposal_id = ?2",
                params![chain_id, proposal_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn has_envelope_hash(&self, envelope_hash: &str) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn execution_permit_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM governance_replay_journal",
                [],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }

    pub fn verified_event_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM gateway_rsi_events", [], |row| {
                row.get(0)
            })
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }

    pub fn has_event_id(&self, event_id: &str) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn has_accumulator_hash(
        &self,
        final_accumulator_hash: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE final_accumulator_hash = ?1",
                params![final_accumulator_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn publisher_watermark(
        &self,
        publisher_pubkey: &str,
    ) -> Result<Option<u64>, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT max_created_at FROM gateway_publisher_watermarks WHERE publisher_pubkey = ?1",
                params![publisher_pubkey],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.map(|v| v.max(0) as u64))
    }

    /// Registra atomicamente um evento de rotação emergencial constitucional SLH-DSA (I-WG-06),
    /// impondo unicidade por `envelope_hash` e `(chain_id, rotation_epoch)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_slh_dsa_emergency_rotation(
        &mut self,
        chain_id: &str,
        rotation_epoch: u64,
        envelope_hash: &str,
        slh_dsa_quorum_root: &str,
        new_validator_set_hash: &str,
        recorded_at: u64,
        issuer: &str,
    ) -> Result<(), ReplayJournalError> {
        if chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if rotation_epoch == 0 {
            return Err(ReplayJournalError::InvalidInput("rotation_epoch"));
        }
        if envelope_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("envelope_hash"));
        }
        if slh_dsa_quorum_root.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("slh_dsa_quorum_root"));
        }
        if new_validator_set_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("new_validator_set_hash"));
        }
        if issuer.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("issuer"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let dup_envelope: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_envelope.is_some() {
            return Err(ReplayJournalError::DuplicateEnvelopeHash(
                envelope_hash.to_string(),
            ));
        }

        let dup_epoch: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE chain_id = ?1 AND rotation_epoch = ?2",
                params![chain_id, rotation_epoch as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_epoch.is_some() {
            return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: chain_id.to_string(),
                rotation_epoch,
            });
        }

        let insert_res = tx.execute(
            "INSERT INTO slh_dsa_emergency_rotations
             (chain_id, rotation_epoch, envelope_hash, slh_dsa_quorum_root, new_validator_set_hash, recorded_at, issuer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                chain_id,
                rotation_epoch as i64,
                envelope_hash,
                slh_dsa_quorum_root,
                new_validator_set_hash,
                recorded_at as i64,
                issuer,
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                let detail = msg.unwrap_or_default();
                if detail.contains("envelope_hash") {
                    return Err(ReplayJournalError::DuplicateEnvelopeHash(
                        envelope_hash.to_string(),
                    ));
                }
                return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                    chain_id: chain_id.to_string(),
                    rotation_epoch,
                });
            }
            Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
        }

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    pub fn has_slh_dsa_rotation_envelope(
        &self,
        envelope_hash: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn has_slh_dsa_rotation_epoch(
        &self,
        chain_id: &str,
        rotation_epoch: u64,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE chain_id = ?1 AND rotation_epoch = ?2",
                params![chain_id, rotation_epoch as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn slh_dsa_emergency_rotation_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM slh_dsa_emergency_rotations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn test_unique_proposal_and_envelope_hash_enforced_across_restart() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("replay.sqlite");

        {
            let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
            journal
                .record_execution_permit("chain-1", "prop-a", "env-1", 1, 1000, "sidecar-1")
                .expect("primeiro registro deve passar");
            assert!(journal.has_proposal("chain-1", "prop-a").unwrap());
            assert!(journal.has_envelope_hash("env-1").unwrap());
            assert_eq!(journal.execution_permit_count().unwrap(), 1);
        }

        // Reabre simulando reinício do processo
        let mut reopened = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(reopened.execution_permit_count().unwrap(), 1);

        // Mesmo (chain_id, proposal_id) com outro envelope_hash -> falha
        assert_eq!(
            reopened.record_execution_permit("chain-1", "prop-a", "env-2", 1, 1001, "sidecar-2"),
            Err(ReplayJournalError::DuplicateProposal {
                chain_id: "chain-1".to_string(),
                proposal_id: "prop-a".to_string(),
            })
        );

        // Outro proposal_id com mesmo envelope_hash -> falha
        assert_eq!(
            reopened.record_execution_permit("chain-1", "prop-b", "env-1", 1, 1002, "sidecar-2"),
            Err(ReplayJournalError::DuplicateEnvelopeHash(
                "env-1".to_string()
            ))
        );

        // Outro chain_id com mesmo proposal_id mas envelope_hash distinto -> permitido
        reopened
            .record_execution_permit("chain-2", "prop-a", "env-3", 1, 1003, "sidecar-2")
            .expect("chain_id distinto com envelope_hash distinto deve passar");
        assert_eq!(reopened.execution_permit_count().unwrap(), 2);
    }

    #[test]
    fn test_concurrent_workers_cannot_mint_two_permits_for_same_proposal() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("concurrent_replay.sqlite");

        // Inicializa o esquema antes da corrida concorrente
        let _init = GovernanceReplayJournal::open(&db_path).unwrap();

        let workers = 8usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);

        for idx in 0..workers {
            let path = db_path.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut journal = GovernanceReplayJournal::open(&path).unwrap();
                b.wait();
                journal.record_execution_permit(
                    "arkhe-mainnet",
                    "prop-race-1",
                    &format!("env-race-{idx}"),
                    1,
                    1_770_000_000,
                    &format!("worker-{idx}"),
                )
            }));
        }

        let mut successes = 0usize;
        let mut duplicates = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(()) => successes += 1,
                Err(ReplayJournalError::DuplicateProposal { .. }) => duplicates += 1,
                Err(other) => panic!("erro inesperado na corrida WAL: {other:?}"),
            }
        }

        assert_eq!(
            successes, 1,
            "exatamente um worker deve vencer o commit atômico"
        );
        assert_eq!(duplicates, workers - 1);

        let verify = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(verify.execution_permit_count().unwrap(), 1);
    }

    #[test]
    fn test_gateway_rsi_event_replay_and_monotonic_watermark() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("gateway_replay.sqlite");

        let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
        journal
            .record_gateway_rsi_event(
                "evt-1",
                "acc-1",
                "pub-1",
                100,
                "l4-gateway",
                "prop-1",
                Some("env-gw-1"),
                105,
            )
            .unwrap();

        assert_eq!(
            journal.record_gateway_rsi_event(
                "evt-1",
                "acc-2",
                "pub-1",
                101,
                "l4-gateway",
                "prop-2",
                None,
                106,
            ),
            Err(ReplayJournalError::DuplicateEventId("evt-1".to_string()))
        );

        assert_eq!(
            journal.record_gateway_rsi_event(
                "evt-2",
                "acc-1",
                "pub-1",
                101,
                "l4-gateway",
                "prop-2",
                None,
                106,
            ),
            Err(ReplayJournalError::DuplicateAccumulatorCheckpoint(
                "acc-1".to_string()
            ))
        );

        assert_eq!(
            journal.record_gateway_rsi_event(
                "evt-3",
                "acc-3",
                "pub-1",
                99,
                "l4-gateway",
                "prop-3",
                None,
                107,
            ),
            Err(ReplayJournalError::StaleTimestampWatermark {
                publisher: "pub-1".to_string(),
                created_at: 99,
                watermark: 100,
            })
        );
    }

    #[test]
    fn test_slh_dsa_emergency_rotation_replay_rejected() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("slh_dsa_emergency_replay.sqlite");

        {
            let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
            journal
                .record_slh_dsa_emergency_rotation(
                    "arkhe-mainnet",
                    2,
                    "slh-env-hash-001",
                    "slh-quorum-root-v1",
                    "valset-epoch-2",
                    1_770_000_100,
                    "constitutional-quorum",
                )
                .expect("primeira rotação emergencial SLH-DSA deve ser persistida");

            assert!(journal
                .has_slh_dsa_rotation_envelope("slh-env-hash-001")
                .unwrap());
            assert!(journal
                .has_slh_dsa_rotation_epoch("arkhe-mainnet", 2)
                .unwrap());
            assert_eq!(journal.slh_dsa_emergency_rotation_count().unwrap(), 1);
        }

        // Reabre o banco simulando reinício do processo e valida bloqueio de replay.
        let mut reopened = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(reopened.slh_dsa_emergency_rotation_count().unwrap(), 1);

        // Replay pelo mesmo envelope_hash em outra época deve falhar fail-closed.
        assert_eq!(
            reopened.record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                3,
                "slh-env-hash-001",
                "slh-quorum-root-v1",
                "valset-epoch-3",
                1_770_000_200,
                "constitutional-quorum",
            ),
            Err(ReplayJournalError::DuplicateEnvelopeHash(
                "slh-env-hash-001".to_string()
            ))
        );

        // Replay pela mesma (chain_id, rotation_epoch) com envelope_hash distinto deve falhar.
        assert_eq!(
            reopened.record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                2,
                "slh-env-hash-002",
                "slh-quorum-root-v1",
                "valset-epoch-2-alt",
                1_770_000_300,
                "constitutional-quorum",
            ),
            Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: "arkhe-mainnet".to_string(),
                rotation_epoch: 2,
            })
        );

        // Época zero ou campos vazios devem falhar fail-closed.
        assert_eq!(
            reopened.record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                0,
                "slh-env-hash-003",
                "slh-quorum-root-v1",
                "valset-epoch-0",
                1_770_000_400,
                "constitutional-quorum",
            ),
            Err(ReplayJournalError::InvalidInput("rotation_epoch"))
        );

        // Nova época com novo envelope_hash deve ser aceita.
        reopened
            .record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                3,
                "slh-env-hash-003",
                "slh-quorum-root-v1",
                "valset-epoch-3",
                1_770_000_500,
                "constitutional-quorum",
            )
            .expect("nova época SLH-DSA com novo envelope_hash deve passar");
        assert_eq!(reopened.slh_dsa_emergency_rotation_count().unwrap(), 2);
    }
}
