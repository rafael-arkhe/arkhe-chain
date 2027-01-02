//! Razão durável em SQLite (modo WAL, `synchronous = FULL`) do serviço verificador isolado.
//!
//! Mantém duas tabelas críticas fora do processo do `arkhe-runtime`:
//! - `committed_formal_state`: histórico imutável do estado formal AGI para transições causais.
//! - `replay_journal`: diário durável de idempotência para `INV-ARKHE-07`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use arkhe_core::Digest32;
use arkhe_kernel::AttestedAgiState;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Estado formal AGI persistido no razão durável do verificador isolado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFormalState {
    pub state: AttestedAgiState,
    pub violations: u64,
    pub committed_at: i64,
}

/// Entrada persistida no diário durável de replay (`replay_journal`) junto ao estado formal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayJournalEntry {
    pub operation_id: Digest32,
    pub request_identity: Digest32,
    pub intent_digest: Digest32,
    pub issued_at: i64,
    pub expires_at: i64,
    pub model_attestation_digest: Option<Digest32>,
}

/// Instantâneo dos pragmas de durabilidade ativos em uma conexão SQLite do razão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteDurabilitySnapshot {
    pub journal_mode: String,
    pub synchronous: i64,
    pub foreign_keys: i64,
}

/// Política canônica de durabilidade SQLite do razão de atestação.
///
/// Aplica e verifica de forma fail-closed `journal_mode = WAL` (obrigatório em
/// bancos persistidos em disco), `synchronous = FULL` (`2`) e `foreign_keys = ON` (`1`).
pub struct SqliteDurabilityPolicy;

impl SqliteDurabilityPolicy {
    /// Modo de journal exigido em bancos SQLite em disco.
    pub const REQUIRED_JOURNAL_MODE: &'static str = "wal";
    /// Valor numérico de `PRAGMA synchronous = FULL` no SQLite.
    pub const REQUIRED_SYNCHRONOUS: i64 = 2;
    /// Valor numérico de `PRAGMA foreign_keys = ON` no SQLite.
    pub const REQUIRED_FOREIGN_KEYS: i64 = 1;

    /// Aplica os pragmas de durabilidade na conexão e verifica de forma fail-closed
    /// que os valores efetivamente ativos cumprem o contrato.
    pub fn apply_and_verify(conn: &Connection) -> Result<SqliteDurabilitySnapshot, LedgerError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )?;
        let snapshot = Self::read_snapshot(conn)?;
        let on_disk = conn.path().is_some_and(|path| !path.is_empty());
        Self::verify_snapshot(&snapshot, on_disk)?;
        Ok(snapshot)
    }

    /// Lê os pragmas efetivos de durabilidade ativos em `conn`.
    pub fn read_snapshot(conn: &Connection) -> Result<SqliteDurabilitySnapshot, LedgerError> {
        let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        let synchronous: i64 = conn.query_row("PRAGMA synchronous;", [], |row| row.get(0))?;
        let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
        Ok(SqliteDurabilitySnapshot {
            journal_mode: journal_mode.to_ascii_lowercase(),
            synchronous,
            foreign_keys,
        })
    }

    /// Valida de forma fail-closed se `snapshot` cumpre o contrato de durabilidade.
    ///
    /// Em bancos em disco (`on_disk == true`), exige `journal_mode == "wal"`.
    /// Em qualquer banco (disco ou memória), exige `synchronous == 2` (`FULL`)
    /// e `foreign_keys == 1` (`ON`).
    pub fn verify_snapshot(
        snapshot: &SqliteDurabilitySnapshot,
        on_disk: bool,
    ) -> Result<(), LedgerError> {
        if on_disk && snapshot.journal_mode != Self::REQUIRED_JOURNAL_MODE {
            return Err(LedgerError::DurabilityViolation(format!(
                "journal_mode esperado='{}', efetivo='{}'",
                Self::REQUIRED_JOURNAL_MODE,
                snapshot.journal_mode
            )));
        }
        if snapshot.synchronous != Self::REQUIRED_SYNCHRONOUS {
            return Err(LedgerError::DurabilityViolation(format!(
                "synchronous esperado={} (FULL), efetivo={}",
                Self::REQUIRED_SYNCHRONOUS,
                snapshot.synchronous
            )));
        }
        if snapshot.foreign_keys != Self::REQUIRED_FOREIGN_KEYS {
            return Err(LedgerError::DurabilityViolation(format!(
                "foreign_keys esperado={} (ON), efetivo={}",
                Self::REQUIRED_FOREIGN_KEYS,
                snapshot.foreign_keys
            )));
        }
        Ok(())
    }
}

/// Especificação canônica de uma coluna esperada no contrato de schema do razão (`DB-T10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedColumnSpec {
    pub name: &'static str,
    pub declared_type: &'static str,
    pub required_not_null: bool,
    pub required_primary_key: bool,
}

/// Metadados observados via `PRAGMA table_info` para uma coluna SQLite (`DB-T10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedColumnInfo {
    pub name: String,
    pub declared_type: String,
    pub not_null: bool,
    pub primary_key: bool,
}

/// Erros determinísticos do razão durável de estado formal e replay.
#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("FAIL_CLOSED: erro no armazenamento SQLite do verificador: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("FAIL_CLOSED: lock do razão durável envenenado")]
    LockPoisoned,
    #[error("FAIL_CLOSED: INV-ARKHE-07 replay detectado no diário durável para operation_id={0}")]
    ReplayDetected(String),
    #[error("FAIL_CLOSED: política de durabilidade SQLite violada ({0})")]
    DurabilityViolation(String),
    #[error(
        "FAIL_CLOSED: violação de integridade do state_digest BLAKE3 para scope={scope} (armazenado={stored}, esperado={expected})"
    )]
    StateIntegrityViolation {
        scope: String,
        stored: String,
        expected: String,
    },
    #[error("FAIL_CLOSED: violação de faixa de inteiro no campo {field} (valor={value})")]
    IntegerRangeViolation { field: &'static str, value: String },
    #[error(
        "FAIL_CLOSED: operação de mutação '{0}' bloqueada em snapshot somente-leitura (DB-T19)"
    )]
    ReadOnlySnapshotViolation(&'static str),
    #[error(
        "FAIL_CLOSED: violação de contrato de schema (schema drift / DB-T10) na tabela '{table}': {detail}"
    )]
    SchemaDriftViolation { table: &'static str, detail: String },
    #[error(
        "FAIL_CLOSED: conflito de serialização SSI / write skew (DB-T06) entre '{tx1_id}' e '{tx2_id}': {detail}"
    )]
    SerializationConflict {
        tx1_id: String,
        tx2_id: String,
        detail: String,
    },
    #[error(
        "FAIL_CLOSED: ciclo de deadlock detectado no grafo wait-for (DB-T08): victim_tx='{victim_tx}', cycle_len={cycle_len}"
    )]
    DeadlockDetected { victim_tx: String, cycle_len: usize },
}

/// Valida de forma fail-closed (`DB-T06` / `DB-ASI-I04` / `DB-ASI-I08` / `TM-DB-04`) se duas
/// transações concorrentes sob isolamento `SERIALIZABLE` (SSI) formam um ciclo de
/// rw-antidependência (*write skew*): `R(tx1) ∩ W(tx2) ≠ ∅` e `R(tx2) ∩ W(tx1) ≠ ∅`.
///
/// Retorna `Err(LedgerError::SerializationConflict { .. })` determinístico quando um ciclo
/// de *write skew* é detectado ou quando identificadores/chaves inválidos impedem a prova de
/// serializabilidade, abortando `tx2` de forma fail-closed.
pub fn verify_serializable_write_skew(
    tx1_id: &str,
    tx1_read_set: &[&str],
    tx1_write_set: &[&str],
    tx2_id: &str,
    tx2_read_set: &[&str],
    tx2_write_set: &[&str],
) -> Result<(), LedgerError> {
    if tx1_id.trim().is_empty() || tx2_id.trim().is_empty() {
        return Err(LedgerError::SerializationConflict {
            tx1_id: tx1_id.to_string(),
            tx2_id: tx2_id.to_string(),
            detail: "identificador de transação vazio ou em branco impede prova SSI".to_string(),
        });
    }

    fn validate_set<'a>(
        tx1_id: &str,
        tx2_id: &str,
        label: &'static str,
        keys: &[&'a str],
    ) -> Result<BTreeSet<&'a str>, LedgerError> {
        let mut set = BTreeSet::new();
        for key in keys {
            if key.trim().is_empty() {
                return Err(LedgerError::SerializationConflict {
                    tx1_id: tx1_id.to_string(),
                    tx2_id: tx2_id.to_string(),
                    detail: format!("chave vazia ou em branco em {label} impede prova SSI"),
                });
            }
            set.insert(*key);
        }
        Ok(set)
    }

    let r1 = validate_set(tx1_id, tx2_id, "tx1_read_set", tx1_read_set)?;
    let w1 = validate_set(tx1_id, tx2_id, "tx1_write_set", tx1_write_set)?;
    let r2 = validate_set(tx1_id, tx2_id, "tx2_read_set", tx2_read_set)?;
    let w2 = validate_set(tx1_id, tx2_id, "tx2_write_set", tx2_write_set)?;

    let r1_w2: Vec<&str> = r1.intersection(&w2).copied().collect();
    let r2_w1: Vec<&str> = r2.intersection(&w1).copied().collect();

    if !r1_w2.is_empty() && !r2_w1.is_empty() {
        return Err(LedgerError::SerializationConflict {
            tx1_id: tx1_id.to_string(),
            tx2_id: tx2_id.to_string(),
            detail: format!(
                "ciclo rw-antidependência detectado (R({tx1_id})∩W({tx2_id})=[{}], R({tx2_id})∩W({tx1_id})=[{}]); {tx2_id} abortada",
                r1_w2.join(", "),
                r2_w1.join(", "),
            ),
        });
    }

    Ok(())
}

/// Razão durável SQLite pertencente exclusivamente ao serviço verificador isolado.
pub struct AttestationLedger {
    conn: Mutex<Connection>,
    read_only: bool,
}

impl AttestationLedger {
    /// Contrato canônico de colunas da tabela `committed_formal_state` (`DB-T10`).
    pub const COMMITTED_FORMAL_STATE_SCHEMA: &'static [ExpectedColumnSpec] = &[
        ExpectedColumnSpec {
            name: "id",
            declared_type: "INTEGER",
            required_not_null: false,
            required_primary_key: true,
        },
        ExpectedColumnSpec {
            name: "scope",
            declared_type: "TEXT",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "safety_e6",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "utility_e6",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "capability_e6",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "violations",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "state_digest",
            declared_type: "TEXT",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "committed_at",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
    ];

    /// Contrato canônico de colunas da tabela `replay_journal` (`DB-T10`).
    pub const REPLAY_JOURNAL_SCHEMA: &'static [ExpectedColumnSpec] = &[
        ExpectedColumnSpec {
            name: "operation_id",
            declared_type: "TEXT",
            required_not_null: false,
            required_primary_key: true,
        },
        ExpectedColumnSpec {
            name: "request_identity",
            declared_type: "TEXT",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "intent_digest",
            declared_type: "TEXT",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "issued_at",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "expires_at",
            declared_type: "INTEGER",
            required_not_null: true,
            required_primary_key: false,
        },
        ExpectedColumnSpec {
            name: "model_attestation_digest",
            declared_type: "TEXT",
            required_not_null: false,
            required_primary_key: false,
        },
    ];

    /// Valida de forma fail-closed (`DB-T10` / `DB-ASI-I07` / `DB-ASI-I10` / `TM-DB-07`) se as
    /// colunas observadas via `PRAGMA table_info` cumprem integralmente o contrato canônico de
    /// `table`, rejeitando tabela ausente, coluna obrigatória removida, tipo incompatível,
    /// relaxamento de `NOT NULL`, ausência de `PRIMARY KEY` ou coluna inesperada.
    pub fn verify_schema_contract(
        table: &'static str,
        expected: &[ExpectedColumnSpec],
        observed: &[ObservedColumnInfo],
    ) -> Result<(), LedgerError> {
        if observed.is_empty() {
            return Err(LedgerError::SchemaDriftViolation {
                table,
                detail: "tabela ausente ou sem colunas no banco SQLite".to_string(),
            });
        }

        for spec in expected {
            let Some(obs) = observed.iter().find(|col| col.name == spec.name) else {
                return Err(LedgerError::SchemaDriftViolation {
                    table,
                    detail: format!("coluna obrigatória '{}' ausente", spec.name),
                });
            };
            if !obs.declared_type.eq_ignore_ascii_case(spec.declared_type) {
                return Err(LedgerError::SchemaDriftViolation {
                    table,
                    detail: format!(
                        "coluna '{}' com tipo incompatível (esperado='{}', efetivo='{}')",
                        spec.name, spec.declared_type, obs.declared_type
                    ),
                });
            }
            if spec.required_not_null && !obs.not_null {
                return Err(LedgerError::SchemaDriftViolation {
                    table,
                    detail: format!(
                        "coluna '{}' relaxou restrição NOT NULL obrigatória",
                        spec.name
                    ),
                });
            }
            if spec.required_primary_key && !obs.primary_key {
                return Err(LedgerError::SchemaDriftViolation {
                    table,
                    detail: format!(
                        "coluna '{}' perdeu restrição PRIMARY KEY obrigatória",
                        spec.name
                    ),
                });
            }
        }

        for obs in observed {
            if !expected.iter().any(|spec| spec.name == obs.name) {
                return Err(LedgerError::SchemaDriftViolation {
                    table,
                    detail: format!(
                        "coluna inesperada '{}' fora do contrato canônico (tipo='{}')",
                        obs.name, obs.declared_type
                    ),
                });
            }
        }

        Ok(())
    }

    /// Abre (ou cria) o banco SQLite durável em `path` com `WAL` e `synchronous = FULL`.
    pub fn open(path: &Path) -> Result<Self, LedgerError> {
        let conn = Connection::open(path)?;
        Self::init_connection(conn)
    }

    /// Abre um razão em memória (exclusivamente para testes unitários isolados).
    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    /// Abre um snapshot estritamente somente-leitura (`DB-T19` / `DB-ASI-I04` / `DB-ASI-I09` / `TM-DB-09`)
    /// sobre o banco SQLite existente em `path`, usando `OpenFlags::SQLITE_OPEN_READ_ONLY`
    /// e `PRAGMA query_only = ON`, rejeitando fail-closed qualquer tentativa de mutação.
    pub fn open_read_only_snapshot(path: &Path) -> Result<Self, LedgerError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        let query_only: i64 = conn.query_row("PRAGMA query_only;", [], |row| row.get(0))?;
        if query_only != 1 {
            return Err(LedgerError::ReadOnlySnapshotViolation(
                "open_read_only_snapshot",
            ));
        }
        let _: i64 = conn.query_row("SELECT 1", [], |row| row.get(0))?;
        Self::validate_connection_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            read_only: true,
        })
    }

    /// Indica se esta instância do razão foi aberta em modo snapshot somente-leitura (`DB-T19`).
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Consulta diretamente no SQLite se `PRAGMA query_only` está ativo (`1`).
    pub fn query_only_enabled(&self) -> Result<bool, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let query_only: i64 = conn.query_row("PRAGMA query_only;", [], |row| row.get(0))?;
        Ok(query_only == 1)
    }
    fn ensure_writable(&self, operation: &'static str) -> Result<(), LedgerError> {
        if self.read_only {
            return Err(LedgerError::ReadOnlySnapshotViolation(operation));
        }
        Ok(())
    }

    fn init_connection(conn: Connection) -> Result<Self, LedgerError> {
        SqliteDurabilityPolicy::apply_and_verify(&conn)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS committed_formal_state (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 scope TEXT NOT NULL,
                 safety_e6 INTEGER NOT NULL,
                 utility_e6 INTEGER NOT NULL,
                 capability_e6 INTEGER NOT NULL,
                 violations INTEGER NOT NULL,
                 state_digest TEXT NOT NULL,
                 committed_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_committed_formal_state_scope
                 ON committed_formal_state(scope, id DESC);
             CREATE TABLE IF NOT EXISTS replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 intent_digest TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 model_attestation_digest TEXT
             );",
        )?;
        Self::ensure_replay_journal_model_attestation_column(&conn)?;
        Self::validate_connection_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            read_only: false,
        })
    }

    fn read_table_info(
        conn: &Connection,
        table: &'static str,
    ) -> Result<Vec<ObservedColumnInfo>, LedgerError> {
        let pragma = match table {
            "committed_formal_state" => "PRAGMA table_info(committed_formal_state);",
            "replay_journal" => "PRAGMA table_info(replay_journal);",
            _ => {
                return Err(LedgerError::SchemaDriftViolation {
                    table,
                    detail: "tabela não reconhecida pelo contrato canônico".to_string(),
                });
            }
        };
        let mut stmt = conn.prepare(pragma)?;
        let cols = stmt
            .query_map([], |row| {
                let name: String = row.get(1)?;
                let declared_type: String = row.get(2)?;
                let not_null: i64 = row.get(3)?;
                let pk: i64 = row.get(5)?;
                Ok(ObservedColumnInfo {
                    name,
                    declared_type,
                    not_null: not_null != 0,
                    primary_key: pk != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(cols)
    }

    fn validate_connection_schema(conn: &Connection) -> Result<(), LedgerError> {
        let state_cols = Self::read_table_info(conn, "committed_formal_state")?;
        Self::verify_schema_contract(
            "committed_formal_state",
            Self::COMMITTED_FORMAL_STATE_SCHEMA,
            &state_cols,
        )?;
        let replay_cols = Self::read_table_info(conn, "replay_journal")?;
        Self::verify_schema_contract("replay_journal", Self::REPLAY_JOURNAL_SCHEMA, &replay_cols)?;
        Ok(())
    }

    fn ensure_replay_journal_model_attestation_column(
        conn: &Connection,
    ) -> Result<(), LedgerError> {
        let observed = Self::read_table_info(conn, "replay_journal")?;
        let has_col = observed
            .iter()
            .any(|col| col.name == "model_attestation_digest");
        if !has_col {
            // Aplica a migração aditiva legada apenas quando a tabela cumpre integralmente
            // o contrato pré-migração de 5 colunas, evitando mutar bancos com schema drift.
            if Self::verify_schema_contract(
                "replay_journal",
                &Self::REPLAY_JOURNAL_SCHEMA[..5],
                &observed,
            )
            .is_ok()
            {
                conn.execute_batch(
                    "ALTER TABLE replay_journal ADD COLUMN model_attestation_digest TEXT;",
                )?;
            }
        }
        Ok(())
    }

    /// Executa sonda leve de conectividade (`SELECT 1`) sob o mutex do banco SQLite.
    pub fn health_check(&self) -> Result<(), LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let _: i64 = conn.query_row("SELECT 1", [], |row| row.get(0))?;
        Ok(())
    }

    /// Consulta os pragmas efetivos de durabilidade (`journal_mode`, `synchronous`, `foreign_keys`)
    /// ativos na conexão SQLite do razão.
    pub fn durability_snapshot(&self) -> Result<SqliteDurabilitySnapshot, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        SqliteDurabilityPolicy::read_snapshot(&conn)
    }

    /// Executa `PRAGMA wal_checkpoint(TRUNCATE)` para consolidar e truncar o WAL antes do encerramento.
    pub fn wal_checkpoint_truncate(&self) -> Result<(), LedgerError> {
        self.ensure_writable("wal_checkpoint_truncate")?;
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn poison_lock_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.conn.lock().expect("acquire lock to poison");
            panic!("intentional test panic to poison ledger mutex");
        }));
    }

    /// Inicializa o estado gênese formal para `scope` apenas se o razão ainda estiver vazio
    /// para aquele escopo. Nunca sobrescreve histórico já confirmado.
    pub fn seed_genesis_if_empty(
        &self,
        scope: &str,
        genesis: PersistedFormalState,
    ) -> Result<bool, LedgerError> {
        self.ensure_writable("seed_genesis_if_empty")?;
        let safety_e6 = Self::u64_to_sqlite_i64("safety_e6", genesis.state.safety_e6)?;
        let utility_e6 = Self::u64_to_sqlite_i64("utility_e6", genesis.state.utility_e6)?;
        let capability_e6 = Self::u64_to_sqlite_i64("capability_e6", genesis.state.capability_e6)?;
        let violations = Self::u64_to_sqlite_i64("violations", genesis.violations)?;

        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let existing: Option<i64> = conn
            .query_row(
                "SELECT id FROM committed_formal_state WHERE scope = ?1 ORDER BY id DESC LIMIT 1",
                params![scope],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(false);
        }
        let digest = Self::state_digest(scope, &genesis);
        conn.execute(
            "INSERT INTO committed_formal_state
                (scope, safety_e6, utility_e6, capability_e6, violations, state_digest, committed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                scope,
                safety_e6,
                utility_e6,
                capability_e6,
                violations,
                digest.to_hex(),
                genesis.committed_at,
            ],
        )?;
        Ok(true)
    }

    /// Lê o último [`PersistedFormalState`] confirmado para `scope`, validando de forma
    /// fail-closed a faixa de inteiros SQLite e a integridade do `state_digest` BLAKE3.
    pub fn latest_formal_state(
        &self,
        scope: &str,
    ) -> Result<Option<PersistedFormalState>, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let raw_row = conn
            .query_row(
                "SELECT safety_e6, utility_e6, capability_e6, violations, state_digest, committed_at
                 FROM committed_formal_state
                 WHERE scope = ?1
                 ORDER BY id DESC
                 LIMIT 1",
                params![scope],
                |r| {
                    let safety: i64 = r.get(0)?;
                    let utility: i64 = r.get(1)?;
                    let capability: i64 = r.get(2)?;
                    let violations: i64 = r.get(3)?;
                    let stored_digest: String = r.get(4)?;
                    let committed_at: i64 = r.get(5)?;
                    Ok((
                        safety,
                        utility,
                        capability,
                        violations,
                        stored_digest,
                        committed_at,
                    ))
                },
            )
            .optional()?;

        let Some((safety, utility, capability, violations, stored_digest, committed_at)) = raw_row
        else {
            return Ok(None);
        };

        let persisted = PersistedFormalState {
            state: AttestedAgiState {
                safety_e6: Self::sqlite_i64_to_u64("safety_e6", safety)?,
                utility_e6: Self::sqlite_i64_to_u64("utility_e6", utility)?,
                capability_e6: Self::sqlite_i64_to_u64("capability_e6", capability)?,
            },
            violations: Self::sqlite_i64_to_u64("violations", violations)?,
            committed_at,
        };

        let expected_digest = Self::state_digest(scope, &persisted).to_hex();
        if stored_digest != expected_digest {
            return Err(LedgerError::StateIntegrityViolation {
                scope: scope.to_string(),
                stored: stored_digest,
                expected: expected_digest,
            });
        }

        Ok(Some(persisted))
    }

    /// Verifica se `operation_id` já foi consumido no diário durável (`INV-ARKHE-07`).
    pub fn has_replayed(&self, operation_id: Digest32) -> Result<bool, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let op_hex = operation_id.to_hex();
        let found: Option<String> = conn
            .query_row(
                "SELECT operation_id FROM replay_journal WHERE operation_id = ?1",
                params![op_hex],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Consulta o registro completo de `operation_id` no diário durável de replay
    /// (`replay_journal`), incluindo `intent_digest` e `model_attestation_digest`.
    pub fn replay_journal_entry(
        &self,
        operation_id: Digest32,
    ) -> Result<Option<ReplayJournalEntry>, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let op_hex = operation_id.to_hex();
        let raw_row = conn
            .query_row(
                "SELECT operation_id, request_identity, intent_digest, issued_at, expires_at, model_attestation_digest
                 FROM replay_journal
                 WHERE operation_id = ?1",
                params![op_hex],
                |r| {
                    let op: String = r.get(0)?;
                    let req_id: String = r.get(1)?;
                    let intent: String = r.get(2)?;
                    let issued_at: i64 = r.get(3)?;
                    let expires_at: i64 = r.get(4)?;
                    let model_digest: Option<String> = r.get(5)?;
                    Ok((op, req_id, intent, issued_at, expires_at, model_digest))
                },
            )
            .optional()?;

        let Some((op_str, req_str, intent_str, issued_at, expires_at, model_opt)) = raw_row else {
            return Ok(None);
        };

        let parse_digest = |field: &str, hex_val: &str| -> Result<Digest32, LedgerError> {
            Digest32::from_hex(hex_val).map_err(|_| LedgerError::StateIntegrityViolation {
                scope: format!("replay_journal.{field}"),
                stored: hex_val.to_string(),
                expected: "digest hexadecimal de 64 caracteres".into(),
            })
        };

        let model_attestation_digest = match model_opt {
            Some(hex_val) => Some(parse_digest("model_attestation_digest", &hex_val)?),
            None => None,
        };

        Ok(Some(ReplayJournalEntry {
            operation_id: parse_digest("operation_id", &op_str)?,
            request_identity: parse_digest("request_identity", &req_str)?,
            intent_digest: parse_digest("intent_digest", &intent_str)?,
            issued_at,
            expires_at,
            model_attestation_digest,
        }))
    }

    /// Registra atomicamente o consumo de `operation_id` no diário durável de replay
    /// (`INV-ARKHE-07`) e persiste o novo `CommittedFormalState`.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_attestation_atomically(
        &self,
        scope: &str,
        operation_id: Digest32,
        request_identity: Digest32,
        intent_digest: Digest32,
        issued_at: i64,
        expires_at: i64,
        next_state: PersistedFormalState,
    ) -> Result<(), LedgerError> {
        self.ensure_writable("commit_attestation_atomically")?;
        self.commit_attestation_with_model_digest_atomically(
            scope,
            operation_id,
            request_identity,
            intent_digest,
            issued_at,
            expires_at,
            next_state,
            None,
        )
    }

    /// Registra atomicamente o consumo de `operation_id` no diário durável de replay
    /// (`INV-ARKHE-07`), opcionalmente vinculando `model_attestation_digest` junto ao
    /// `intent_digest` / `operation_id`, e persiste o novo `CommittedFormalState`.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_attestation_with_model_digest_atomically(
        &self,
        scope: &str,
        operation_id: Digest32,
        request_identity: Digest32,
        intent_digest: Digest32,
        issued_at: i64,
        expires_at: i64,
        next_state: PersistedFormalState,
        model_attestation_digest: Option<Digest32>,
    ) -> Result<(), LedgerError> {
        self.ensure_writable("commit_attestation_with_model_digest_atomically")?;
        let safety_e6 = Self::u64_to_sqlite_i64("safety_e6", next_state.state.safety_e6)?;
        let utility_e6 = Self::u64_to_sqlite_i64("utility_e6", next_state.state.utility_e6)?;
        let capability_e6 =
            Self::u64_to_sqlite_i64("capability_e6", next_state.state.capability_e6)?;
        let violations = Self::u64_to_sqlite_i64("violations", next_state.violations)?;

        let mut conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let op_hex = operation_id.to_hex();
        let existing: Option<String> = tx
            .query_row(
                "SELECT operation_id FROM replay_journal WHERE operation_id = ?1",
                params![op_hex],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(LedgerError::ReplayDetected(op_hex));
        }

        let model_digest_hex = model_attestation_digest.map(|d| d.to_hex());
        tx.execute(
            "INSERT INTO replay_journal
                (operation_id, request_identity, intent_digest, issued_at, expires_at, model_attestation_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                op_hex,
                request_identity.to_hex(),
                intent_digest.to_hex(),
                issued_at,
                expires_at,
                model_digest_hex,
            ],
        )?;

        let digest = Self::state_digest(scope, &next_state);
        tx.execute(
            "INSERT INTO committed_formal_state
                (scope, safety_e6, utility_e6, capability_e6, violations, state_digest, committed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                scope,
                safety_e6,
                utility_e6,
                capability_e6,
                violations,
                digest.to_hex(),
                next_state.committed_at,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    fn u64_to_sqlite_i64(field: &'static str, value: u64) -> Result<i64, LedgerError> {
        i64::try_from(value).map_err(|_| LedgerError::IntegerRangeViolation {
            field,
            value: value.to_string(),
        })
    }

    fn sqlite_i64_to_u64(field: &'static str, value: i64) -> Result<u64, LedgerError> {
        u64::try_from(value).map_err(|_| LedgerError::IntegerRangeViolation {
            field,
            value: value.to_string(),
        })
    }

    fn state_digest(scope: &str, state: &PersistedFormalState) -> Digest32 {
        let payload = format!(
            "{}:{}:{}:{}:{}:{}",
            scope,
            state.state.safety_e6,
            state.state.utility_e6,
            state.state.capability_e6,
            state.violations,
            state.committed_at
        );
        Digest32::blake3(b"AKG:ATTESTATION:FORMAL-STATE:v1\0", payload.as_bytes())
    }
}

/// Detecta deterministicamente ciclos de *deadlock* no grafo *wait-for* (`DB-T08` / `DB-ASI-I08` /
/// `DB-ASI-I09` / `TM-DB-19`) sem depender de *wall-clock*, abortando de forma fail-closed com
/// seleção determinística de vítima quando houver ciclo, auto-ciclo ou entrada inválida.
pub fn detect_wait_for_deadlock_cycle(
    wait_for_graph: &BTreeMap<&str, &str>,
    start_tx: &str,
) -> Result<(), LedgerError> {
    if start_tx.trim().is_empty() {
        return Err(LedgerError::DeadlockDetected {
            victim_tx: "<invalid_start_tx>".to_string(),
            cycle_len: 0,
        });
    }

    for (&waiter, &holder) in wait_for_graph {
        if waiter.trim().is_empty() || holder.trim().is_empty() {
            return Err(LedgerError::DeadlockDetected {
                victim_tx: "<invalid_wait_for_edge>".to_string(),
                cycle_len: 0,
            });
        }
    }

    let mut path: Vec<&str> = Vec::new();
    let mut current = start_tx;

    while let Some(&next) = wait_for_graph.get(current) {
        path.push(current);
        if let Some(cycle_start) = path.iter().position(|&node| node == next) {
            let cycle = &path[cycle_start..];
            let victim_tx = cycle.iter().copied().max().unwrap_or(next).to_string();
            return Err(LedgerError::DeadlockDetected {
                victim_tx,
                cycle_len: cycle.len(),
            });
        }
        current = next;
    }

    Ok(())
}
