//! AKG-ONTO-0001 — Entity resolution backend abstraction.
//!
//! ACTION is **not** an FS attribute: it is the blocking key. Under blocking
//! by action, every training pair has `gamma[ACTION] = 1`, so the attribute
//! has no variance in training and degenerates (see `docs/adr/ADR-004-invariant-resolver.md`).
//! The informative FS attributes are `(condition, modality)`.

use std::collections::HashMap;

use crate::constitution_graph::{InvariantId, Modality};

/// Number of FS comparison attributes (condition, modality).
pub const FS_ATTRIBUTES: usize = 2;

pub const ATTR_CONDITION: usize = 0;
pub const ATTR_MODALITY: usize = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct Invariant {
    pub id: InvariantId,
    pub modality: Modality,
    pub action: String,
    pub condition: String,
    pub specificity: u32,
    pub enacted_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonVector {
    /// Per-attribute agreement over `(condition, modality)`.
    pub gamma: [u8; FS_ATTRIBUTES],
}

impl ComparisonVector {
    pub fn agreements(&self) -> usize {
        self.gamma.iter().filter(|g| **g == 1).count()
    }
}

/// Typed error returned by entity-resolution backend operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErBackendError {
    /// Failed to acquire the backend connection lock (e.g. poisoned mutex).
    LockPoisoned(String),
    /// Underlying storage or query engine error.
    Storage(String),
    /// Invalid row data or index conversion failure.
    InvalidData(String),
}

impl std::fmt::Display for ErBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockPoisoned(msg) => write!(f, "backend lock poisoned: {msg}"),
            Self::Storage(msg) => write!(f, "backend storage error: {msg}"),
            Self::InvalidData(msg) => write!(f, "backend invalid data: {msg}"),
        }
    }
}

impl std::error::Error for ErBackendError {}

#[cfg(feature = "duckdb-backend")]
impl From<duckdb::Error> for ErBackendError {
    fn from(err: duckdb::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

pub trait ErBackend: Send + Sync {
    /// Unknown by default: audit resolution fails closed unless a backend
    /// explicitly declares its supported blocking/comparison semantics.
    fn comparison_version(&self) -> Option<crate::resolution_binding::ComparisonVersion> {
        None
    }
    /// Blocking: valid, unique index pairs. Output is quadratic within a block.
    fn candidate_pairs(
        &self,
        invariants: &[Invariant],
    ) -> Result<Vec<(usize, usize)>, ErBackendError>;

    /// Comparison: per-attribute agreement for a pair.
    fn comparison_vector(&self, a: &Invariant, b: &Invariant) -> ComparisonVector;
}

// --- In-memory backend (default) ---

pub struct InMemoryBackend;

impl ErBackend for InMemoryBackend {
    fn comparison_version(&self) -> Option<crate::resolution_binding::ComparisonVersion> {
        Some(crate::resolution_binding::ComparisonVersion::AsciiExactV1)
    }
    fn candidate_pairs(
        &self,
        invariants: &[Invariant],
    ) -> Result<Vec<(usize, usize)>, ErBackendError> {
        let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, inv) in invariants.iter().enumerate() {
            groups
                .entry(inv.action.to_ascii_lowercase())
                .or_default()
                .push(i);
        }
        let mut pairs = Vec::new();
        for indices in groups.values() {
            for i in 0..indices.len() {
                for j in (i + 1)..indices.len() {
                    pairs.push((indices[i], indices[j]));
                }
            }
        }
        pairs.sort_unstable();
        Ok(pairs)
    }

    fn comparison_vector(&self, a: &Invariant, b: &Invariant) -> ComparisonVector {
        let mut gamma = [0u8; FS_ATTRIBUTES];
        gamma[ATTR_CONDITION] = (a.condition.eq_ignore_ascii_case(&b.condition)) as u8;
        gamma[ATTR_MODALITY] = (a.modality == b.modality) as u8;
        ComparisonVector { gamma }
    }
}

// --- DuckDB backend (feature-gated) ---

#[cfg(feature = "duckdb-backend")]
pub struct DuckDbBackend {
    conn: std::sync::Mutex<duckdb::Connection>,
}

#[cfg(feature = "duckdb-backend")]
impl DuckDbBackend {
    pub fn new() -> Result<Self, ErBackendError> {
        let conn = duckdb::Connection::open_in_memory()?;
        conn.execute_batch("CREATE TABLE invariants (idx BIGINT, action TEXT);")?;
        Ok(Self {
            conn: std::sync::Mutex::new(conn),
        })
    }

    /// Construct a backend from an existing DuckDB connection (e.g. for custom setup or error tests).
    pub fn from_connection(conn: duckdb::Connection) -> Self {
        Self {
            conn: std::sync::Mutex::new(conn),
        }
    }
}

#[cfg(feature = "duckdb-backend")]
impl ErBackend for DuckDbBackend {
    fn comparison_version(&self) -> Option<crate::resolution_binding::ComparisonVersion> {
        InMemoryBackend.comparison_version()
    }
    fn candidate_pairs(
        &self,
        invariants: &[Invariant],
    ) -> Result<Vec<(usize, usize)>, ErBackendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|err| ErBackendError::LockPoisoned(err.to_string()))?;
        conn.execute_batch("DELETE FROM invariants;")?;
        {
            let mut appender = conn.appender("invariants")?;
            for (i, inv) in invariants.iter().enumerate() {
                let idx = i64::try_from(i).map_err(|err| {
                    ErBackendError::InvalidData(format!("invalid invariant index {i}: {err}"))
                })?;
                let action = inv.action.to_ascii_lowercase();
                appender.append_row(duckdb::params![idx, action])?;
            }
            appender.flush()?;
        }
        let mut stmt = conn.prepare(
            "SELECT a.idx, b.idx FROM invariants a
             JOIN invariants b ON a.action = b.action AND a.idx < b.idx
             ORDER BY a.idx, b.idx",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        let mut pairs = Vec::new();
        for row in rows {
            let (left, right) = row?;
            let left = usize::try_from(left).map_err(|err| {
                ErBackendError::InvalidData(format!("invalid left index {left}: {err}"))
            })?;
            let right = usize::try_from(right).map_err(|err| {
                ErBackendError::InvalidData(format!("invalid right index {right}: {err}"))
            })?;
            pairs.push((left, right));
        }
        Ok(pairs)
    }

    fn comparison_vector(&self, a: &Invariant, b: &Invariant) -> ComparisonVector {
        InMemoryBackend.comparison_vector(a, b)
    }
}
