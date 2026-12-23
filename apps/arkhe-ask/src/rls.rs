//! Typed PostgreSQL Row-Level Security (RLS) session wrappers for `arkhe-ask`.
//!
//! Encapsulates the raw [`PgPool`] so callers cannot accidentally execute queries
//! against RLS-protected tables (`chunks`, `ask_verified_outbox`,
//! `ask_custody_receipts`, `ask_kafka_quarantine`) without first establishing either:
//! - a tenant context (`SELECT set_config('app.tenant_id', $1, true)`) via [`RlsPool::begin_tenant`],
//! - the least-privilege outbox relay role (`SET LOCAL ROLE arkhe_ask_relay`) via [`RlsPool::begin_relay`],
//! - the least-privilege custody worker role (`SET LOCAL ROLE arkhe_ask_custody_worker`) via [`RlsPool::begin_custody_worker`], or
//! - the least-privilege quarantine worker role (`SET LOCAL ROLE arkhe_ask_quarantine_worker`) via [`RlsPool::begin_quarantine_worker`].

use sqlx::{PgConnection, PgPool, Postgres, Transaction};

/// Encapsulated PostgreSQL pool that requires typed transaction handles for
/// RLS-protected queries.
#[derive(Clone, Debug)]
pub struct RlsPool {
    pool: PgPool,
}

impl RlsPool {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Run embedded SQLx migrations when connected as a privileged role, or
    /// verify that the migrated schema and `ask_assert_tenant()` helper are
    /// already present under a restricted application role.
    pub async fn migrate_if_privileged(&self) -> Result<(), String> {
        crate::providers::pgvector::run_migrations_if_privileged(&self.pool).await
    }

    /// Begin a tenant-scoped transaction (`app.tenant_id` bound via `set_config(..., true)`).
    pub async fn begin_tenant(&self, tenant_id: &str) -> Result<TenantTx<'_>, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("tenant tx begin: {e}"))?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("tenant context: {e}"))?;
        Ok(TenantTx {
            tx,
            tenant_id: tenant_id.to_owned(),
        })
    }

    /// Begin a tenant-scoped transaction and apply local HNSW search parameters
    /// (`app.tenant_id`, `hnsw.iterative_scan`, `hnsw.ef_search`) atomically in a single round-trip.
    pub async fn begin_tenant_with_hnsw(
        &self,
        tenant_id: &str,
        iterative_scan: &str,
        ef_search: &str,
    ) -> Result<TenantTx<'_>, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("tenant tx begin: {e}"))?;
        sqlx::query(crate::providers::pgvector::APPLY_TENANT_AND_SEARCH_SETTINGS_SQL)
            .bind(tenant_id)
            .bind(iterative_scan)
            .bind(ef_search)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("tenant and search context: {e}"))?;
        Ok(TenantTx {
            tx,
            tenant_id: tenant_id.to_owned(),
        })
    }

    /// Begin an outbox relay transaction under `SET LOCAL ROLE arkhe_ask_relay`.
    pub async fn begin_relay(&self) -> Result<RelayTx<'_>, String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("relay tx begin: {e}"))?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("relay role: {e}"))?;
        Ok(RelayTx { tx })
    }

    /// Begin a custody batch worker transaction under `SET LOCAL ROLE arkhe_ask_custody_worker`.
    pub async fn begin_custody_worker(&self) -> Result<CustodyWorkerTx<'_>, String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("custody worker tx begin: {e}"))?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_custody_worker")
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("custody worker role: {e}"))?;
        Ok(CustodyWorkerTx { tx })
    }

    /// Begin a Kafka poison-pill quarantine worker transaction under `SET LOCAL ROLE arkhe_ask_quarantine_worker`.
    pub async fn begin_quarantine_worker(&self) -> Result<QuarantineWorkerTx<'_>, String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("quarantine worker tx begin: {e}"))?;
        sqlx::query("SET LOCAL ROLE arkhe_ask_quarantine_worker")
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("quarantine worker role: {e}"))?;
        Ok(QuarantineWorkerTx { tx })
    }

    /// Fail closed if the PostgreSQL connection uses a `SUPERUSER` or `BYPASSRLS` role.
    pub async fn reject_privileged_role(&self) -> Result<(), String> {
        let (rolname, rolsuper, rolbypassrls): (String, bool, bool) = sqlx::query_as(
            "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("falha ao inspecionar privilégios da role PostgreSQL: {e}"))?;
        if rolsuper || rolbypassrls {
            return Err(format!(
                "FAIL_CLOSED: conexão PostgreSQL do arkhe-ask não pode usar role com SUPERUSER ou BYPASSRLS (role atual: {rolname})"
            ));
        }
        Ok(())
    }
    /// Begin a transaction for non-RLS system metadata tables
    /// (`ask_proof_anchors`, `ask_kafka_cursors`). Callers that subsequently
    /// access an RLS-protected table within the same transaction must call
    /// [`SystemTx::set_tenant`] first.
    pub async fn begin_system(&self) -> Result<SystemTx<'_>, String> {
        let tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("system tx begin: {e}"))?;
        Ok(SystemTx { tx })
    }

    /// Close the underlying connection pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Escape hatch for readiness probes and integration test fixtures only.
    #[doc(hidden)]
    pub fn raw_pool(&self) -> &PgPool {
        &self.pool
    }
}

impl From<PgPool> for RlsPool {
    fn from(pool: PgPool) -> Self {
        Self::new(pool)
    }
}

/// Active PostgreSQL transaction scoped to a validated `app.tenant_id`.
pub struct TenantTx<'a> {
    tx: Transaction<'a, Postgres>,
    tenant_id: String,
}

impl<'a> TenantTx<'a> {
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), String> {
        self.tx.commit().await.map_err(|e| e.to_string())
    }

    pub async fn rollback(self) -> Result<(), String> {
        self.tx.rollback().await.map_err(|e| e.to_string())
    }
}

/// Active PostgreSQL transaction running under `SET LOCAL ROLE arkhe_ask_relay`.
pub struct RelayTx<'a> {
    tx: Transaction<'a, Postgres>,
}

impl<'a> RelayTx<'a> {
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), String> {
        self.tx.commit().await.map_err(|e| e.to_string())
    }

    pub async fn rollback(self) -> Result<(), String> {
        self.tx.rollback().await.map_err(|e| e.to_string())
    }
}

/// Active PostgreSQL transaction running under `SET LOCAL ROLE arkhe_ask_custody_worker`.
pub struct CustodyWorkerTx<'a> {
    tx: Transaction<'a, Postgres>,
}

impl<'a> CustodyWorkerTx<'a> {
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), String> {
        self.tx.commit().await.map_err(|e| e.to_string())
    }

    pub async fn rollback(self) -> Result<(), String> {
        self.tx.rollback().await.map_err(|e| e.to_string())
    }
}

/// Active PostgreSQL transaction running under `SET LOCAL ROLE arkhe_ask_quarantine_worker`.
pub struct QuarantineWorkerTx<'a> {
    tx: Transaction<'a, Postgres>,
}

impl<'a> QuarantineWorkerTx<'a> {
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), String> {
        self.tx.commit().await.map_err(|e| e.to_string())
    }

    pub async fn rollback(self) -> Result<(), String> {
        self.tx.rollback().await.map_err(|e| e.to_string())
    }
}

/// Active PostgreSQL transaction for non-RLS system metadata tables
/// (`ask_proof_anchors`, `ask_kafka_cursors`), with explicit tenant-switching
/// support for batched Kafka consumer transactions.
pub struct SystemTx<'a> {
    tx: Transaction<'a, Postgres>,
}

impl<'a> SystemTx<'a> {
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn set_tenant(&mut self, tenant_id: &str) -> Result<(), String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *self.tx)
            .await
            .map_err(|e| format!("tenant context: {e}"))?;
        Ok(())
    }

    pub async fn commit(self) -> Result<(), String> {
        self.tx.commit().await.map_err(|e| e.to_string())
    }

    pub async fn rollback(self) -> Result<(), String> {
        self.tx.rollback().await.map_err(|e| e.to_string())
    }
}
