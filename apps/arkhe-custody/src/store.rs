//! Durable PostgreSQL and in-memory storage backends for `arkhe-custody`.

use crate::bundle::{CustodySagaStatus, MultiRailCustodyBundle};
use crate::CustodyError;
use async_trait::async_trait;
use sqlx::{PgPool, Row};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Persistence contract for multi-rail custody bundles.
#[async_trait]
pub trait CustodyStore: Send + Sync {
    async fn ping(&self) -> Result<(), CustodyError>;
    async fn insert_bundle(&self, bundle: &MultiRailCustodyBundle) -> Result<(), CustodyError>;
    async fn get_bundle(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, CustodyError>;
    async fn update_bundle(&self, bundle: &MultiRailCustodyBundle) -> Result<(), CustodyError>;

    /// Lista pares `(tenant_id, receipt_id)` pendentes de ancoragem externa (Rekor e/ou Bitcoin).
    async fn list_unanchored(
        &self,
        _require_rekor: bool,
        _require_bitcoin: bool,
        _limit: usize,
    ) -> Result<Vec<(String, String)>, CustodyError> {
        Ok(Vec::new())
    }
}

/// PostgreSQL-backed durable custody store using `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PgCustodyStore {
    pool: PgPool,
    sweep_tenants: Arc<RwLock<BTreeSet<String>>>,
}

impl PgCustodyStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            sweep_tenants: Arc::new(RwLock::new(BTreeSet::new())),
        }
    }

    /// Configura a lista inicial de tenants autorizados para varredura de recuperação sob FORCE RLS.
    pub fn with_sweep_tenants(self, tenants: impl IntoIterator<Item = String>) -> Self {
        let mut set = BTreeSet::new();
        for tenant in tenants {
            let trimmed = tenant.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        Self {
            pool: self.pool,
            sweep_tenants: Arc::new(RwLock::new(set)),
        }
    }

    /// Registra um `tenant_id` autorizado para varreduras periódicas de registros não ancorados.
    pub async fn register_sweep_tenant(&self, tenant_id: &str) {
        let trimmed = tenant_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = self.sweep_tenants.write().await;
        guard.insert(trimmed.to_string());
    }

    /// Executa consulta leve somente leitura (`SELECT 1`) para sonda de prontidão PostgreSQL.
    pub async fn ping(&self) -> Result<(), CustodyError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| CustodyError::Storage(format!("postgres ping failed: {e}")))
    }

    /// Read-only startup readiness probe verifying that the current database
    /// role is neither `SUPERUSER` nor `BYPASSRLS`, `public.custody_records`
    /// exists, enforces `ENABLE` + `FORCE ROW LEVEL SECURITY`, and grants
    /// `SELECT, INSERT, UPDATE` to the current database role (zero runtime DDL).
    pub async fn verify_ready(&self) -> Result<(), CustodyError> {
        let (rolname, rolsuper, rolbypassrls): (String, bool, bool) = sqlx::query_as(
            "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            CustodyError::Storage(format!(
                "falha ao inspecionar privilégios da role PostgreSQL de custódia: {e}"
            ))
        })?;
        if rolsuper || rolbypassrls {
            return Err(CustodyError::Storage(format!(
                "FAIL_CLOSED: conexão PostgreSQL do arkhe-custody não pode usar role com SUPERUSER ou BYPASSRLS (role atual: {rolname})"
            )));
        }

        let row: Option<(bool, bool)> = sqlx::query_as(
            r#"
            SELECT
                c.relrowsecurity AND c.relforcerowsecurity,
                has_table_privilege(c.oid, 'SELECT')
                    AND has_table_privilege(c.oid, 'INSERT')
                    AND has_table_privilege(c.oid, 'UPDATE')
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = 'custody_records'
              AND c.relkind IN ('r', 'p')
            "#,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| CustodyError::Storage(format!("custody readiness probe failed: {e}")))?;

        let Some((force_rls, has_privs)) = row else {
            return Err(CustodyError::Storage(
                "public.custody_records table missing; apply migrations via arkhe-sql-migrate"
                    .into(),
            ));
        };
        if !force_rls {
            return Err(CustodyError::Storage(
                "public.custody_records is missing ENABLE/FORCE ROW LEVEL SECURITY".into(),
            ));
        }
        if !has_privs {
            return Err(CustodyError::Storage(
                "current PostgreSQL role lacks SELECT/INSERT/UPDATE on public.custody_records"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Retorna referência ao pool `PgPool` subjacente (ex.: para encerramento gracioso).
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

#[async_trait]
impl CustodyStore for PgCustodyStore {
    async fn ping(&self) -> Result<(), CustodyError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| CustodyError::Storage(format!("database ping failed: {e}")))
    }

    async fn insert_bundle(&self, bundle: &MultiRailCustodyBundle) -> Result<(), CustodyError> {
        let tenant_id = bundle.snapshot_checkpoint.tenant_id.trim();
        if tenant_id.is_empty() {
            return Err(CustodyError::InvalidRequest(
                "snapshot_checkpoint.tenant_id must be non-empty".into(),
            ));
        }
        let bundle_json = serde_json::to_value(bundle)
            .map_err(|e| CustodyError::Storage(format!("serialize bundle failed: {e}")))?;
        let rekor_log_index = bundle.rekor_witness.as_ref().map(|w| w.log_index as i64);
        let bitcoin_txid = bundle.bitcoin_anchor.as_ref().map(|a| a.txid.as_str());
        let bitcoin_confirmations = bundle
            .bitcoin_anchor
            .as_ref()
            .map(|a| a.proof.confirmations as i32);
        let saga_status = bundle.saga_status.map(|s| s.as_str());

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                CustodyError::Storage(format!("begin custody insert tx failed: {e}"))
            })?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| CustodyError::Storage(format!("set app.tenant_id failed: {e}")))?;

        sqlx::query(
            r#"
            INSERT INTO custody_records (
                receipt_id,
                tenant_id,
                commitment_digest_hex,
                query_digest_hex,
                answer_digest_hex,
                mmr_root_hex,
                snapshot_id,
                tsa_sealed,
                rekor_log_index,
                bitcoin_txid,
                bitcoin_confirmations,
                saga_status,
                bundle_json,
                created_at_unix,
                updated_at_unix
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            "#,
        )
        .bind(&bundle.receipt_id)
        .bind(tenant_id)
        .bind(&bundle.commitment_digest_hex)
        .bind(&bundle.query_digest_hex)
        .bind(&bundle.answer_digest_hex)
        .bind(hex::encode(bundle.snapshot_checkpoint.mmr_root))
        .bind(&bundle.snapshot_checkpoint.snapshot_id)
        .bind(!bundle.rfc3161_token_der_b64.is_empty())
        .bind(rekor_log_index)
        .bind(bitcoin_txid)
        .bind(bitcoin_confirmations)
        .bind(saga_status)
        .bind(bundle_json)
        .bind(bundle.created_at_unix)
        .bind(bundle.created_at_unix)
        .execute(&mut *tx)
        .await
        .map_err(|e| CustodyError::Storage(format!("insert custody record failed: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| CustodyError::Storage(format!("commit custody insert tx failed: {e}")))?;
        self.register_sweep_tenant(tenant_id).await;
        Ok(())
    }

    async fn get_bundle(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, CustodyError> {
        let tenant_id = tenant_id.trim();
        if tenant_id.is_empty() {
            return Err(CustodyError::InvalidRequest(
                "tenant_id must be non-empty".into(),
            ));
        }

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                CustodyError::Storage(format!("begin custody select tx failed: {e}"))
            })?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| CustodyError::Storage(format!("set app.tenant_id failed: {e}")))?;

        let row = sqlx::query(
            r#"
            SELECT bundle_json
            FROM custody_records
            WHERE tenant_id = $1 AND receipt_id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(receipt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| CustodyError::Storage(format!("select custody record failed: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| CustodyError::Storage(format!("commit custody select tx failed: {e}")))?;

        let Some(row) = row else {
            return Ok(None);
        };
        let bundle_json: serde_json::Value = row
            .try_get("bundle_json")
            .map_err(|e| CustodyError::Storage(format!("decode bundle_json column failed: {e}")))?;
        let bundle: MultiRailCustodyBundle = serde_json::from_value(bundle_json)
            .map_err(|e| CustodyError::Storage(format!("deserialize bundle failed: {e}")))?;
        Ok(Some(bundle))
    }

    async fn update_bundle(&self, bundle: &MultiRailCustodyBundle) -> Result<(), CustodyError> {
        let tenant_id = bundle.snapshot_checkpoint.tenant_id.trim();
        if tenant_id.is_empty() {
            return Err(CustodyError::InvalidRequest(
                "snapshot_checkpoint.tenant_id must be non-empty".into(),
            ));
        }
        let bundle_json = serde_json::to_value(bundle)
            .map_err(|e| CustodyError::Storage(format!("serialize bundle failed: {e}")))?;
        let rekor_log_index = bundle.rekor_witness.as_ref().map(|w| w.log_index as i64);
        let bitcoin_txid = bundle.bitcoin_anchor.as_ref().map(|a| a.txid.as_str());
        let bitcoin_confirmations = bundle
            .bitcoin_anchor
            .as_ref()
            .map(|a| a.proof.confirmations as i32);
        let saga_status = bundle.saga_status.map(|s| s.as_str());
        let now = chrono::Utc::now().timestamp();

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                CustodyError::Storage(format!("begin custody update tx failed: {e}"))
            })?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| CustodyError::Storage(format!("set app.tenant_id failed: {e}")))?;

        let result = sqlx::query(
            r#"
            UPDATE custody_records
            SET rekor_log_index = $3,
                bitcoin_txid = $4,
                bitcoin_confirmations = $5,
                saga_status = $6,
                bundle_json = $7,
                updated_at_unix = $8
            WHERE tenant_id = $1 AND receipt_id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(&bundle.receipt_id)
        .bind(rekor_log_index)
        .bind(bitcoin_txid)
        .bind(bitcoin_confirmations)
        .bind(saga_status)
        .bind(bundle_json)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| CustodyError::Storage(format!("update custody record failed: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| CustodyError::Storage(format!("commit custody update tx failed: {e}")))?;

        if result.rows_affected() == 0 {
            return Err(CustodyError::NotFound(bundle.receipt_id.clone()));
        }
        Ok(())
    }

    async fn list_unanchored(
        &self,
        require_rekor: bool,
        require_bitcoin: bool,
        limit: usize,
    ) -> Result<Vec<(String, String)>, CustodyError> {
        if (!require_rekor && !require_bitcoin) || limit == 0 {
            return Ok(Vec::new());
        }
        let tenants: Vec<String> = {
            let guard = self.sweep_tenants.read().await;
            guard.iter().cloned().collect()
        };
        let mut pending = Vec::new();
        for tenant_id in tenants {
            if pending.len() >= limit {
                break;
            }
            let remaining = (limit - pending.len()) as i64;
            let mut tx = self.pool.begin().await.map_err(|e| {
                CustodyError::Storage(format!("begin custody unanchored sweep tx failed: {e}"))
            })?;
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(&tenant_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| CustodyError::Storage(format!("set app.tenant_id failed: {e}")))?;

            let rows = sqlx::query(
                r#"
                SELECT receipt_id
                FROM custody_records
                WHERE tenant_id = $1
                  AND (($2 AND rekor_log_index IS NULL) OR ($3 AND bitcoin_txid IS NULL))
                  AND COALESCE(bundle_json->>'saga_status', '') NOT IN ('compensation_required', 'compensated')
                ORDER BY created_at_unix ASC, receipt_id ASC
                LIMIT $4
                "#,
            )
            .bind(&tenant_id)
            .bind(require_rekor)
            .bind(require_bitcoin)
            .bind(remaining)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| {
                CustodyError::Storage(format!("sweep unanchored custody records failed: {e}"))
            })?;

            tx.commit().await.map_err(|e| {
                CustodyError::Storage(format!("commit custody unanchored sweep tx failed: {e}"))
            })?;

            for row in rows {
                let receipt_id: String = row.try_get("receipt_id").map_err(|e| {
                    CustodyError::Storage(format!("decode receipt_id column failed: {e}"))
                })?;
                pending.push((tenant_id.clone(), receipt_id));
            }
        }
        Ok(pending)
    }
}

/// In-memory custody store for unit and integration testing without a live Postgres instance.
#[derive(Debug, Default)]
pub struct InMemoryCustodyStore {
    records: RwLock<HashMap<String, MultiRailCustodyBundle>>,
}

impl InMemoryCustodyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl CustodyStore for InMemoryCustodyStore {
    async fn ping(&self) -> Result<(), CustodyError> {
        Ok(())
    }

    async fn insert_bundle(&self, bundle: &MultiRailCustodyBundle) -> Result<(), CustodyError> {
        let mut guard = self.records.write().await;
        if guard.contains_key(&bundle.receipt_id) {
            return Err(CustodyError::Storage(format!(
                "duplicate receipt_id {}",
                bundle.receipt_id
            )));
        }
        guard.insert(bundle.receipt_id.clone(), bundle.clone());
        Ok(())
    }

    async fn get_bundle(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, CustodyError> {
        let guard = self.records.read().await;
        Ok(guard
            .get(receipt_id)
            .filter(|b| b.snapshot_checkpoint.tenant_id == tenant_id)
            .cloned())
    }

    async fn update_bundle(&self, bundle: &MultiRailCustodyBundle) -> Result<(), CustodyError> {
        let mut guard = self.records.write().await;
        match guard.get(&bundle.receipt_id) {
            Some(existing)
                if existing.snapshot_checkpoint.tenant_id
                    == bundle.snapshot_checkpoint.tenant_id =>
            {
                guard.insert(bundle.receipt_id.clone(), bundle.clone());
                Ok(())
            }
            _ => Err(CustodyError::NotFound(bundle.receipt_id.clone())),
        }
    }

    async fn list_unanchored(
        &self,
        require_rekor: bool,
        require_bitcoin: bool,
        limit: usize,
    ) -> Result<Vec<(String, String)>, CustodyError> {
        if (!require_rekor && !require_bitcoin) || limit == 0 {
            return Ok(Vec::new());
        }
        let guard = self.records.read().await;
        let mut items: Vec<(i64, String, String)> = guard
            .values()
            .filter(|b| {
                !matches!(
                    b.saga_status,
                    Some(CustodySagaStatus::CompensationRequired | CustodySagaStatus::Compensated)
                ) && ((require_rekor && b.rekor_witness.is_none())
                    || (require_bitcoin && b.bitcoin_anchor.is_none()))
            })
            .map(|b| {
                (
                    b.created_at_unix,
                    b.snapshot_checkpoint.tenant_id.clone(),
                    b.receipt_id.clone(),
                )
            })
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        items.truncate(limit);
        Ok(items
            .into_iter()
            .map(|(_, tenant_id, receipt_id)| (tenant_id, receipt_id))
            .collect())
    }
}
