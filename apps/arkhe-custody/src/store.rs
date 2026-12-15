//! Durable PostgreSQL and in-memory storage backends for `arkhe-custody`.

use crate::bundle::MultiRailCustodyBundle;
use crate::CustodyError;
use async_trait::async_trait;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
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
}

/// PostgreSQL-backed durable custody store using `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PgCustodyStore {
    pool: PgPool,
}

impl PgCustodyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Runs embedded SQL migrations from `apps/arkhe-custody/migrations/`.
    pub async fn run_migrations(&self) -> Result<(), CustodyError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| CustodyError::Storage(format!("migration failed: {e}")))
    }

    /// Executa consulta leve somente leitura (`SELECT 1`) para sonda de prontidão PostgreSQL.
    pub async fn ping(&self) -> Result<(), CustodyError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| CustodyError::Storage(format!("postgres ping failed: {e}")))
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
        let bundle_json = serde_json::to_value(bundle)
            .map_err(|e| CustodyError::Storage(format!("serialize bundle failed: {e}")))?;
        let rekor_log_index = bundle.rekor_witness.as_ref().map(|w| w.log_index as i64);
        let bitcoin_txid = bundle.bitcoin_anchor.as_ref().map(|a| a.txid.as_str());
        let bitcoin_confirmations = bundle
            .bitcoin_anchor
            .as_ref()
            .map(|a| a.proof.confirmations as i32);

        sqlx::query(
            r#"
            INSERT INTO custody_records (
                receipt_id,
                commitment_digest_hex,
                query_digest_hex,
                answer_digest_hex,
                mmr_root_hex,
                snapshot_id,
                tsa_sealed,
                rekor_log_index,
                bitcoin_txid,
                bitcoin_confirmations,
                bundle_json,
                created_at_unix,
                updated_at_unix
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(&bundle.receipt_id)
        .bind(&bundle.commitment_digest_hex)
        .bind(&bundle.query_digest_hex)
        .bind(&bundle.answer_digest_hex)
        .bind(hex::encode(bundle.snapshot_checkpoint.mmr_root))
        .bind(&bundle.snapshot_checkpoint.snapshot_id)
        .bind(!bundle.rfc3161_token_der_b64.is_empty())
        .bind(rekor_log_index)
        .bind(bitcoin_txid)
        .bind(bitcoin_confirmations)
        .bind(bundle_json)
        .bind(bundle.created_at_unix)
        .bind(bundle.created_at_unix)
        .execute(&self.pool)
        .await
        .map_err(|e| CustodyError::Storage(format!("insert custody record failed: {e}")))?;
        Ok(())
    }

    async fn get_bundle(
        &self,
        _tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, CustodyError> {
        let row = sqlx::query(
            r#"
            SELECT bundle_json
            FROM custody_records
            WHERE receipt_id = $1
            "#,
        )
        .bind(receipt_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| CustodyError::Storage(format!("select custody record failed: {e}")))?;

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
        let bundle_json = serde_json::to_value(bundle)
            .map_err(|e| CustodyError::Storage(format!("serialize bundle failed: {e}")))?;
        let rekor_log_index = bundle.rekor_witness.as_ref().map(|w| w.log_index as i64);
        let bitcoin_txid = bundle.bitcoin_anchor.as_ref().map(|a| a.txid.as_str());
        let bitcoin_confirmations = bundle
            .bitcoin_anchor
            .as_ref()
            .map(|a| a.proof.confirmations as i32);
        let now = chrono::Utc::now().timestamp();

        let result = sqlx::query(
            r#"
            UPDATE custody_records
            SET rekor_log_index = $2,
                bitcoin_txid = $3,
                bitcoin_confirmations = $4,
                bundle_json = $5,
                updated_at_unix = $6
            WHERE receipt_id = $1
            "#,
        )
        .bind(&bundle.receipt_id)
        .bind(rekor_log_index)
        .bind(bitcoin_txid)
        .bind(bitcoin_confirmations)
        .bind(bundle_json)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| CustodyError::Storage(format!("update custody record failed: {e}")))?;

        if result.rows_affected() == 0 {
            return Err(CustodyError::NotFound(bundle.receipt_id.clone()));
        }
        Ok(())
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
        if !guard.contains_key(&bundle.receipt_id) {
            return Err(CustodyError::NotFound(bundle.receipt_id.clone()));
        }
        guard.insert(bundle.receipt_id.clone(), bundle.clone());
        Ok(())
    }
}
