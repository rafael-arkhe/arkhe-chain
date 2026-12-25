//! Shared PostgreSQL authority, not independently replicated per-cloud locks.
use crate::replica::{ReplicaBundle, ReplicaTrust};
use sqlx::{PgPool, Row};
type Error = Box<dyn std::error::Error + Send + Sync>;

/// Instrução SQL canônica de isolamento exigida para operações de `control_ctx`.
pub const CONTROL_CTX_ISOLATION_SQL: &str = "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE";

/// Nível de isolamento SQL para transações de fencing no `arkhe-wormgraph`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FencingIsolationLevel {
    /// Isolamento `SERIALIZABLE` obrigatório para operações de `control_ctx`.
    Serializable,
}

impl FencingIsolationLevel {
    /// Retorna a instrução SQL canônica de configuração de isolamento da transação.
    #[must_use]
    pub const fn set_transaction_sql(self) -> &'static str {
        match self {
            Self::Serializable => CONTROL_CTX_ISOLATION_SQL,
        }
    }
}

/// Contexto de operação do plano de controle (`control_ctx`) para transações de fencing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlCtx {
    /// Identificador da operação de controle executada sob isolamento `SERIALIZABLE`.
    pub operation: String,
    /// Nível de isolamento SQL obrigatório para o contexto de controle.
    pub isolation_level: FencingIsolationLevel,
}

impl ControlCtx {
    /// Cria um contexto de plano de controle (`control_ctx`) com isolamento `SERIALIZABLE`.
    pub fn new(operation: impl Into<String>) -> Result<Self, String> {
        let operation = operation.into();
        let trimmed = operation.trim();
        if trimmed.is_empty() {
            return Err("FAIL_CLOSED: operação de control_ctx não pode ser vazia".into());
        }
        Ok(Self {
            operation: trimmed.to_owned(),
            isolation_level: FencingIsolationLevel::Serializable,
        })
    }

    /// Contexto canônico para [`promote_after_external_anchor`].
    #[must_use]
    pub fn promote_after_external_anchor() -> Self {
        Self {
            operation: "promote_after_external_anchor".to_owned(),
            isolation_level: FencingIsolationLevel::Serializable,
        }
    }

    /// Retorna a instrução SQL de isolamento exigida para esta operação de `control_ctx`.
    #[must_use]
    pub const fn isolation_sql(&self) -> &'static str {
        self.isolation_level.set_transaction_sql()
    }
}

/// Caller must first verify the external transparency bundle for these exact
/// snapshot bytes. This native gate checks epoch, contents and latest storage
/// prefix again. An operator-only pool is required; runtime roles have no UPDATE.
pub async fn promote_after_external_anchor(
    pool: &PgPool,
    bundle: &ReplicaBundle,
    trust: &ReplicaTrust,
    login: &str,
) -> Result<u64, Error> {
    let control_ctx = ControlCtx::promote_after_external_anchor();
    promote_after_external_anchor_in_control_ctx(pool, bundle, trust, login, &control_ctx).await
}

/// Executa a promoção do escritor sob um [`ControlCtx`] explícito com isolamento
/// `SERIALIZABLE` obrigatório.
pub async fn promote_after_external_anchor_in_control_ctx(
    pool: &PgPool,
    bundle: &ReplicaBundle,
    trust: &ReplicaTrust,
    login: &str,
    control_ctx: &ControlCtx,
) -> Result<u64, Error> {
    if control_ctx.operation.trim().is_empty() {
        return Err("FAIL_CLOSED: operação de control_ctx vazia".into());
    }
    bundle.verify(trust)?;
    let epoch = i64::try_from(bundle.writer_epoch)?;
    let next = epoch.checked_add(1).ok_or("epoch exhausted")?;
    let mut tx = pool.begin().await?;
    sqlx::query(control_ctx.isolation_sql())
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL lock_timeout = '10s'")
        .execute(&mut *tx)
        .await?;
    let update=sqlx::query("UPDATE wormgraph_writer_fence SET epoch=$1,owner_login=$2::name WHERE tenant_id=$3 AND epoch=$4 AND owner_login<>$2::name AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$2 AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb) AND pg_has_role($2,'arkhe_append','MEMBER') RETURNING epoch")
        .bind(next).bind(login).bind(&bundle.checkpoint.tenant_id).bind(epoch).fetch_optional(&mut *tx).await?;
    if update.is_none() {
        return Err("stale promotion or invalid new writer login".into());
    }
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM wormgraph_records WHERE tenant_id=$1")
            .bind(&bundle.checkpoint.tenant_id)
            .fetch_one(&mut *tx)
            .await?;
    if count as usize != bundle.records.len() {
        return Err("replica is not the complete committed authority prefix".into());
    }
    let latest=sqlx::query("SELECT leaf_count,mmr_root FROM mmr_checkpoints WHERE tenant_id=$1 AND stream_id=$2 ORDER BY leaf_count DESC LIMIT 1")
        .bind(&bundle.checkpoint.tenant_id).bind(&bundle.checkpoint.stream_id).fetch_one(&mut *tx).await?;
    if latest.try_get::<i64, _>("leaf_count")? as u64 != bundle.checkpoint.leaf_count
        || latest.try_get::<Vec<u8>, _>("mmr_root")? != bundle.checkpoint.root
    {
        return Err("replica does not match latest committed checkpoint".into());
    }
    tx.commit().await?;
    Ok(next as u64)
}

#[cfg(test)]
mod tests {
    use super::{ControlCtx, FencingIsolationLevel, CONTROL_CTX_ISOLATION_SQL};

    #[test]
    fn control_ctx_promote_enforces_serializable_isolation() {
        let ctx = ControlCtx::promote_after_external_anchor();
        assert_eq!(ctx.operation, "promote_after_external_anchor");
        assert_eq!(ctx.isolation_level, FencingIsolationLevel::Serializable);
        assert_eq!(
            ctx.isolation_sql(),
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"
        );
        assert_eq!(ctx.isolation_sql(), CONTROL_CTX_ISOLATION_SQL);
        assert!(!ctx.isolation_sql().contains("READ COMMITTED"));
    }

    #[test]
    fn control_ctx_rejects_empty_operation_fail_closed() {
        assert!(ControlCtx::new("").is_err());
        assert!(ControlCtx::new("   ").is_err());
        let custom = ControlCtx::new("control_ctx.promote").unwrap();
        assert_eq!(custom.operation, "control_ctx.promote");
        assert_eq!(custom.isolation_sql(), CONTROL_CTX_ISOLATION_SQL);
    }
}
