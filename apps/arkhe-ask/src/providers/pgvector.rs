//! pgvector chunk store — sqlx + pgvector 0.4.
//!
//! The query is embedded with the injected `Embedder` (the same Azure
//! provider), then matched with cosine distance (`<=>`) over an HNSW index.
//! `vector(1536)` matches the explicitly requested 1536 dimensions; a different embedding
//! dimension requires recreating the table.

use crate::pipeline::{ChunkStore, Embedder, StoredChunk};
use crate::rls::RlsPool;
use async_trait::async_trait;
use pgvector::Vector;
use sqlx::PgPool;
use std::sync::Arc;

/// Variável de ambiente para configurar `hnsw.ef_search` por transação de busca.
pub const ENV_HNSW_EF_SEARCH: &str = "ARKHE_PGVECTOR_HNSW_EF_SEARCH";

/// Valor padrão de `hnsw.ef_search` quando `ARKHE_PGVECTOR_HNSW_EF_SEARCH` não está definida.
pub const DEFAULT_HNSW_EF_SEARCH: u32 = 64;

/// Limite inferior permitido para `hnsw.ef_search`.
pub const MIN_HNSW_EF_SEARCH: u32 = 16;

/// Limite superior permitido para `hnsw.ef_search`.
pub const MAX_HNSW_EF_SEARCH: u32 = 512;

/// Modo de varredura iterativa HNSW do pgvector 0.8+ (`hnsw.iterative_scan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IterativeScanMode {
    Off,
    #[default]
    RelaxedOrder,
    StrictOrder,
}

impl IterativeScanMode {
    /// Retorna o valor literal SQL válido para `SET LOCAL hnsw.iterative_scan = ...`.
    pub fn as_sql_value(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::RelaxedOrder => "relaxed_order",
            Self::StrictOrder => "strict_order",
        }
    }
}

/// Parâmetros de consulta HNSW aplicados localmente em cada transação de busca no `PgVectorStore`.
///
/// Os índices HNSW em `chunks` (e em suas partições HASH por `tenant_id`) são construídos
/// com parâmetros explícitos `WITH (m = 16, ef_construction = 128)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgVectorSearchConfig {
    pub ef_search: u32,
    pub iterative_scan: IterativeScanMode,
}

impl Default for PgVectorSearchConfig {
    fn default() -> Self {
        Self {
            ef_search: DEFAULT_HNSW_EF_SEARCH,
            iterative_scan: IterativeScanMode::RelaxedOrder,
        }
    }
}

impl PgVectorSearchConfig {
    /// Cria uma configuração validada, rejeitando `ef_search` fora da faixa `16..=512`.
    pub fn new(ef_search: u32, iterative_scan: IterativeScanMode) -> Result<Self, String> {
        let cfg = Self {
            ef_search,
            iterative_scan,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Valida a faixa permitida de `ef_search` (`16..=512`).
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_HNSW_EF_SEARCH..=MAX_HNSW_EF_SEARCH).contains(&self.ef_search) {
            return Err(format!(
                "{ENV_HNSW_EF_SEARCH} fora da faixa permitida ({MIN_HNSW_EF_SEARCH}..={MAX_HNSW_EF_SEARCH}): {}",
                self.ef_search
            ));
        }
        Ok(())
    }

    /// Faz o parsing e validação de um valor textual opcional para `ARKHE_PGVECTOR_HNSW_EF_SEARCH`.
    pub fn parse_ef_search(raw: Option<&str>) -> Result<u32, String> {
        let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(DEFAULT_HNSW_EF_SEARCH);
        };
        let value: u32 = raw.parse().map_err(|_| {
            format!(
                "{ENV_HNSW_EF_SEARCH} inválido (esperado inteiro em {MIN_HNSW_EF_SEARCH}..={MAX_HNSW_EF_SEARCH}): {raw}"
            )
        })?;
        Self::new(value, IterativeScanMode::default())?;
        Ok(value)
    }

    /// Carrega a configuração de busca HNSW a partir de `ARKHE_PGVECTOR_HNSW_EF_SEARCH`.
    pub fn from_env() -> Result<Self, String> {
        let raw = std::env::var(ENV_HNSW_EF_SEARCH).ok();
        let ef_search = Self::parse_ef_search(raw.as_deref())?;
        Ok(Self {
            ef_search,
            iterative_scan: IterativeScanMode::RelaxedOrder,
        })
    }
}

pub struct PgVectorStore {
    pool: RlsPool,
    embedder: Arc<dyn Embedder>,
    search_config: PgVectorSearchConfig,
}

/// Run embedded SQLx migrations when connected as a privileged role.
///
/// When running under a restricted application role (such as `arkhe_ask_app`
/// with `NOSUPERUSER NOBYPASSRLS`), DDL migrations must be applied beforehand
/// by an administrative role. In that case we verify the migrated schema and
/// `ask_assert_tenant()` RLS helper are already present in the search path.
pub(crate) async fn run_migrations_if_privileged(pool: &PgPool) -> Result<(), String> {
    let (can_migrate, schema_ready): (bool, bool) = sqlx::query_as(
        "SELECT (rolsuper OR rolcreaterole), \
                (to_regclass('chunks') IS NOT NULL \
                 AND to_regclass('ask_verified_outbox') IS NOT NULL \
                 AND to_regclass('ask_proof_anchors') IS NOT NULL \
                 AND to_regclass('ask_kafka_cursors') IS NOT NULL \
                 AND to_regclass('ask_custody_batches') IS NOT NULL \
                 AND to_regclass('ask_custody_receipts') IS NOT NULL \
                 AND to_regclass('ask_kafka_quarantine') IS NOT NULL \
                 AND to_regprocedure('ask_assert_tenant()') IS NOT NULL \
                 AND to_regprocedure('ask_quarantine_count()') IS NOT NULL) \
         FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("migration capability check: {e}"))?;

    if can_migrate {
        sqlx::migrate!("./migrations")
            .run(pool)
            .await
            .map_err(|e| format!("tenant migration: {e}"))?;
        return Ok(());
    }

    if !schema_ready {
        return Err(
            "arkhe-ask schema is not migrated and current role lacks privileges to run migrations; \
             apply apps/arkhe-ask/migrations/*.sql as an admin role"
                .into(),
        );
    }

    Ok(())
}

impl PgVectorStore {
    /// Store that connects (and migrates) on first use, so the synchronous
    /// startup wiring can be built before an async pool exists. Connection
    /// or migration failure on first use surfaces as a store error.
    pub fn lazy(database_url: String, embedder: Arc<dyn Embedder>) -> LazyPgVectorStore {
        LazyPgVectorStore {
            database_url,
            embedder,
            search_config: PgVectorSearchConfig::default(),
            pool: tokio::sync::OnceCell::new(),
        }
    }

    /// Store lazy com configuração explícita de parâmetros HNSW validada.
    pub fn lazy_with_config(
        database_url: String,
        embedder: Arc<dyn Embedder>,
        search_config: PgVectorSearchConfig,
    ) -> Result<LazyPgVectorStore, String> {
        search_config.validate()?;
        Ok(LazyPgVectorStore {
            database_url,
            embedder,
            search_config,
            pool: tokio::sync::OnceCell::new(),
        })
    }

    pub fn new(pool: impl Into<RlsPool>, embedder: Arc<dyn Embedder>) -> Self {
        Self {
            pool: pool.into(),
            embedder,
            search_config: PgVectorSearchConfig::default(),
        }
    }

    /// Configura `hnsw.ef_search` e `hnsw.iterative_scan` com validação fail-closed.
    pub fn with_search_config(
        mut self,
        search_config: PgVectorSearchConfig,
    ) -> Result<Self, String> {
        search_config.validate()?;
        self.search_config = search_config;
        Ok(self)
    }

    pub fn search_config(&self) -> PgVectorSearchConfig {
        self.search_config
    }

    /// Idempotent: safe on every boot, with or without the initdb script.
    pub async fn migrate(&self) -> Result<(), String> {
        self.pool.migrate_if_privileged().await
    }

    /// Upsert one chunk; embedding comes from the injected embedder.
    pub async fn insert(&self, tenant_id: &str, id: &str, text: &str) -> Result<(), String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let embedding = self.embedder.embed(text).await?;
        let vector = Vector::from(embedding);
        let mut tx = self.pool.begin_tenant(tenant_id).await?;
        sqlx::query(
            "INSERT INTO chunks (tenant_id, id, text, embedding) VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, id) DO UPDATE SET text = EXCLUDED.text, embedding = EXCLUDED.embedding",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(text)
        .bind(vector)
        .execute(tx.conn())
        .await
        .map_err(|e| format!("insert: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("insert commit: {e}"))?;
        Ok(())
    }

    pub fn rls_pool(&self) -> &RlsPool {
        &self.pool
    }

    pub fn pool(&self) -> &PgPool {
        self.pool.raw_pool()
    }
}

#[async_trait]
impl ChunkStore for PgVectorStore {
    async fn retrieve(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        self.search_config.validate()?;
        let embedding = self.embedder.embed(query).await?;
        let vector = Vector::from(embedding);
        let mut tx = self.pool.begin_tenant(tenant_id).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL hnsw.iterative_scan = {}",
            self.search_config.iterative_scan.as_sql_value()
        )))
        .execute(tx.conn())
        .await
        .map_err(|e| format!("iterative scan: {e}"))?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL hnsw.ef_search = {}",
            self.search_config.ef_search
        )))
        .execute(tx.conn())
        .await
        .map_err(|e| format!("hnsw ef_search: {e}"))?;
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "WITH nearest AS MATERIALIZED (
                SELECT tenant_id, id, text, embedding <=> $2 AS distance
                FROM chunks WHERE tenant_id = $1 ORDER BY embedding <=> $2 LIMIT $3
             ) SELECT tenant_id, id, text FROM nearest ORDER BY distance + 0",
        )
        .bind(tenant_id)
        .bind(vector)
        .bind(i64::try_from(k).map_err(|_| "k exceeds database limit")?)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| format!("query: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("query commit: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|(tenant_id, id, text)| StoredChunk {
                tenant_id,
                id,
                text,
            })
            .collect())
    }
}

/// First-use-connecting chunk store over pgvector.
pub struct LazyPgVectorStore {
    database_url: String,
    embedder: Arc<dyn Embedder>,
    search_config: PgVectorSearchConfig,
    pool: tokio::sync::OnceCell<RlsPool>,
}

impl LazyPgVectorStore {
    pub fn search_config(&self) -> PgVectorSearchConfig {
        self.search_config
    }

    async fn connected(&self) -> Result<RlsPool, String> {
        let pool = self
            .pool
            .get_or_try_init(|| async {
                let pool_cfg = crate::events::DbPoolConfig {
                    max_connections: 5,
                    ..crate::events::DbPoolConfig::http_from_env()
                };
                let raw = pool_cfg
                    .connect(&self.database_url)
                    .await
                    .map_err(|e| format!("connect: {e}"))?;
                let pool = RlsPool::new(raw);
                PgVectorStore::new(pool.clone(), Arc::clone(&self.embedder))
                    .with_search_config(self.search_config)?
                    .migrate()
                    .await?;
                Ok::<RlsPool, String>(pool)
            })
            .await?;
        Ok(pool.clone())
    }
}

#[async_trait]
impl ChunkStore for LazyPgVectorStore {
    async fn retrieve(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let pool = self.connected().await?;
        PgVectorStore::new(pool, Arc::clone(&self.embedder))
            .with_search_config(self.search_config)?
            .retrieve(tenant_id, query, k)
            .await
    }
}
