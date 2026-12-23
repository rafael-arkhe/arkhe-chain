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

/// Valor padrão do parâmetro `hnsw.ef_search` no `pgvector`.
pub const DEFAULT_HNSW_EF_SEARCH: u32 = 40;

/// Limite mínimo aceito pelo `pgvector` para `hnsw.ef_search`.
pub const MIN_HNSW_EF_SEARCH: u32 = 1;

/// Limite máximo aceito pelo `pgvector` para `hnsw.ef_search`.
pub const MAX_HNSW_EF_SEARCH: u32 = 1000;

/// Variável de ambiente que parametriza `hnsw.ef_search` no `PgVectorStore`.
pub const ENV_PGVECTOR_EF_SEARCH: &str = "ARKHE_ASK_PGVECTOR_EF_SEARCH";

/// Gatilho objetivo de tamanho da tabela `chunks` (> 5M linhas) para iniciar
/// o particionamento por `HASH(tenant_id)`.
pub const CHUNKS_PARTITION_ROW_THRESHOLD: u64 = 5_000_000;

/// Consulta SQL canônica que aplica em um único round-trip as configurações locais
/// HNSW da transação (`is_local = true`).
pub const APPLY_SEARCH_SETTINGS_SQL: &str =
    "SELECT set_config('hnsw.iterative_scan', $1, true), set_config('hnsw.ef_search', $2, true)";

/// Consulta SQL canônica que aplica atomicamente `app.tenant_id`, `hnsw.iterative_scan`
/// e `hnsw.ef_search` em um único round-trip local à transação (`is_local = true`).
pub const APPLY_TENANT_AND_SEARCH_SETTINGS_SQL: &str =
    "SELECT set_config('app.tenant_id', $1, true), \
            set_config('hnsw.iterative_scan', $2, true), \
            set_config('hnsw.ef_search', $3, true)";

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

/// Configuração de busca vetorial HNSW aplicada por transação no `PgVectorStore`.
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
    /// Valida e constrói a configuração em modo *fail-closed* dentro dos limites
    /// `[MIN_HNSW_EF_SEARCH, MAX_HNSW_EF_SEARCH]` suportados pelo `pgvector`.
    pub fn new(ef_search: u32) -> Result<Self, String> {
        let cfg = Self {
            ef_search,
            iterative_scan: IterativeScanMode::RelaxedOrder,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Define o modo de varredura iterativa HNSW (`hnsw.iterative_scan`).
    pub fn with_iterative_scan(mut self, iterative_scan: IterativeScanMode) -> Self {
        self.iterative_scan = iterative_scan;
        self
    }

    /// Valida em modo *fail-closed* os limites permitidos para `hnsw.ef_search`.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_HNSW_EF_SEARCH..=MAX_HNSW_EF_SEARCH).contains(&self.ef_search) {
            return Err(format!(
                "hnsw.ef_search inválido ({}): valor deve estar entre \
                 {MIN_HNSW_EF_SEARCH} e {MAX_HNSW_EF_SEARCH}",
                self.ef_search
            ));
        }
        Ok(())
    }

    /// Carrega `ARKHE_ASK_PGVECTOR_EF_SEARCH` do ambiente; ausente ou vazio usa o padrão (40).
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(ENV_PGVECTOR_EF_SEARCH) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Ok(Self::default());
                }
                let parsed: u32 = trimmed.parse().map_err(|_| {
                    format!(
                        "{ENV_PGVECTOR_EF_SEARCH} inválido ({trimmed:?}): informe um inteiro \
                         entre {MIN_HNSW_EF_SEARCH} e {MAX_HNSW_EF_SEARCH}"
                    )
                })?;
                Self::new(parsed)
            }
            Err(_) => Ok(Self::default()),
        }
    }

    /// Retorna o valor configurado para `hnsw.ef_search`.
    pub fn ef_search(&self) -> u32 {
        self.ef_search
    }

    /// Retorna o modo configurado para `hnsw.iterative_scan`.
    pub fn iterative_scan(&self) -> IterativeScanMode {
        self.iterative_scan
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
            pool: tokio::sync::OnceCell::new(),
            search_config: PgVectorSearchConfig::default(),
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
            pool: tokio::sync::OnceCell::new(),
            search_config,
        })
    }

    pub fn new(pool: impl Into<RlsPool>, embedder: Arc<dyn Embedder>) -> Self {
        Self {
            pool: pool.into(),
            embedder,
            search_config: PgVectorSearchConfig::default(),
        }
    }

    /// Define a configuração HNSW (`hnsw.ef_search` e `hnsw.iterative_scan`) aplicada em cada transação de busca.
    pub fn with_search_config(mut self, search_config: PgVectorSearchConfig) -> Self {
        self.search_config = search_config;
        self
    }

    /// Retorna a configuração HNSW ativa neste `PgVectorStore`.
    pub fn search_config(&self) -> PgVectorSearchConfig {
        self.search_config
    }

    /// Abre transação escopada ao `tenant_id` aplicando atomicamente `app.tenant_id`,
    /// `hnsw.iterative_scan` e `hnsw.ef_search` em um único round-trip (`is_local = true`).
    pub async fn begin_tenant_search(
        &self,
        tenant_id: &str,
    ) -> Result<crate::rls::TenantTx<'_>, String> {
        self.search_config.validate()?;
        self.pool
            .begin_tenant_with_hnsw(
                tenant_id,
                self.search_config.iterative_scan.as_sql_value(),
                &self.search_config.ef_search.to_string(),
            )
            .await
    }

    /// Aplica os parâmetros locais de transação HNSW (`hnsw.iterative_scan` e `hnsw.ef_search`).
    pub async fn apply_search_settings(&self, conn: &mut sqlx::PgConnection) -> Result<(), String> {
        self.search_config.validate()?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL hnsw.iterative_scan = {}",
            self.search_config.iterative_scan.as_sql_value()
        )))
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("iterative scan: {e}"))?;
        sqlx::query("SELECT set_config('hnsw.ef_search', $1, true)")
            .bind(self.search_config.ef_search.to_string())
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("hnsw.ef_search: {e}"))?;
        Ok(())
    }

    /// Amostra a estimativa de linhas vivas da tabela `chunks` (ou suas partições HASH) e publica a métrica
    /// Prometheus `arkhe_ask_chunks_table_rows` (gatilho de particionamento > 5M linhas).
    pub async fn sample_chunks_row_estimate(&self) -> Result<u64, String> {
        let (rows,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(n_live_tup), 0)::bigint \
             FROM pg_stat_user_tables \
             WHERE relname = 'chunks' OR relname LIKE 'chunks_p%'",
        )
        .fetch_one(self.pool.raw_pool())
        .await
        .map_err(|e| format!("chunks row estimate: {e}"))?;
        let estimate = u64::try_from(rows.max(0)).unwrap_or(0);
        crate::telemetry::record_chunks_table_rows(estimate);
        Ok(estimate)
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
        self.apply_search_settings(tx.conn()).await?;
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
    pool: tokio::sync::OnceCell<RlsPool>,
    search_config: PgVectorSearchConfig,
}

/// Parses `database_url` into [`sqlx::postgres::PgConnectOptions`] for pgvector connections,
/// disabling the prepared statement cache (`statement_cache_capacity(0)`) when
/// `ARKHE_PG_TRANSACTION_POOLING=true` (required by PgBouncer `pool_mode = transaction`).
pub fn pgvector_connect_options(
    database_url: &str,
) -> Result<sqlx::postgres::PgConnectOptions, String> {
    let capacity = crate::events::default_statement_cache_capacity();
    crate::events::parse_pg_connect_options(database_url, capacity)
        .map_err(|e| format!("parse DATABASE_URL: {e}"))
}

impl LazyPgVectorStore {
    /// Define a configuração HNSW (`hnsw.ef_search`) propagada ao `PgVectorStore`.
    pub fn with_search_config(mut self, search_config: PgVectorSearchConfig) -> Self {
        self.search_config = search_config;
        self
    }

    /// Retorna a configuração HNSW ativa neste `LazyPgVectorStore`.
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
                    .with_search_config(self.search_config)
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
            .with_search_config(self.search_config)
            .retrieve(tenant_id, query, k)
            .await
    }
}
