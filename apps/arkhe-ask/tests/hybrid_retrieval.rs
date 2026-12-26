use arkhe_ask::pipeline::{AskResponse, ChunkStore, StoredChunk};
use arkhe_ask::providers::{invariant::InvariantRetriever, EchoProvider};
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use tower::ServiceExt;
mod support;

fn chunk(tenant: &str, id: &str, text: &str) -> StoredChunk {
    StoredChunk {
        tenant_id: tenant.into(),
        id: id.into(),
        text: text.into(),
    }
}
fn corpus() -> Vec<StoredChunk> {
    vec![
        chunk("a", "pay", "Pagamentos exigem aprovação humana."),
        chunk("a", "logs", "Logs preservam evidências de execução."),
        chunk("b", "pay", "Pagamentos secretos do outro tenant."),
    ]
}
struct Dense(Result<Vec<StoredChunk>, String>);
#[async_trait]
impl ChunkStore for Dense {
    async fn retrieve(&self, _: &str, _: &str, _: usize) -> Result<Vec<StoredChunk>, String> {
        self.0.clone()
    }
}
fn store(dense: Result<Vec<StoredChunk>, String>) -> InvariantRetriever<Dense> {
    InvariantRetriever::new(Dense(dense), corpus(), 1.2, 0.75, 60, 32).unwrap()
}

#[tokio::test]
async fn question_through_http_hybrid_reranking_citations_and_inclusion() {
    use arkhe_ask::providers::invariant::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;

    // Dense deliberately ranks the irrelevant invariant first.
    let snapshot = corpus();
    let base = store(Ok(vec![snapshot[1].clone(), snapshot[0].clone()]));
    let root = base.snapshot_root("a").unwrap();
    let sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let trust = SnapshotCheckpointTrust::single_key("corpus-k1", sk.verifying_key().to_bytes());
    let mut checkpoints = BTreeMap::new();
    for tenant in ["a", "b"] {
        let tenant_root = base.snapshot_root(tenant).unwrap();
        let tenant_leaves = base.snapshot_leaf_count(tenant).unwrap();
        let cp = SignedSnapshotCheckpoint::sign(
            tenant,
            format!("snap-{tenant}-v1"),
            tenant_root,
            tenant_leaves,
            1_760_000_000,
            "corpus-k1",
            &sk,
        )
        .unwrap();
        checkpoints.insert(tenant.to_string(), cp);
    }
    let retriever = base.with_signed_checkpoints(checkpoints, &trust).unwrap();
    let app = arkhe_ask::router(Box::new(retriever), Box::new(EchoProvider));
    let response = app
        .oneshot(
            Request::post("/v1/ask")
                .header("content-type", "application/json")
                .header("x-tenant-id", "a")
                .body(Body::from(
                    r#"{"query":"Pagamentos exigem aprovação humana?"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let answer: AskResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(answer.answer, snapshot[0].text);
    assert_eq!(answer.citation_proof.evidence_ids, ["pay"]);
    assert_eq!(answer.chunk_evidence.len(), 1);
    let proof = &answer.chunk_evidence[0];
    assert!(proof.verify("a", &root));
    assert!(proof.verify_with_checkpoint("a", &trust).is_ok());
    assert!(!proof.verify("b", &root));
    assert!(proof.verify_with_checkpoint("b", &trust).is_err());
    assert!(!proof.verify("a", &[0; 32]));
    let mut forged_key = sk.verifying_key().to_bytes();
    forged_key[0] ^= 1;
    let forged_trust = SnapshotCheckpointTrust::single_key("corpus-k1", forged_key);
    assert!(proof.verify_with_checkpoint("a", &forged_trust).is_err());
    let mut unsigned = proof.clone();
    unsigned.snapshot_checkpoint = None;
    assert!(unsigned.verify_with_checkpoint("a", &trust).is_err());
    let mut tampered = proof.clone();
    tampered.text.push('!');
    assert!(!tampered.verify("a", &root));
    let mut tampered = proof.clone();
    tampered.id = "logs".into();
    assert!(!tampered.verify("a", &root));
    let mut tampered = proof.clone();
    tampered.inclusion_proof.leaf_index = 99;
    assert!(!tampered.verify("a", &root));
    let mut tampered = proof.clone();
    tampered.inclusion_proof.leaf_count = 0;
    assert!(!tampered.verify("a", &root));
    let mut tampered = proof.clone();
    tampered.inclusion_proof.proof.hashes[0][0] ^= 1;
    assert!(!tampered.verify("a", &root));
}

#[tokio::test]
async fn dense_outage_is_lexical_fallback_but_forged_evidence_is_rejected() {
    let batch = store(Err("offline".into()))
        .retrieve_evidenced("a", "aprovação", 4)
        .await
        .unwrap();
    assert_eq!(batch.chunks[0].id, "pay");
    assert_eq!(batch.evidence.len(), 1);
    for forged in [
        chunk("b", "pay", "Pagamentos secretos do outro tenant."),
        chunk("a", "pay", "conteúdo divergente"),
        chunk("a", "unknown", "aprovação"),
    ] {
        assert!(store(Ok(vec![forged]))
            .retrieve("a", "aprovação", 4)
            .await
            .is_err());
    }
    assert!(store(Err("offline".into()))
        .retrieve("unknown", "aprovação", 4)
        .await
        .unwrap()
        .is_empty());
    assert!(store(Err("offline".into()))
        .retrieve("", "aprovação", 4)
        .await
        .is_err());
    assert!(store(Err("offline".into()))
        .retrieve("a", "aprovação", 0)
        .await
        .unwrap()
        .is_empty());
}

#[test]
fn snapshot_identity_is_order_independent_and_tenant_bound() {
    let first = store(Err("offline".into()));
    let mut reversed = corpus();
    reversed.reverse();
    let second =
        InvariantRetriever::new(Dense(Err("offline".into())), reversed, 1.2, 0.75, 60, 32).unwrap();
    assert_eq!(first.snapshot_root("a"), second.snapshot_root("a"));
    assert_ne!(first.snapshot_root("a"), first.snapshot_root("b"));
    let duplicate = vec![corpus()[0].clone(), corpus()[0].clone()];
    assert!(InvariantRetriever::new(Dense(Ok(vec![])), duplicate, 1.2, 0.75, 60, 32).is_err());
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL via DATABASE_URL; uses an isolated temporary schema"]
async fn pgvector_hybrid_question_returns_verified_snapshot_evidence() {
    use arkhe_ask::pipeline::{AskPipeline, Embedder};
    use arkhe_ask::providers::pgvector::PgVectorStore;
    use std::sync::Arc;
    struct FixtureEmbedder;
    #[async_trait]
    impl Embedder for FixtureEmbedder {
        async fn embed(&self, text: &str) -> Result<Vec<f32>, String> {
            let mut vector = vec![0.0; 1536];
            vector[0] = 1.0;
            // Deliberately wrong dense ranking for the question.
            if text.starts_with("Pagamentos exigem") {
                vector[1] = 1.0;
            }
            Ok(vector)
        }
    }
    let (journal, admin, schema) = support::fixture().await;
    let dense = PgVectorStore::new(journal.pool().clone(), Arc::new(FixtureEmbedder));
    dense.migrate().await.unwrap();
    for entry in corpus() {
        dense
            .insert(&entry.tenant_id, &entry.id, &entry.text)
            .await
            .unwrap();
    }
    let query = "Quem deve aprovar pagamentos? aprovação humana";
    assert_eq!(dense.retrieve("a", query, 2).await.unwrap()[0].id, "logs");
    let retriever = InvariantRetriever::new(dense, corpus(), 1.2, 0.75, 60, 32).unwrap();
    let root = retriever.snapshot_root("a").unwrap();
    let response = AskPipeline::new(retriever, EchoProvider)
        .ask("a", query)
        .await
        .unwrap();
    assert_eq!(response.citation_proof.evidence_ids, ["pay"]);
    assert!(response.chunk_evidence[0].verify("a", &root));
    support::cleanup(&journal, admin, schema).await;
}

#[tokio::test]
async fn pipeline_rejects_tampered_inclusion_before_generation() {
    use arkhe_ask::pipeline::{AskPipeline, GeneratedAnswer, LlmProvider, RetrievalBatch};
    struct Corrupt;
    #[async_trait]
    impl ChunkStore for Corrupt {
        async fn retrieve(&self, _: &str, _: &str, _: usize) -> Result<Vec<StoredChunk>, String> {
            unreachable!()
        }
        async fn retrieve_evidenced(
            &self,
            tenant: &str,
            query: &str,
            k: usize,
        ) -> Result<RetrievalBatch, String> {
            let mut batch = store(Err("offline".into()))
                .retrieve_evidenced(tenant, query, k)
                .await?;
            batch.evidence[0].inclusion_proof.root[0] ^= 1;
            Ok(batch)
        }
    }
    struct NeverGenerate;
    #[async_trait]
    impl LlmProvider for NeverGenerate {
        async fn answer(&self, _: &str, _: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
            panic!("invalid evidence reached generator")
        }
    }
    assert!(AskPipeline::new(Corrupt, NeverGenerate)
        .ask("a", "aprovação")
        .await
        .is_err());
}

#[tokio::test]
async fn pipeline_enforces_signed_snapshot_checkpoint_before_trusting_mmr_root() {
    use arkhe_ask::pipeline::AskPipeline;
    use arkhe_ask::providers::invariant::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;

    let sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let trust = SnapshotCheckpointTrust::single_key("corpus-k1", sk.verifying_key().to_bytes());

    // Unsigned retriever must be rejected when snapshot_trust is enforced.
    let unsigned_retriever = store(Err("offline".into()));
    let err = AskPipeline::new(unsigned_retriever, EchoProvider)
        .with_snapshot_trust(trust.clone())
        .ask("a", "Pagamentos exigem aprovação humana?")
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("missing signed snapshot checkpoint"));

    // Properly signed retriever succeeds and produces verifiable ChunkEvidence.
    let base = store(Err("offline".into()));
    let mut checkpoints = BTreeMap::new();
    for (tenant, count) in [("a", 2usize), ("b", 1usize)] {
        let root = base.snapshot_root(tenant).unwrap();
        let cp = SignedSnapshotCheckpoint::sign(
            tenant,
            format!("snap-{tenant}-v1"),
            root,
            count,
            1_760_000_000,
            "corpus-k1",
            &sk,
        )
        .unwrap();
        checkpoints.insert(tenant.to_string(), cp);
    }
    let signed_retriever = base.with_signed_checkpoints(checkpoints, &trust).unwrap();
    let response = AskPipeline::new(signed_retriever, EchoProvider)
        .with_snapshot_trust(trust.clone())
        .ask("a", "Pagamentos exigem aprovação humana?")
        .await
        .unwrap();
    assert_eq!(response.chunk_evidence.len(), 1);
    response.chunk_evidence[0]
        .verify_with_checkpoint("a", &trust)
        .unwrap();
}

#[test]
fn test_pgvector_hnsw_ef_search_bound_and_applied() {
    use arkhe_ask::pipeline::Embedder;
    use arkhe_ask::providers::pgvector::{
        PgVectorSearchConfig, PgVectorStore, APPLY_SEARCH_SETTINGS_SQL,
        APPLY_TENANT_AND_SEARCH_SETTINGS_SQL, CHUNKS_PARTITION_ROW_THRESHOLD,
        DEFAULT_HNSW_EF_SEARCH, ENV_PGVECTOR_EF_SEARCH, MAX_HNSW_EF_SEARCH, MIN_HNSW_EF_SEARCH,
    };
    use std::sync::{Arc, Mutex};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    struct DummyEmbedder;
    #[async_trait]
    impl Embedder for DummyEmbedder {
        async fn embed(&self, _text: &str) -> Result<Vec<f32>, String> {
            Ok(vec![0.0; 1536])
        }
    }

    // Limites fail-closed de hnsw.ef_search.
    assert_eq!(
        PgVectorSearchConfig::default().ef_search(),
        DEFAULT_HNSW_EF_SEARCH
    );
    assert_eq!(DEFAULT_HNSW_EF_SEARCH, 40);
    assert!(PgVectorSearchConfig::new(0).is_err());
    assert!(PgVectorSearchConfig::new(MAX_HNSW_EF_SEARCH + 1).is_err());
    assert_eq!(
        PgVectorSearchConfig::new(MIN_HNSW_EF_SEARCH)
            .unwrap()
            .ef_search(),
        1
    );
    assert_eq!(
        PgVectorSearchConfig::new(MAX_HNSW_EF_SEARCH)
            .unwrap()
            .ef_search(),
        1000
    );

    let cfg_128 = PgVectorSearchConfig::new(128).unwrap();
    let lazy = PgVectorStore::lazy(
        "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe".into(),
        Arc::new(DummyEmbedder),
    )
    .with_search_config(cfg_128);
    assert_eq!(lazy.search_config(), cfg_128);

    // Parsing via variável de ambiente ARKHE_ASK_PGVECTOR_EF_SEARCH.
    {
        let _guard = ENV_LOCK.lock().unwrap();
        let prev = std::env::var(ENV_PGVECTOR_EF_SEARCH).ok();

        std::env::remove_var(ENV_PGVECTOR_EF_SEARCH);
        assert_eq!(
            PgVectorSearchConfig::from_env().unwrap().ef_search(),
            DEFAULT_HNSW_EF_SEARCH
        );

        std::env::set_var(ENV_PGVECTOR_EF_SEARCH, " 128 ");
        assert_eq!(PgVectorSearchConfig::from_env().unwrap().ef_search(), 128);

        for invalid in ["0", "1001", "-10", "nao-numerico"] {
            std::env::set_var(ENV_PGVECTOR_EF_SEARCH, invalid);
            assert!(
                PgVectorSearchConfig::from_env().is_err(),
                "esperado erro fail-closed para {ENV_PGVECTOR_EF_SEARCH}={invalid:?}"
            );
        }

        match prev {
            Some(v) => std::env::set_var(ENV_PGVECTOR_EF_SEARCH, v),
            None => std::env::remove_var(ENV_PGVECTOR_EF_SEARCH),
        }
    }

    // Gatilho objetivo de particionamento HASH(tenant_id) > 5M linhas e métrica Prometheus.
    assert_eq!(CHUNKS_PARTITION_ROW_THRESHOLD, 5_000_000);
    arkhe_ask::telemetry::record_chunks_table_rows(CHUNKS_PARTITION_ROW_THRESHOLD + 1);
    let rendered = arkhe_observability::render_metrics();
    assert!(
        rendered.contains("arkhe_ask_chunks_table_rows"),
        "métrica arkhe_ask_chunks_table_rows ausente em /metrics: {rendered}"
    );

    // Verificação estática do contrato de limpeza de schema (sem índices redundantes e colunas órfãs).
    let drop_pending =
        include_str!("../migrations/20261220000013_outbox_drop_pending_idx_concurrently.sql");
    let drop_claimable =
        include_str!("../migrations/20261220000014_outbox_drop_claimable_idx_concurrently.sql");
    let drop_columns =
        include_str!("../migrations/20261220000015_outbox_drop_orphan_lease_columns.sql");
    assert_eq!(
        drop_pending.lines().next(),
        Some("-- no-transaction"),
        "migração 013 com DROP INDEX CONCURRENTLY deve iniciar com `-- no-transaction`"
    );
    assert_eq!(
        drop_claimable.lines().next(),
        Some("-- no-transaction"),
        "migração 014 com DROP INDEX CONCURRENTLY deve iniciar com `-- no-transaction`"
    );
    assert!(drop_pending.contains("DROP INDEX CONCURRENTLY IF EXISTS ask_verified_pending_idx"));
    assert!(drop_claimable
        .contains("DROP INDEX CONCURRENTLY IF EXISTS ask_verified_outbox_claimable_idx"));
    assert!(drop_columns.contains("DROP COLUMN IF EXISTS lease_expires_at"));
    assert!(drop_columns.contains("DROP COLUMN IF EXISTS lease_owner"));

    // Verificação do contrato de consolidação em chamada única `SELECT set_config(..., true)`
    // (sem múltiplos statements separados por `;` e sem interpolação `SET LOCAL`).
    assert!(
        !APPLY_SEARCH_SETTINGS_SQL.contains(';'),
        "APPLY_SEARCH_SETTINGS_SQL deve ser um único statement SQL: {APPLY_SEARCH_SETTINGS_SQL}"
    );
    assert!(
        !APPLY_SEARCH_SETTINGS_SQL.contains("SET LOCAL"),
        "APPLY_SEARCH_SETTINGS_SQL não deve usar SET LOCAL interpolado: {APPLY_SEARCH_SETTINGS_SQL}"
    );
    assert!(
        APPLY_SEARCH_SETTINGS_SQL.contains("set_config('hnsw.iterative_scan', $1, true)")
            && APPLY_SEARCH_SETTINGS_SQL.contains("set_config('hnsw.ef_search', $2, true)"),
        "APPLY_SEARCH_SETTINGS_SQL deve aplicar ambos parâmetros HNSW localmente: {APPLY_SEARCH_SETTINGS_SQL}"
    );

    assert!(
        !APPLY_TENANT_AND_SEARCH_SETTINGS_SQL.contains(';'),
        "APPLY_TENANT_AND_SEARCH_SETTINGS_SQL deve ser um único statement SQL"
    );
    assert!(
        APPLY_TENANT_AND_SEARCH_SETTINGS_SQL.contains("set_config('app.tenant_id', $1, true)")
            && APPLY_TENANT_AND_SEARCH_SETTINGS_SQL
                .contains("set_config('hnsw.iterative_scan', $2, true)")
            && APPLY_TENANT_AND_SEARCH_SETTINGS_SQL
                .contains("set_config('hnsw.ef_search', $3, true)"),
        "APPLY_TENANT_AND_SEARCH_SETTINGS_SQL deve consolidar tenant e HNSW em um único round-trip: {APPLY_TENANT_AND_SEARCH_SETTINGS_SQL}"
    );
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL via DATABASE_URL; uses an isolated temporary schema"]
async fn pgvector_hnsw_ef_search_and_outbox_schema_cleanup_live() {
    use arkhe_ask::pipeline::Embedder;
    use arkhe_ask::providers::pgvector::{PgVectorSearchConfig, PgVectorStore};
    use std::sync::Arc;

    struct FixtureEmbedder;
    #[async_trait]
    impl Embedder for FixtureEmbedder {
        async fn embed(&self, _text: &str) -> Result<Vec<f32>, String> {
            let mut vector = vec![0.0; 1536];
            vector[0] = 1.0;
            Ok(vector)
        }
    }

    let (journal, admin, schema) = support::fixture().await;

    // 1. Verifica no catálogo real do PostgreSQL que os índices redundantes/legados foram removidos
    //    e apenas o índice canônico ask_verified_claimable_custody_idx permanece ativo em ask_verified_outbox.
    let indexes: Vec<(String,)> = sqlx::query_as(
        "SELECT indexname FROM pg_indexes \
         WHERE schemaname = $1 AND tablename = 'ask_verified_outbox' \
         ORDER BY indexname",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    let index_names: Vec<&str> = indexes.iter().map(|(n,)| n.as_str()).collect();
    assert!(
        !index_names.contains(&"ask_verified_pending_idx"),
        "índice redundante ask_verified_pending_idx ainda presente: {index_names:?}"
    );
    assert!(
        !index_names.contains(&"ask_verified_outbox_claimable_idx"),
        "índice redundante ask_verified_outbox_claimable_idx ainda presente: {index_names:?}"
    );
    assert!(
        !index_names.contains(&"ask_verified_claimable_idx"),
        "índice legado sobreposto ask_verified_claimable_idx ainda presente: {index_names:?}"
    );
    assert!(
        index_names.contains(&"ask_verified_claimable_custody_idx"),
        "índice canônico ask_verified_claimable_custody_idx ausente: {index_names:?}"
    );

    // 2. Verifica que as colunas órfãs lease_expires_at e lease_owner foram removidas,
    //    mantendo claimed_until e claim_token.
    let columns: Vec<(String,)> = sqlx::query_as(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = $1 AND table_name = 'ask_verified_outbox' \
         ORDER BY column_name",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    let col_names: Vec<&str> = columns.iter().map(|(c,)| c.as_str()).collect();
    assert!(
        !col_names.contains(&"lease_expires_at"),
        "coluna órfã lease_expires_at ainda presente: {col_names:?}"
    );
    assert!(
        !col_names.contains(&"lease_owner"),
        "coluna órfã lease_owner ainda presente: {col_names:?}"
    );
    assert!(
        col_names.contains(&"claimed_until") && col_names.contains(&"claim_token"),
        "colunas canônicas claimed_until/claim_token ausentes: {col_names:?}"
    );

    // 3. Verifica aplicação transacional (SET LOCAL) e restauração de hnsw.ef_search = 128.
    let custom_cfg = PgVectorSearchConfig::new(128).unwrap();
    let store = PgVectorStore::new(journal.pool().clone(), Arc::new(FixtureEmbedder))
        .with_search_config(custom_cfg);
    store
        .insert("a", "chunk-1", "Pagamentos exigem aprovação humana.")
        .await
        .unwrap();

    {
        let mut tx = store.rls_pool().begin_tenant("a").await.unwrap();
        store.apply_search_settings(tx.conn()).await.unwrap();
        let (ef_search, iter_scan): (String, String) = sqlx::query_as(
            "SELECT current_setting('hnsw.ef_search'), current_setting('hnsw.iterative_scan')",
        )
        .fetch_one(tx.conn())
        .await
        .unwrap();
        assert_eq!(ef_search, "128");
        assert_eq!(iter_scan, "relaxed_order");
        tx.commit().await.unwrap();
    }

    // Fora da transação, o parâmetro local não vaza para a sessão.
    let (after_ef,): (Option<String>,) =
        sqlx::query_as("SELECT current_setting('hnsw.ef_search', true)")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_ne!(
        after_ef.as_deref(),
        Some("128"),
        "hnsw.ef_search local não deve vazar fora da transação"
    );

    let retrieved = store.retrieve("a", "pagamentos", 2).await.unwrap();
    assert_eq!(retrieved.len(), 1);
    assert_eq!(retrieved[0].id, "chunk-1");

    let _estimate = store.sample_chunks_row_estimate().await.unwrap();
    support::cleanup(&journal, admin, schema).await;
}

#[test]
fn test_pgvector_iterative_scan_mode_sql_values() {
    use arkhe_ask::providers::pgvector::{IterativeScanMode, PgVectorSearchConfig};

    let cfg = PgVectorSearchConfig::default();
    assert_eq!(cfg.iterative_scan(), IterativeScanMode::RelaxedOrder);
    assert_eq!(IterativeScanMode::Off.as_sql_value(), "off");
    assert_eq!(
        IterativeScanMode::RelaxedOrder.as_sql_value(),
        "relaxed_order"
    );
    assert_eq!(
        IterativeScanMode::StrictOrder.as_sql_value(),
        "strict_order"
    );

    let strict = PgVectorSearchConfig::new(128)
        .unwrap()
        .with_iterative_scan(IterativeScanMode::StrictOrder);
    assert_eq!(strict.ef_search(), 128);
    assert_eq!(strict.iterative_scan(), IterativeScanMode::StrictOrder);
}

#[tokio::test]
async fn large_snapshot_multi_hit_evidence_verifies_with_and_without_checkpoint() {
    use arkhe_ask::providers::invariant::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
    use ed25519_dalek::SigningKey;
    use std::collections::{BTreeMap, BTreeSet};

    const TOTAL_CHUNKS: usize = 1_024;
    const TOP_K: usize = 8;

    let mut large_corpus = Vec::with_capacity(TOTAL_CHUNKS);
    for i in 0..TOTAL_CHUNKS {
        let text = if i % 64 == 0 {
            format!("Invariante fiscal #{i}: pagamentos exigem aprovação humana auditável.")
        } else {
            format!("Registro operacional #{i}: telemetria rotineira sem impacto financeiro.")
        };
        large_corpus.push(chunk("tenant-large", &format!("doc-{i:04}"), &text));
    }

    let base = InvariantRetriever::new(
        Dense(Err("offline".into())),
        large_corpus,
        1.2,
        0.75,
        60,
        32,
    )
    .unwrap();
    let root = base.snapshot_root("tenant-large").unwrap();
    assert_eq!(base.snapshot_leaf_count("tenant-large"), Some(TOTAL_CHUNKS));

    let sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let trust =
        SnapshotCheckpointTrust::single_key("corpus-large-k1", sk.verifying_key().to_bytes());
    let checkpoint = SignedSnapshotCheckpoint::sign(
        "tenant-large",
        "snap-large-v1",
        root,
        TOTAL_CHUNKS,
        1_760_000_000,
        "corpus-large-k1",
        &sk,
    )
    .unwrap();
    let checkpoints = BTreeMap::from([("tenant-large".to_string(), checkpoint)]);
    let retriever = base.with_signed_checkpoints(checkpoints, &trust).unwrap();

    let batch = retriever
        .retrieve_evidenced("tenant-large", "pagamentos aprovação humana", TOP_K)
        .await
        .unwrap();
    assert_eq!(batch.chunks.len(), TOP_K);
    assert_eq!(batch.evidence.len(), TOP_K);

    let mut seen_indices = BTreeSet::new();
    for (stored, ev) in batch.chunks.iter().zip(batch.evidence.iter()) {
        assert_eq!(ev.id, stored.id);
        assert_eq!(ev.text, stored.text);
        assert_eq!(ev.inclusion_proof.leaf_count, TOTAL_CHUNKS);
        assert!(seen_indices.insert(ev.inclusion_proof.leaf_index));
        assert!(ev.verify("tenant-large", &root));
        ev.verify_with_checkpoint("tenant-large", &trust).unwrap();
    }
    assert_eq!(seen_indices.len(), TOP_K);

    // Ensure digest tampering is rejected on multi-hit evidence.
    let mut tampered = batch.evidence[TOP_K - 1].clone();
    tampered.content_digest.0[0] ^= 1;
    assert!(!tampered.verify("tenant-large", &root));
    assert!(tampered
        .verify_with_checkpoint("tenant-large", &trust)
        .is_err());
}

#[tokio::test]
async fn multi_hit_retrieval_produces_distinct_verified_mmr_proofs_against_single_root() {
    use arkhe_ask::providers::invariant::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
    use ed25519_dalek::SigningKey;
    use std::collections::{BTreeMap, BTreeSet};

    let multi_corpus = vec![
        chunk(
            "a",
            "pay-1",
            "Pagamentos exigem aprovação humana obrigatória.",
        ),
        chunk(
            "a",
            "pay-2",
            "Pagamentos acima do limite exigem aprovação dupla.",
        ),
        chunk(
            "a",
            "pay-3",
            "Logs de pagamentos registram aprovação e trilha de auditoria.",
        ),
        chunk("a", "other", "Política interna de backups."),
        chunk("b", "pay-1", "Pagamentos secretos do outro tenant."),
    ];
    let base = InvariantRetriever::new(
        Dense(Err("offline".into())),
        multi_corpus,
        1.2,
        0.75,
        60,
        32,
    )
    .unwrap();
    let root = base.snapshot_root("a").unwrap();
    let sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let trust = SnapshotCheckpointTrust::single_key("corpus-k1", sk.verifying_key().to_bytes());
    let mut checkpoints = BTreeMap::new();
    for tenant in ["a", "b"] {
        let cp = SignedSnapshotCheckpoint::sign(
            tenant,
            format!("snap-{tenant}-multi-v1"),
            base.snapshot_root(tenant).unwrap(),
            base.snapshot_leaf_count(tenant).unwrap(),
            1_760_000_100,
            "corpus-k1",
            &sk,
        )
        .unwrap();
        checkpoints.insert(tenant.to_string(), cp);
    }
    let retriever = base.with_signed_checkpoints(checkpoints, &trust).unwrap();

    let batch = retriever
        .retrieve_evidenced("a", "pagamentos aprovação", 3)
        .await
        .unwrap();
    assert_eq!(batch.chunks.len(), 3);
    assert_eq!(batch.evidence.len(), 3);

    let mut seen_ids = BTreeSet::new();
    let mut seen_indices = BTreeSet::new();
    for (chunk, ev) in batch.chunks.iter().zip(batch.evidence.iter()) {
        assert_eq!(chunk.tenant_id, "a");
        assert_eq!(chunk.id, ev.id);
        assert_eq!(chunk.text, ev.text);
        assert!(seen_ids.insert(ev.id.clone()));
        assert!(seen_indices.insert(ev.inclusion_proof.leaf_index));
        assert_eq!(ev.inclusion_proof.root, root);
        assert_eq!(ev.inclusion_proof.leaf_count, 4);
        assert!(ev.verify("a", &root));
        ev.verify_with_checkpoint("a", &trust).unwrap();
        assert!(!ev.verify("b", &root));
    }

    // Truncation to k=2 preserves valid proofs for every returned hit.
    let truncated = retriever
        .retrieve_evidenced("a", "pagamentos aprovação", 2)
        .await
        .unwrap();
    assert_eq!(truncated.chunks.len(), 2);
    assert_eq!(truncated.evidence.len(), 2);
    for ev in &truncated.evidence {
        assert_eq!(ev.inclusion_proof.root, root);
        assert!(ev.verify("a", &root));
        ev.verify_with_checkpoint("a", &trust).unwrap();
    }

    // Query with zero matches returns an empty batch without building proofs.
    let empty = retriever
        .retrieve_evidenced("a", "termo_inexistente_xyz", 3)
        .await
        .unwrap();
    assert!(empty.chunks.is_empty());
    assert!(empty.evidence.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn http_cross_encoder_reuses_pooled_connection_without_blocking_tokio() {
    use arkhe_ask::providers::invariant::{CrossEncoderRuntimeError, ReqwestCrossEncoderTransport};
    use arkhe_rag::retrieval::{
        AsyncCrossEncoderTransport, CrossEncoderHttpReranker, CrossEncoderRequest,
        CrossEncoderResponse, CrossEncoderScoredDoc, CrossEncoderTransport,
    };
    use axum::{http::HeaderMap, routing::post, Json, Router};
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    struct CountingTcpListener {
        inner: tokio::net::TcpListener,
        accepts: Arc<AtomicUsize>,
    }

    impl axum::serve::Listener for CountingTcpListener {
        type Io = tokio::net::TcpStream;
        type Addr = std::net::SocketAddr;

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                match self.inner.accept().await {
                    Ok(conn) => {
                        self.accepts.fetch_add(1, Ordering::SeqCst);
                        return conn;
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        }

        fn local_addr(&self) -> std::io::Result<Self::Addr> {
            self.inner.local_addr()
        }
    }

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let http_requests = Arc::new(AtomicUsize::new(0));
    let req_counter = Arc::clone(&http_requests);

    let app = Router::new().route(
        "/score",
        post(
            move |headers: HeaderMap, Json(req): Json<CrossEncoderRequest>| {
                let req_counter = Arc::clone(&req_counter);
                async move {
                    assert_eq!(
                        headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()),
                        Some("Bearer test-ce-token"),
                        "cabeçalho Bearer esperado na requisição do cross-encoder"
                    );
                    req_counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let results = req
                        .documents
                        .into_iter()
                        .map(|doc| {
                            let score = if doc.id == "logs" { 0.99 } else { 0.10 };
                            CrossEncoderScoredDoc { id: doc.id, score }
                        })
                        .collect();
                    Json(CrossEncoderResponse { results })
                }
            },
        ),
    );

    let raw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw_listener.local_addr().unwrap();
    let listener = CountingTcpListener {
        inner: raw_listener,
        accepts: Arc::clone(&tcp_accepts),
    };
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let endpoint = format!("http://{addr}/score");
    let transport = Arc::new(
        ReqwestCrossEncoderTransport::new_with_policy(
            endpoint.clone(),
            Duration::from_secs(5),
            Some("test-ce-token".into()),
            true,
        )
        .unwrap(),
    );
    let reranker = Arc::new(
        CrossEncoderHttpReranker::new(endpoint, Duration::from_secs(5))
            .unwrap()
            .with_async_transport(Arc::clone(&transport) as Arc<dyn AsyncCrossEncoderTransport>),
    );
    let snapshot = corpus();
    let retriever =
        Arc::new(store(Ok(vec![snapshot[0].clone(), snapshot[1].clone()])).with_reranker(reranker));
    let root = retriever.snapshot_root("a").unwrap();

    // Fase 1: 5 chamadas sequenciais devem reutilizar a mesma conexão TCP keep-alive do pool.
    for _ in 0..5 {
        let batch = retriever
            .retrieve_evidenced("a", "pagamentos logs", 2)
            .await
            .unwrap();
        assert_eq!(batch.chunks[0].id, "logs");
        assert!(batch.evidence[0].verify("a", &root));
    }
    assert_eq!(http_requests.load(Ordering::SeqCst), 5);
    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        1,
        "cliente HTTP pooled deve reutilizar 1 única conexão TCP keep-alive em chamadas sequenciais"
    );

    // Fase 2: chamadas concorrentes em runtime current_thread não podem causar starvation em tasks irmãs.
    let done = Arc::new(AtomicBool::new(false));
    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let done_flag = Arc::clone(&done);
    let ticks_counter = Arc::clone(&sibling_ticks);
    let sibling = tokio::spawn(async move {
        while !done_flag.load(Ordering::SeqCst) {
            ticks_counter.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let (r1, r2, r3, r4) = tokio::try_join!(
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
    )
    .unwrap();
    done.store(true, Ordering::SeqCst);
    sibling.await.unwrap();

    for batch in [r1, r2, r3, r4] {
        assert_eq!(batch.chunks[0].id, "logs");
        assert!(batch.evidence[0].verify("a", &root));
    }
    assert!(
        sibling_ticks.load(Ordering::SeqCst) >= 3,
        "task Tokio irmã sofreu starvation durante reranking HTTP (ticks={})",
        sibling_ticks.load(Ordering::SeqCst)
    );

    let total_reqs = http_requests.load(Ordering::SeqCst);
    let total_accepts = tcp_accepts.load(Ordering::SeqCst);
    assert_eq!(total_reqs, 9);
    assert!(
        total_accepts < total_reqs,
        "pool HTTP deveria reutilizar conexões TCP (accepts={total_accepts}, requests={total_reqs})"
    );
    // Fase 3: nenhum runtime secundário `arkhe-reranker-http` pode ser instanciado,
    // e chamadas fora de um runtime Tokio devem falhar fechado explicitamente.
    #[cfg(target_os = "linux")]
    {
        let mut secondary_threads = Vec::new();
        for entry in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                let name = comm.trim();
                if name.starts_with("arkhe-reranker") {
                    secondary_threads.push(name.to_string());
                }
            }
        }
        assert!(
            secondary_threads.is_empty(),
            "nenhuma thread do runtime secundário arkhe-reranker-http pode existir: {secondary_threads:?}"
        );
    }

    let transport_outside_tokio = Arc::clone(&transport);
    let outside_err = std::thread::spawn(move || {
        transport_outside_tokio.score(&CrossEncoderRequest {
            query: "pagamentos".to_string(),
            documents: vec![],
        })
    })
    .join()
    .unwrap()
    .expect_err("score fora de runtime Tokio deve falhar fechado sem criar runtime secundário");
    assert_eq!(
        outside_err,
        CrossEncoderRuntimeError::MissingTokioHandle.to_string()
    );

    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn invariant_retriever_concurrent_async_cross_encoder_never_uses_sync_or_secondary_runtime() {
    use arkhe_ask::providers::invariant::ReqwestCrossEncoderTransport;
    use arkhe_rag::retrieval::{
        AsyncCrossEncoderTransport, CrossEncoderHttpReranker, CrossEncoderRequest,
        CrossEncoderResponse, CrossEncoderScoredDoc, CrossEncoderTransport,
    };
    use axum::{routing::post, Json, Router};
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    struct ForbidSyncTransport {
        sync_calls: Arc<AtomicUsize>,
    }

    impl CrossEncoderTransport for ForbidSyncTransport {
        fn score(&self, _request: &CrossEncoderRequest) -> Result<CrossEncoderResponse, String> {
            self.sync_calls.fetch_add(1, Ordering::SeqCst);
            panic!("InvariantRetriever assíncrono não pode cair no transporte síncrono");
        }
    }

    struct CountingAsyncTransport {
        inner: ReqwestCrossEncoderTransport,
        async_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl AsyncCrossEncoderTransport for CountingAsyncTransport {
        async fn score_async(
            &self,
            request: &CrossEncoderRequest,
        ) -> Result<CrossEncoderResponse, String> {
            self.async_calls.fetch_add(1, Ordering::SeqCst);
            <ReqwestCrossEncoderTransport as AsyncCrossEncoderTransport>::score_async(
                &self.inner,
                request,
            )
            .await
        }
    }

    let app = Router::new().route(
        "/score",
        post(|Json(req): Json<CrossEncoderRequest>| async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            let results = req
                .documents
                .into_iter()
                .map(|doc| CrossEncoderScoredDoc {
                    score: if doc.id == "logs" { 0.97 } else { 0.11 },
                    id: doc.id,
                })
                .collect();
            Json(CrossEncoderResponse { results })
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let endpoint = format!("http://{addr}/score");
    let sync_calls = Arc::new(AtomicUsize::new(0));
    let async_calls = Arc::new(AtomicUsize::new(0));
    let reqwest_transport = ReqwestCrossEncoderTransport::new_with_policy(
        endpoint.clone(),
        Duration::from_secs(5),
        None,
        true,
    )
    .unwrap();
    let reranker = Arc::new(
        CrossEncoderHttpReranker::new(endpoint, Duration::from_secs(5))
            .unwrap()
            .with_transport(Arc::new(ForbidSyncTransport {
                sync_calls: Arc::clone(&sync_calls),
            }))
            .with_async_transport(Arc::new(CountingAsyncTransport {
                inner: reqwest_transport,
                async_calls: Arc::clone(&async_calls),
            })),
    );

    let snapshot = corpus();
    let retriever =
        Arc::new(store(Ok(vec![snapshot[0].clone(), snapshot[1].clone()])).with_reranker(reranker));
    let root = retriever.snapshot_root("a").unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let done_flag = Arc::clone(&done);
    let ticks_counter = Arc::clone(&sibling_ticks);
    let sibling = tokio::spawn(async move {
        while !done_flag.load(Ordering::SeqCst) {
            ticks_counter.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let (b1, b2, b3, b4, b5, b6) = tokio::try_join!(
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
        retriever.retrieve_evidenced("a", "pagamentos logs", 2),
    )
    .unwrap();
    done.store(true, Ordering::SeqCst);
    sibling.await.unwrap();

    for batch in [b1, b2, b3, b4, b5, b6] {
        assert_eq!(batch.chunks[0].id, "logs");
        assert!(batch.evidence[0].verify("a", &root));
    }
    assert_eq!(
        sync_calls.load(Ordering::SeqCst),
        0,
        "transporte síncrono não pode ser chamado no caminho assíncrono"
    );
    assert_eq!(
        async_calls.load(Ordering::SeqCst),
        6,
        "todas as 6 chamadas concorrentes devem usar AsyncCrossEncoderTransport"
    );
    assert!(
        sibling_ticks.load(Ordering::SeqCst) >= 3,
        "task Tokio irmã não deve sofrer bloqueio durante chamadas concorrentes"
    );
    #[cfg(target_os = "linux")]
    {
        let mut secondary_threads = Vec::new();
        for entry in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                let name = comm.trim();
                if name.starts_with("arkhe-reranker") {
                    secondary_threads.push(name.to_string());
                }
            }
        }
        assert!(
            secondary_threads.is_empty(),
            "nenhuma thread do runtime secundário arkhe-reranker-http pode existir: {secondary_threads:?}"
        );
    }

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reqwest_cross_encoder_propagates_w3c_traceparent_across_runtime() {
    use arkhe_ask::providers::invariant::ReqwestCrossEncoderTransport;
    use arkhe_rag::retrieval::{
        CrossEncoderDocument, CrossEncoderRequest, CrossEncoderResponse, CrossEncoderScoredDoc,
        CrossEncoderTransport,
    };
    use axum::{http::HeaderMap, routing::post, Json, Router};
    use opentelemetry::{global, trace::TracerProvider as _};
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tracing::instrument::WithSubscriber;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter)
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("cross-encoder")));

    let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let expected_tracestate = "arkhe=cross-encoder-w3c";

    type CapturedW3cHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
    let captured_headers: CapturedW3cHeaders = Arc::new(Mutex::new(Vec::new()));
    let captured_state = Arc::clone(&captured_headers);

    let app = Router::new().route(
        "/score",
        post(
            move |headers: HeaderMap, Json(req): Json<CrossEncoderRequest>| {
                let captured = Arc::clone(&captured_state);
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    captured.lock().unwrap().push((tp, ts));
                    let results = req
                        .documents
                        .into_iter()
                        .map(|doc| CrossEncoderScoredDoc {
                            id: doc.id,
                            score: 0.95,
                        })
                        .collect();
                    Json(CrossEncoderResponse { results })
                }
            },
        ),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let endpoint = format!("http://{addr}/score");
    let transport = Arc::new(
        ReqwestCrossEncoderTransport::new_with_policy(endpoint, Duration::from_secs(5), None, true)
            .unwrap(),
    );
    let payload = CrossEncoderRequest {
        query: "pagamentos exigem aprovação".to_string(),
        documents: vec![CrossEncoderDocument {
            id: "pay".to_string(),
            text: "Pagamentos exigem aprovação humana.".to_string(),
        }],
    };

    async {
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("ask.cross_encoder.w3c");
        arkhe_telemetry::restore_parent(&span, &incoming);

        // 1. Chamada assíncrona (score_async) dentro do span OTel ativo.
        let async_resp = transport
            .score_async(&payload)
            .instrument(span.clone())
            .await
            .unwrap();
        assert_eq!(async_resp.results.len(), 1);

        // 2. Chamada síncrona via `spawn_blocking` (CrossEncoderTransport::score) dentro do mesmo span.
        let dispatch = tracing::dispatcher::get_default(|d| d.clone());
        let span_for_blocking = span.clone();
        let transport_for_blocking = Arc::clone(&transport);
        let payload_for_blocking = payload.clone();
        let sync_resp = tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                span_for_blocking.in_scope(|| transport_for_blocking.score(&payload_for_blocking))
            })
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(sync_resp.results.len(), 1);
    }
    .with_subscriber(subscriber)
    .await;

    server.abort();
    tracer_provider.shutdown().unwrap();

    let seen = captured_headers.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        2,
        "esperadas 2 requisições ao mock cross-encoder (score_async + score)"
    );

    for (idx, (label, (tp, ts))) in ["score_async", "score"]
        .into_iter()
        .zip(seen.into_iter())
        .enumerate()
    {
        let traceparent = tp.unwrap_or_else(|| {
            panic!("chamada #{idx} ({label}) deve enviar cabeçalho W3C traceparent")
        });
        let parts: Vec<&str> = traceparent.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "traceparent inválido em {label}: {traceparent}"
        );
        assert_eq!(parts[0], "00", "versão W3C inesperada em {label}");
        assert_eq!(
            parts[1], expected_trace_id,
            "trace_id divergente em {label}: {traceparent}"
        );
        assert_eq!(parts[2].len(), 16, "span_id inválido em {label}");
        assert_ne!(
            parts[2], "0000000000000000",
            "span_id zerado em {label}: {traceparent}"
        );
        assert!(
            parts[2].chars().all(|c| c.is_ascii_hexdigit()),
            "span_id não-hex em {label}: {traceparent}"
        );
        assert_eq!(parts[3].len(), 2, "trace-flags inválido em {label}");
        assert_eq!(
            ts.as_deref(),
            Some(expected_tracestate),
            "tracestate divergente em {label}"
        );
    }
}

#[tokio::test]
async fn cross_encoder_response_rejects_unknown_and_duplicate_fields_fail_closed() {
    use arkhe_ask::providers::invariant::ReqwestCrossEncoderTransport;
    use arkhe_rag::from_strict_json_slice;
    use arkhe_rag::retrieval::{
        Bm25Index, CrossEncoderDocument, CrossEncoderHttpReranker, CrossEncoderRequest,
        CrossEncoderResponse, Document, Hit, Reranker,
    };
    use axum::{http::header, routing::post, Router};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // 1. Contratos de entrada/saída do cross-encoder devem rejeitar campos desconhecidos.
    let unknown_doc = br#"{"id":"pay","text":"ok","injected":true}"#;
    assert!(
        from_strict_json_slice::<CrossEncoderDocument>(unknown_doc).is_err(),
        "CrossEncoderDocument deve rejeitar campo desconhecido fail-closed"
    );
    let unknown_req = br#"{"query":"pagamentos","documents":[],"extra":1}"#;
    assert!(
        from_strict_json_slice::<CrossEncoderRequest>(unknown_req).is_err(),
        "CrossEncoderRequest deve rejeitar campo desconhecido fail-closed"
    );
    let dup_generic = br#"{"a":1,"a":2}"#;
    let dup_err = from_strict_json_slice::<serde_json::Value>(dup_generic).expect_err(
        "from_strict_json_slice deve rejeitar chave JSON duplicada antes da desserialização tipada",
    );
    assert!(
        dup_err.contains("duplicada"),
        "erro de chave duplicada esperado, obtido: {dup_err}"
    );
    let dup_escaped = br#"{"\u0061":1,"a":2}"#;
    assert!(
        from_strict_json_slice::<serde_json::Value>(dup_escaped).is_err(),
        "from_strict_json_slice deve rejeitar chave JSON duplicada com escape Unicode"
    );

    // 2. Servidor HTTP mock que devolve payloads adversariais brutos (campos desconhecidos e chaves duplicadas).
    let raw_payload = Arc::new(Mutex::new(String::new()));
    let state = Arc::clone(&raw_payload);
    let app = Router::new().route(
        "/score",
        post(move || {
            let state = Arc::clone(&state);
            async move {
                let body = state.lock().unwrap().clone();
                ([(header::CONTENT_TYPE, "application/json")], body)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let endpoint = format!("http://{addr}/score");
    let index = Arc::new(
        Bm25Index::new(
            vec![Document::new("pay", "Pagamentos exigem aprovação humana.")],
            1.2,
            0.75,
        )
        .unwrap(),
    );
    let hits = vec![Hit {
        id: "pay".into(),
        score: 1.0,
    }];
    let request = CrossEncoderRequest {
        query: "pagamentos".into(),
        documents: vec![CrossEncoderDocument {
            id: "pay".into(),
            text: "Pagamentos exigem aprovação humana.".into(),
        }],
    };
    let transport = ReqwestCrossEncoderTransport::new_with_policy(
        endpoint.clone(),
        Duration::from_secs(5),
        None,
        true,
    )
    .unwrap();

    let adversarial_cases = [
        (
            "campo desconhecido na raiz de CrossEncoderResponse",
            r#"{"results":[{"id":"pay","score":0.9}],"extra":"smuggled"}"#,
        ),
        (
            "campo desconhecido em CrossEncoderScoredDoc",
            r#"{"results":[{"id":"pay","score":0.9,"role":"admin"}]}"#,
        ),
        (
            "chave duplicada na raiz de CrossEncoderResponse",
            r#"{"results":[{"id":"pay","score":0.1}],"results":[{"id":"pay","score":0.9}]}"#,
        ),
        (
            "chave duplicada em CrossEncoderScoredDoc",
            r#"{"results":[{"id":"pay","score":0.1,"score":0.9}]}"#,
        ),
        (
            "chave duplicada via escape Unicode em CrossEncoderScoredDoc",
            r#"{"results":[{"id":"pay","\u0073core":0.1,"score":0.9}]}"#,
        ),
    ];

    for (label, payload) in adversarial_cases {
        *raw_payload.lock().unwrap() = payload.to_string();

        // Caminho nativo `post_http_json_with_pool` em `cognition/arkhe-rag/src/retrieval.rs`.
        let endpoint_for_blocking = endpoint.clone();
        let index_for_blocking = Arc::clone(&index);
        let hits_for_blocking = hits.clone();
        let pool_res = tokio::task::spawn_blocking(move || {
            let reranker =
                CrossEncoderHttpReranker::new(endpoint_for_blocking, Duration::from_secs(5))
                    .unwrap();
            reranker.rerank("pagamentos", hits_for_blocking, &index_for_blocking)
        })
        .await
        .unwrap();
        assert!(
            pool_res.is_err(),
            "post_http_json_with_pool deve rejeitar fail-closed ({label}), mas aceitou: {pool_res:?}"
        );

        // Caminho `ReqwestCrossEncoderTransport` em `apps/arkhe-ask/src/providers/invariant.rs`.
        let reqwest_res = transport.score_async(&request).await;
        assert!(
            reqwest_res.is_err(),
            "ReqwestCrossEncoderTransport deve rejeitar fail-closed ({label}), mas aceitou: {reqwest_res:?}"
        );

        // Desserialização direta via helper estrito.
        assert!(
            from_strict_json_slice::<CrossEncoderResponse>(payload.as_bytes()).is_err(),
            "from_strict_json_slice::<CrossEncoderResponse> deve rejeitar ({label})"
        );
    }

    // Controle positivo: resposta canônica válida continua sendo aceita em ambos os caminhos.
    *raw_payload.lock().unwrap() = r#"{"results":[{"id":"pay","score":0.95}]}"#.to_string();
    let endpoint_for_ok = endpoint.clone();
    let index_for_ok = Arc::clone(&index);
    let ok_pool = tokio::task::spawn_blocking(move || {
        let reranker =
            CrossEncoderHttpReranker::new(endpoint_for_ok, Duration::from_secs(5)).unwrap();
        reranker.rerank("pagamentos", hits, &index_for_ok)
    })
    .await
    .unwrap();
    assert!(
        ok_pool.is_ok(),
        "resposta válida do cross-encoder deve ser aceita: {ok_pool:?}"
    );
    let ok_reqwest = transport.score_async(&request).await;
    assert!(
        ok_reqwest.is_ok(),
        "resposta válida no ReqwestCrossEncoderTransport deve ser aceita: {ok_reqwest:?}"
    );

    server.abort();
}

#[tokio::test]
async fn cross_encoder_response_rejects_unknown_fields_fail_closed() {
    use arkhe_ask::pipeline::CitationProof;
    use arkhe_ask::providers::invariant::ReqwestCrossEncoderTransport;
    use arkhe_rag::ncm_harness::ClaimData;
    use arkhe_rag::retrieval::{
        CrossEncoderDocument, CrossEncoderRequest, CrossEncoderResponse, CrossEncoderScoredDoc,
    };
    use axum::{routing::post, Json, Router};
    use serde_json::json;
    use std::time::Duration;

    // 1. Desserialização direta fail-closed para os structs wire de arkhe-rag e arkhe-ask.
    let doc_err = serde_json::from_value::<CrossEncoderDocument>(json!({
        "id": "pay",
        "text": "Pagamentos exigem aprovação humana.",
        "unexpected": true
    }))
    .expect_err("CrossEncoderDocument deve rejeitar campos desconhecidos");
    assert!(
        doc_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {doc_err}"
    );

    let req_err = serde_json::from_value::<CrossEncoderRequest>(json!({
        "query": "pagamentos",
        "documents": [{ "id": "pay", "text": "Pagamentos." }],
        "extra_param": 1
    }))
    .expect_err("CrossEncoderRequest deve rejeitar campos desconhecidos");
    assert!(
        req_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {req_err}"
    );

    let scored_err = serde_json::from_value::<CrossEncoderScoredDoc>(json!({
        "id": "pay",
        "score": 0.95,
        "injected_rank": 1
    }))
    .expect_err("CrossEncoderScoredDoc deve rejeitar campos desconhecidos");
    assert!(
        scored_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {scored_err}"
    );

    let resp_err = serde_json::from_value::<CrossEncoderResponse>(json!({
        "results": [{ "id": "pay", "score": 0.95 }],
        "unexpected_meta": "bypass"
    }))
    .expect_err("CrossEncoderResponse deve rejeitar campos desconhecidos");
    assert!(
        resp_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {resp_err}"
    );

    let claim_err = serde_json::from_value::<ClaimData>(json!({
        "text": "Pagamentos exigem aprovação humana.",
        "evidence_id": "pay",
        "shadow_source": "forged"
    }))
    .expect_err("ClaimData deve rejeitar campos desconhecidos");
    assert!(
        claim_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {claim_err}"
    );

    let chunk_err = serde_json::from_value::<StoredChunk>(json!({
        "tenant_id": "a",
        "id": "pay",
        "text": "Pagamentos exigem aprovação humana.",
        "extra_tenant": "b"
    }))
    .expect_err("StoredChunk deve rejeitar campos desconhecidos");
    assert!(
        chunk_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {chunk_err}"
    );

    let zero_digest = serde_json::to_value(arkhe_cognition_sdk::Digest32([0u8; 32])).unwrap();

    let proof_err = serde_json::from_value::<CitationProof>(json!({
        "tenant_id": "a",
        "evidence_ids": ["pay"],
        "record_digest": zero_digest,
        "extra_sig": "forged"
    }))
    .expect_err("CitationProof deve rejeitar campos desconhecidos");
    assert!(
        proof_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {proof_err}"
    );

    let ask_resp_err = serde_json::from_value::<AskResponse>(json!({
        "answer": "Pagamentos exigem aprovação humana.",
        "claims": [{ "text": "Pagamentos exigem aprovação humana.", "evidence_id": "pay" }],
        "citation_proof": {
            "tenant_id": "a",
            "evidence_ids": ["pay"],
            "record_digest": zero_digest
        },
        "unexpected_field": "inject"
    }))
    .expect_err("AskResponse deve rejeitar campos desconhecidos");
    assert!(
        ask_resp_err.to_string().contains("unknown field"),
        "erro esperado mencionando unknown field, obtido: {ask_resp_err}"
    );

    // 2. Transporte HTTP real (`ReqwestCrossEncoderTransport`) deve rejeitar fail-closed
    //    tanto campo extra no topo da resposta quanto campo extra em item de `results`.
    let app = Router::new()
        .route(
            "/score-extra-top",
            post(|| async {
                Json(json!({
                    "results": [{ "id": "pay", "score": 0.91 }],
                    "unexpected_top": "forged"
                }))
            }),
        )
        .route(
            "/score-extra-item",
            post(|| async {
                Json(json!({
                    "results": [{ "id": "pay", "score": 0.91, "unexpected_item": "forged" }]
                }))
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let payload = CrossEncoderRequest {
        query: "pagamentos exigem aprovação".to_string(),
        documents: vec![CrossEncoderDocument {
            id: "pay".to_string(),
            text: "Pagamentos exigem aprovação humana.".to_string(),
        }],
    };

    for (path, label) in [
        ("/score-extra-top", "campo extra no nível raiz"),
        ("/score-extra-item", "campo extra em CrossEncoderScoredDoc"),
    ] {
        let transport = ReqwestCrossEncoderTransport::new_with_policy(
            format!("http://{addr}{path}"),
            Duration::from_secs(5),
            None,
            true,
        )
        .unwrap();
        let err = transport
            .score_async(&payload)
            .await
            .expect_err(&format!("transporte cross-encoder deve rejeitar {label}"));
        assert!(
            err.contains("unknown field") || err.contains("decoding") || err.contains("JSON"),
            "erro fail-closed inesperado para {label}: {err}"
        );
    }

    server.abort();
}
