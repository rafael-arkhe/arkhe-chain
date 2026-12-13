//! arkhe-ask binary — env-selected wiring behind the real router.
//!
//! - LLM: `AZURE_OPENAI_ENDPOINT/_DEPLOYMENT/_API_KEY` select the real
//!   provider (reqwest, no SDK); anything missing falls back to the
//!   grounded echo (logged, never silent).
//! - Store: `DATABASE_URL` selects pgvector (sqlx) when an embedder is
//!   available; otherwise falls back to the in-memory corpus (logged).
//! - Identity defaults to Keycloak JWT; dev-header mode requires explicit opt-in.

use arkhe_ask::pipeline::{ChunkStore, Embedder, LlmProvider, StoredChunk};
use arkhe_ask::providers::azure::AzureOpenAiProvider;
use arkhe_ask::providers::pgvector::PgVectorStore;
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use std::sync::Arc;

fn dev_corpus() -> Vec<StoredChunk> {
    vec![StoredChunk {
        tenant_id: "tenant-a".into(),
        id: "e1".into(),
        text: "Sydney is the capital of Australia.".into(),
    }]
}

fn select_llm() -> (Box<dyn LlmProvider>, Option<Arc<dyn Embedder>>) {
    match AzureOpenAiProvider::from_env() {
        Ok(provider) => {
            eprintln!("llm: azure-openai");
            let embedder: Arc<dyn Embedder> = Arc::new(provider.clone());
            (Box::new(provider), Some(embedder))
        }
        Err(reason) => {
            eprintln!("llm: grounded echo ({reason})");
            (Box::new(EchoProvider), None)
        }
    }
}

fn select_store(embedder: Option<Arc<dyn Embedder>>) -> Box<dyn ChunkStore> {
    let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
    match std::env::var("ARKHE_RETRIEVER")
        .as_deref()
        .unwrap_or("default")
    {
        "default" => {}
        "hybrid-invariants" => {
            use arkhe_ask::providers::invariant::InvariantRetriever;
            use std::io::Read;
            assert!(
                !database_url.trim().is_empty(),
                "hybrid-invariants requires DATABASE_URL"
            );
            let embedder = embedder.expect("hybrid-invariants requires AZURE_OPENAI_* embedder");
            let path = std::env::var("ARKHE_INVARIANT_CORPUS")
                .expect("hybrid-invariants requires ARKHE_INVARIANT_CORPUS");
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .expect("open invariant snapshot")
                .take(33_554_433)
                .read_to_end(&mut bytes)
                .expect("read invariant snapshot");
            assert!(
                bytes.len() <= 33_554_432,
                "invariant snapshot exceeds 32 MiB"
            );
            let corpus: Vec<StoredChunk> =
                serde_json::from_slice(&bytes).expect("invariant snapshot JSON");
            let store = InvariantRetriever::new(
                PgVectorStore::lazy(database_url, embedder),
                corpus,
                1.2,
                0.75,
                60,
                32,
            )
            .expect("valid invariant snapshot");
            eprintln!("store: hybrid-invariants (BM25 + pgvector + RRF + overlap; immutable local snapshot)");
            return Box::new(store);
        }
        mode => panic!("unknown ARKHE_RETRIEVER: {mode}"),
    }
    if database_url.is_empty() {
        eprintln!("store: in-memory dev corpus");
        return Box::new(InMemoryStore {
            chunks: dev_corpus(),
        });
    }
    let Some(embedder) = embedder else {
        // No embedder means no way to index or search vectors: fail loudly
        // into the dev store rather than silently mis-answering.
        eprintln!(
            "store: DATABASE_URL is set but no AZURE_OPENAI_* embedder; \
             falling back to in-memory (pgvector needs embeddings)"
        );
        return Box::new(InMemoryStore {
            chunks: dev_corpus(),
        });
    };
    eprintln!("store: pgvector");
    Box::new(PgVectorStore::lazy(database_url, embedder))
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_ask::telemetry::init()
        .await
        .expect("telemetry initialization");
    let listen = std::env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let (llm, embedder) = select_llm();
    let store = select_store(embedder);
    let auth = match std::env::var("ARKHE_AUTH_MODE")
        .as_deref()
        .unwrap_or("keycloak")
    {
        "keycloak" => {
            let auth = arkhe_ask::auth::KeycloakAuth::from_env()
                .await
                .unwrap_or_else(|e| panic!("Keycloak authentication configuration: {e}"));
            eprintln!("auth: keycloak JWT");
            Some(auth)
        }
        "dev-header" => {
            eprintln!("auth: explicit development X-Tenant-Id mode");
            None
        }
        mode => panic!("unknown ARKHE_AUTH_MODE: {mode}"),
    };
    let brokers = std::env::var("KAFKA_BROKERS").unwrap_or_default();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_config = arkhe_ask::events::OutboxWorkerConfig::from_env();
    let drain_timeout = worker_config.drain_timeout;
    let mut outbox_worker: Option<tokio::task::JoinHandle<()>> = None;
    let app = if !brokers.trim().is_empty() {
        use arkhe_ask::events::{
            spawn_outbox_worker, AskCustodyConfig, PgKafkaOutboxBackend, PgProofJournal,
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL required by outbox"))
            .await
            .expect("outbox database connection");
        let custody = AskCustodyConfig::from_env()
            .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
            .map(Arc::new);
        let journal = Arc::new(
            PgProofJournal::connect_with_custody(pool, custody)
                .await
                .expect("outbox migrations and anchor replay verification"),
        );
        let topic = std::env::var("KAFKA_TOPIC").unwrap_or_else(|_| "arkhe.ask.verified.v1".into());
        let backend = Arc::new(PgKafkaOutboxBackend::new(
            Arc::clone(&journal),
            brokers.split(',').map(str::to_string).collect(),
            topic,
        ));
        outbox_worker = Some(spawn_outbox_worker(backend, worker_config, shutdown_rx));
        tracing::info!("proof journal: PostgreSQL outbox + Kafka");
        arkhe_ask::router_with_journal(store, llm, auth, journal)
    } else {
        tracing::info!("proof journal: disabled (KAFKA_BROKERS absent)");
        match auth {
            Some(auth) => arkhe_ask::router_with_auth(store, llm, auth),
            None => arkhe_ask::router(store, llm),
        }
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {listen}: {e}"));
    eprintln!("arkhe-ask listening on {listen}");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_ask::telemetry::shutdown_signal())
        .await
        .expect("server error");
    let _ = shutdown_tx.send(true);
    if let Some(handle) = outbox_worker {
        arkhe_ask::events::drain_outbox_worker(handle, drain_timeout).await;
    }
    if let Some(provider) = telemetry {
        tokio::task::spawn_blocking(move || provider.shutdown())
            .await
            .expect("telemetry shutdown task")
            .expect("telemetry export shutdown");
    }
}
