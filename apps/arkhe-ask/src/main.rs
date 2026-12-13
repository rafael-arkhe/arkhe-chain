//! arkhe-ask binary — env-selected wiring behind the real router.
//!
//! - LLM: `AZURE_OPENAI_ENDPOINT/_DEPLOYMENT/_API_KEY` select the real
//!   provider (reqwest, no SDK); anything missing falls back to the
//!   grounded echo (logged, never silent).
//! - Store: `DATABASE_URL` selects pgvector (sqlx) when an embedder is
//!   available; otherwise falls back to the in-memory corpus (logged).
//! - Identity defaults to Keycloak JWT; dev-header mode requires explicit opt-in.

use arkhe_ask::custody::{
    run_batch_sealer_worker, BatchSealer, BatchSealerConfig, HttpOtsCalendarClient,
    OtsCalendarClient,
};
use arkhe_ask::events::{run_outbox_worker, AskCustodyConfig, PgKafkaOutboxDriver, PgProofJournal};
use arkhe_ask::pipeline::{ChunkStore, Embedder, LlmProvider, StoredChunk};
use arkhe_ask::providers::azure::AzureOpenAiProvider;
use arkhe_ask::providers::pgvector::PgVectorStore;
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use arkhe_supervisor::{BackoffPolicy, WorkerSupervisor};
use std::{sync::Arc, time::Duration};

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
            tracing::info!(
                service = "arkhe-ask",
                llm = "azure-openai",
                "selected LLM provider"
            );
            let embedder: Arc<dyn Embedder> = Arc::new(provider.clone());
            (Box::new(provider), Some(embedder))
        }
        Err(reason) => {
            tracing::warn!(service = "arkhe-ask", llm = "grounded-echo", %reason, "falling back to grounded echo provider");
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
            tracing::info!(
                service = "arkhe-ask",
                store = "hybrid-invariants",
                "selected hybrid-invariants store (BM25 + pgvector + RRF + overlap; immutable local snapshot)"
            );
            return Box::new(store);
        }
        mode => panic!("unknown ARKHE_RETRIEVER: {mode}"),
    }
    if database_url.is_empty() {
        tracing::info!(
            service = "arkhe-ask",
            store = "in-memory",
            "selected in-memory dev corpus"
        );
        return Box::new(InMemoryStore {
            chunks: dev_corpus(),
        });
    }
    let Some(embedder) = embedder else {
        // No embedder means no way to index or search vectors: fail loudly
        // into the dev store rather than silently mis-answering.
        tracing::warn!(
            service = "arkhe-ask",
            store = "in-memory",
            "DATABASE_URL is set but no AZURE_OPENAI_* embedder; falling back to in-memory (pgvector needs embeddings)"
        );
        return Box::new(InMemoryStore {
            chunks: dev_corpus(),
        });
    };
    tracing::info!(
        service = "arkhe-ask",
        store = "pgvector",
        "selected pgvector store"
    );
    Box::new(PgVectorStore::lazy(database_url, embedder))
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_ask::telemetry::init()
        .await
        .expect("telemetry initialization");
    let listen = std::env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let drain_timeout_secs = std::env::var("ARKHE_SHUTDOWN_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(15);
    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(drain_timeout_secs));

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
            tracing::info!(
                service = "arkhe-ask",
                auth = "keycloak-jwt",
                "configured authentication"
            );
            Some(auth)
        }
        "dev-header" => {
            tracing::warn!(
                service = "arkhe-ask",
                auth = "dev-header",
                "explicit development X-Tenant-Id mode enabled"
            );
            None
        }
        mode => panic!("unknown ARKHE_AUTH_MODE: {mode}"),
    };
    let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let brokers = std::env::var("KAFKA_BROKERS").unwrap_or_default();
    let custody = AskCustodyConfig::from_env()
        .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
        .map(Arc::new);

    let app = if !database_url.trim().is_empty() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&database_url)
            .await
            .expect("proof journal database connection");
        let journal = Arc::new(
            PgProofJournal::connect_with_custody(pool, custody.clone())
                .await
                .expect("proof journal migrations and anchor replay verification"),
        );

        if let Some(custody_cfg) = custody {
            let sealer_cfg = BatchSealerConfig::from_env();
            let ots_client: Arc<dyn OtsCalendarClient> = Arc::new(
                HttpOtsCalendarClient::new(sealer_cfg.ots_calendars.clone())
                    .expect("valid OpenTimestamps calendar configuration"),
            );
            let sealer = Arc::new(BatchSealer::new(
                journal.clone(),
                custody_cfg,
                Some(ots_client),
                sealer_cfg.batch_max_size,
            ));
            supervisor.spawn("custody_batch_sealer", move |shutdown| async move {
                run_batch_sealer_worker(sealer, sealer_cfg, BackoffPolicy::default(), shutdown)
                    .await;
            });
            tracing::info!(
                service = "arkhe-ask",
                worker = "custody_batch_sealer",
                "supervised custody batch sealer enabled"
            );
        }

        if !brokers.trim().is_empty() {
            let topic =
                std::env::var("KAFKA_TOPIC").unwrap_or_else(|_| "arkhe.ask.verified.v1".into());
            let driver = PgKafkaOutboxDriver::new(
                journal.clone(),
                brokers.split(',').map(str::to_string).collect(),
                topic,
            );
            supervisor.spawn("proof_outbox", move |shutdown| async move {
                run_outbox_worker(
                    driver,
                    Duration::from_millis(250),
                    BackoffPolicy::default(),
                    shutdown,
                )
                .await;
            });
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-custody-kafka",
                "proof journal enabled with Kafka outbox relay"
            );
        } else {
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-custody",
                "proof journal enabled (Kafka relay disabled; KAFKA_BROKERS absent)"
            );
        }

        arkhe_ask::router_with_custody(store, llm, auth, journal.clone(), journal)
    } else {
        assert!(
            custody.is_none(),
            "production custody requires DATABASE_URL to persist custody receipts"
        );
        tracing::info!(
            service = "arkhe-ask",
            proof_journal = "disabled",
            "proof journal disabled (DATABASE_URL absent in dev mode)"
        );
        match auth {
            Some(auth) => arkhe_ask::router_with_auth(store, llm, auth),
            None => arkhe_ask::router(store, llm),
        }
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {listen}: {e}"));
    tracing::info!(service = "arkhe-ask", %listen, "arkhe-ask listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_ask::telemetry::shutdown_signal())
        .await
        .expect("server error");
    let report = supervisor.drain().await;
    if !report.is_clean() {
        tracing::warn!(
            service = "arkhe-ask",
            panicked = ?report.panicked,
            timed_out = ?report.timed_out,
            "supervised workers did not drain cleanly"
        );
    }
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
}
