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
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

fn touch_heartbeat(path: Option<&Path>) {
    let Some(path) = path else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let payload = format!("{now}\n");
    let tmp = path.with_extension("heartbeat.tmp");
    if std::fs::write(&tmp, &payload).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    let _ = std::fs::write(path, payload);
}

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
    let brokers = std::env::var("KAFKA_BROKERS").unwrap_or_default();
    let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let mut health = arkhe_health::HealthRegistry::new("arkhe-ask");
    let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_config = arkhe_ask::events::OutboxWorkerConfig::from_env();
    let outbox_worker: Option<tokio::task::JoinHandle<()>> = None;
    let app = if !brokers.trim().is_empty() {
        use arkhe_ask::events::{
            spawn_outbox_worker, AskCustodyConfig, PgKafkaOutboxBackend, PgProofJournal,
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL required by outbox"))
            .await
            .expect("outbox database connection");
        let probe_pool = pool.clone();
        health.register(arkhe_health::AsyncHealthCheck::new("postgres", move || {
            let pool = probe_pool.clone();
            async move {
                arkhe_health::ComponentStatus::from_ready(
                    sqlx::query("SELECT 1").execute(&pool).await.is_ok(),
                )
            }
        }));
        let custody = AskCustodyConfig::from_env()
            .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
            .map(Arc::new);
        let journal = Arc::new(
            PgProofJournal::connect_with_custody(pool, custody)
                .await
                .expect("outbox migrations and anchor replay verification"),
        );
        let kafka_max_age_ms: u64 = std::env::var("ARKHE_KAFKA_HEARTBEAT_MAX_AGE_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15_000);
        let kafka_lease = arkhe_health::heartbeat::HeartbeatLease::new(
            std::time::Duration::from_millis(kafka_max_age_ms),
        );
        health.register(arkhe_health::heartbeat::HeartbeatCheck::new(
            "kafka_relay",
            Arc::clone(&kafka_lease),
        ));
        let worker = Arc::clone(&journal);
        let worker_lease = Arc::clone(&kafka_lease);
        let topic = std::env::var("KAFKA_TOPIC").unwrap_or_else(|_| "arkhe.ask.verified.v1".into());
        let heartbeat_file = std::env::var("ARKHE_HEARTBEAT_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        tokio::spawn(async move {
            loop {
                match KafkaBus::connect(
                    brokers.split(',').map(str::to_string).collect(),
                    topic.clone(),
                )
                .await
                {
                    Ok(bus) => loop {
                        let result = async {
                            worker.relay_once(&bus).await?;
                            worker.consume_once(&bus).await?;
                            Ok::<_, String>(())
                        }
                        .await;
                        if let Err(err) = result {
                            worker_lease.mark_unhealthy();
                            tracing::warn!(service = "arkhe-ask", error = %err, "proof worker retry");
                            break;
                        }
                        worker_lease.beat();
                        touch_heartbeat(heartbeat_file.as_deref());
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    },
                    Err(err) => {
                        worker_lease.mark_unhealthy();
                        tracing::warn!(service = "arkhe-ask", error = %err, "Kafka connect retry")
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
        tracing::info!(
            service = "arkhe-ask",
            proof_journal = "postgres-outbox-kafka",
            "proof journal enabled"
        );
        arkhe_ask::router_with_health(store, llm, auth, Some(journal), Arc::new(health))
    } else {
        if !database_url.trim().is_empty() {
            if let Ok(probe_pool) = sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect_lazy(&database_url)
            {
                health.register(arkhe_health::AsyncHealthCheck::new("postgres", move || {
                    let pool = probe_pool.clone();
                    async move {
                        arkhe_health::ComponentStatus::from_ready(
                            sqlx::query("SELECT 1").execute(&pool).await.is_ok(),
                        )
                    }
                }));
            }
        }
        tracing::info!(
            service = "arkhe-ask",
            proof_journal = "disabled",
            "proof journal disabled (KAFKA_BROKERS absent)"
        );
        arkhe_ask::router_with_health(store, llm, auth, None, Arc::new(health))
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {listen}: {e}"));
    tracing::info!(service = "arkhe-ask", %listen, "arkhe-ask listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_ask::telemetry::shutdown_signal())
        .await
        .expect("server error");
    let _ = shutdown_tx.send(true);
    if let Some(handle) = outbox_worker {
        arkhe_ask::events::drain_outbox_worker(handle, worker_config.drain_timeout).await;
    }
    if let Some(provider) = telemetry {
        tokio::task::spawn_blocking(move || provider.shutdown())
            .await
            .expect("telemetry shutdown task")
            .expect("telemetry export shutdown");
    }
}
