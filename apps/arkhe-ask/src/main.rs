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
    let snapshot_trust = std::env::var("ARKHE_SNAPSHOT_PUBKEY_HEX")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(|hex_pk| {
            let mut pk = [0u8; 32];
            hex::decode_to_slice(&hex_pk, &mut pk)
                .expect("ARKHE_SNAPSHOT_PUBKEY_HEX must be 64 hex chars");
            arkhe_ask::providers::invariant::SnapshotCheckpointTrust::single_key("default", pk)
        });

    let custody_client = arkhe_ask::custody_client::HttpCustodyClient::from_env()
        .unwrap_or_else(|e| panic!("arkhe-custody client configuration: {e}"));
    let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let brokers = std::env::var("KAFKA_BROKERS").unwrap_or_default();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_config = arkhe_ask::events::OutboxWorkerConfig::from_env();
    let mut outbox_worker: Option<tokio::task::JoinHandle<()>> = None;

    let app = if let Some(client) = custody_client {
        tracing::info!(
            service = "arkhe-ask",
            custody = "arkhe-custody-http",
            "durable multi-rail custody enabled (independent of KAFKA_BROKERS)"
        );
        arkhe_ask::router_with_custody_client(store, llm, auth, Arc::new(client), snapshot_trust)
    } else if !database_url.trim().is_empty() {
        use arkhe_ask::events::{
            spawn_outbox_worker, AskCustodyConfig, PgKafkaOutboxBackend, PgProofJournal,
        };
        let custody = AskCustodyConfig::from_env()
            .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
            .map(Arc::new);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&database_url)
            .await
            .expect("proof journal database connection");
        let mut journal = PgProofJournal::connect_with_custody(pool, custody)
            .await
            .expect("outbox migrations and anchor replay verification");
        if let Ok(rekor_url) = std::env::var("ARKHE_ASK_REKOR_URL") {
            if !rekor_url.trim().is_empty() {
                let key_hex = std::env::var("ARKHE_ASK_REKOR_SIGNING_KEY_HEX").expect(
                    "ARKHE_ASK_REKOR_SIGNING_KEY_HEX is required when ARKHE_ASK_REKOR_URL is set",
                );
                let key_bytes: [u8; 32] = hex::decode(key_hex.trim())
                    .expect("valid hex for ARKHE_ASK_REKOR_SIGNING_KEY_HEX")
                    .try_into()
                    .expect("ARKHE_ASK_REKOR_SIGNING_KEY_HEX must be 32 bytes");
                let origin = std::env::var("ARKHE_ASK_REKOR_ORIGIN")
                    .unwrap_or_else(|_| arkhe_chain::DEFAULT_REKOR_ORIGIN.into());
                let mut submitter = arkhe_chain::HttpRekorSubmitter::from_secret_bytes(
                    rekor_url, origin, &key_bytes,
                )
                .expect("valid Rekor HTTP submitter configuration");
                if let Ok(store_dir) = std::env::var("ARKHE_ASK_REKOR_WITNESS_DIR") {
                    if !store_dir.trim().is_empty() {
                        submitter = submitter.with_file_store(store_dir);
                    }
                }
                journal = journal.with_rekor_submitter(Arc::new(submitter));
            }
        }
        let journal = Arc::new(journal);
        if !brokers.trim().is_empty() {
            let topic =
                std::env::var("KAFKA_TOPIC").unwrap_or_else(|_| "arkhe.ask.verified.v1".into());
            let broker_list: Vec<String> = brokers
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let backend = Arc::new(PgKafkaOutboxBackend::new(
                journal.clone(),
                broker_list,
                topic,
            ));
            outbox_worker = Some(spawn_outbox_worker(backend, worker_config, shutdown_rx));
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-outbox-kafka",
                "proof journal enabled with optional Kafka relay"
            );
        } else {
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-direct",
                "durable PostgreSQL proof journal enabled (KAFKA_BROKERS absent; Kafka relay disabled)"
            );
        }
        arkhe_ask::router_with_journal(store, llm, auth, journal)
    } else {
        if !brokers.trim().is_empty() {
            panic!("KAFKA_BROKERS requires DATABASE_URL for outbox journaling");
        }
        tracing::info!(
            service = "arkhe-ask",
            custody = "disabled",
            "arkhe-custody and proof journal disabled (ARKHE_CUSTODY_URL and DATABASE_URL absent)"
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
    let _ = shutdown_tx.send(true);
    if let Some(handle) = outbox_worker {
        let _ = arkhe_ask::events::drain_outbox_worker(handle, std::time::Duration::from_secs(5))
            .await;
    }
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
}
