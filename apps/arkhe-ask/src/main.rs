//! arkhe-ask binary — env-selected wiring behind the real router.
//!
//! - LLM: `AZURE_OPENAI_ENDPOINT/_DEPLOYMENT/_API_KEY` select the real
//!   provider (reqwest, no SDK); anything missing falls back to the
//!   grounded echo (logged, never silent).
//! - Store: `DATABASE_URL` selects pgvector (sqlx) when an embedder is
//!   available; otherwise falls back to the in-memory corpus (logged).
//! - Identity defaults to Keycloak JWT; dev-header mode requires explicit opt-in.

use arkhe_ask::custody_client::{CustodyClient, HttpCustodyClient};
use arkhe_ask::events::AskCustodyConfig;
use arkhe_ask::pipeline::{ChunkStore, Embedder, LlmProvider, StoredChunk};
use arkhe_ask::providers::azure::AzureOpenAiProvider;
use arkhe_ask::providers::invariant::SnapshotCheckpointTrust;
use arkhe_ask::providers::pgvector::PgVectorStore;
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use std::{sync::Arc, time::Duration};

fn reject_raw_rekor_key_env() -> Result<(), String> {
    if std::env::var("ARKHE_ASK_REKOR_SIGNING_KEY_HEX")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        return Err(
            "ARKHE_ASK_REKOR_SIGNING_KEY_HEX is forbidden: raw private keys in environment \
             variables are not permitted; route Rekor signing through the KMS-backed \
             RekorEntrySigner in arkhe-custody"
                .into(),
        );
    }
    Ok(())
}

fn require_production_custody(auth_mode: &str) -> Result<bool, String> {
    match std::env::var("ARKHE_ASK_REQUIRE_CUSTODY")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("false" | "0" | "no") => Ok(false),
        Some("true" | "1" | "yes") => Ok(true),
        Some(other) => Err(format!("invalid ARKHE_ASK_REQUIRE_CUSTODY value: {other}")),
        None => Ok(auth_mode != "dev-header"),
    }
}

fn load_custody_client(auth_mode: &str) -> Result<Option<Arc<dyn CustodyClient>>, String> {
    let required = require_production_custody(auth_mode)?;
    match HttpCustodyClient::from_env()? {
        Some(client) => Ok(Some(Arc::new(client) as Arc<dyn CustodyClient>)),
        None if required => Err(
            "production mode requires ARKHE_CUSTODY_URL and ARKHE_CUSTODY_TOKEN \
             (set ARKHE_AUTH_MODE=dev-header for local development)"
                .into(),
        ),
        None => Ok(None),
    }
}

fn load_snapshot_trust() -> Result<Option<SnapshotCheckpointTrust>, String> {
    let raw = std::env::var("ARKHE_SNAPSHOT_PUBKEY_HEX").unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let mut pk = [0u8; 32];
    hex::decode_to_slice(raw.trim(), &mut pk).map_err(|_| {
        "ARKHE_SNAPSHOT_PUBKEY_HEX must be 64 hex chars (32-byte Ed25519 verifying key)".to_string()
    })?;
    Ok(Some(SnapshotCheckpointTrust::single_key("default", pk)))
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
            tracing::info!(provider = "azure-openai", "configured LLM provider");
            let embedder: Arc<dyn Embedder> = Arc::new(provider.clone());
            (Box::new(provider), Some(embedder))
        }
        Err(reason) => {
            tracing::warn!(provider = "grounded-echo", %reason, "falling back to grounded echo provider");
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
                store = "hybrid-invariants",
                "configured BM25 + pgvector + RRF + overlap retriever"
            );
            return Box::new(store);
        }
        mode => panic!("unknown ARKHE_RETRIEVER: {mode}"),
    }
    if database_url.is_empty() {
        tracing::info!(store = "in-memory", "configured dev corpus store");
        return Box::new(InMemoryStore {
            chunks: dev_corpus(),
        });
    }
    let Some(embedder) = embedder else {
        // No embedder means no way to index or search vectors: fail loudly
        // into the dev store rather than silently mis-answering.
        tracing::warn!(
            store = "in-memory",
            "DATABASE_URL is set but no AZURE_OPENAI_* embedder; falling back to in-memory (pgvector needs embeddings)"
        );
        return Box::new(InMemoryStore {
            chunks: dev_corpus(),
        });
    };
    tracing::info!(store = "pgvector", "configured pgvector store");
    Box::new(PgVectorStore::lazy(database_url, embedder))
}

#[tokio::main]
async fn main() {
    if let Err(err) = reject_raw_rekor_key_env() {
        eprintln!("FATAL: {err}");
        std::process::exit(1);
    }

    let telemetry = arkhe_ask::telemetry::init()
        .await
        .expect("telemetry initialization");
    let listen = std::env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:3000".into());

    let (llm, embedder) = select_llm();
    let store = select_store(embedder);
    let auth_mode = std::env::var("ARKHE_AUTH_MODE").unwrap_or_else(|_| "keycloak".into());
    let auth = match auth_mode.as_str() {
        "keycloak" => {
            let auth = arkhe_ask::auth::KeycloakAuth::from_env()
                .await
                .unwrap_or_else(|e| panic!("Keycloak authentication configuration: {e}"));
            tracing::info!(auth = "keycloak-jwt", "configured authentication mode");
            Some(auth)
        }
        "dev-header" => {
            tracing::warn!(
                auth = "dev-header",
                "explicit development X-Tenant-Id mode enabled"
            );
            None
        }
        mode => panic!("unknown ARKHE_AUTH_MODE: {mode}"),
    };
    let custody_client = load_custody_client(&auth_mode)
        .unwrap_or_else(|e| panic!("arkhe-custody client configuration: {e}"));
    if custody_client.is_some() {
        tracing::info!(
            service = "arkhe-ask",
            custody = "arkhe-custody-http",
            "wired external arkhe-custody client"
        );
    }
    let snapshot_trust = load_snapshot_trust()
        .unwrap_or_else(|e| panic!("snapshot checkpoint trust configuration: {e}"));

    let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let brokers = std::env::var("KAFKA_BROKERS").unwrap_or_default();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_config = arkhe_ask::events::OutboxWorkerConfig::from_env();
    let mut outbox_worker = None;
    let legacy_custody = if custody_client.is_some() {
        None
    } else {
        AskCustodyConfig::from_env()
            .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
            .map(Arc::new)
    };
    let app = if !database_url.trim().is_empty() {
        use arkhe_ask::events::{
            spawn_outbox_worker, DbPoolConfig, PgKafkaOutboxBackend, PgProofJournal,
        };
        use std::sync::atomic::AtomicBool;
        let http_pool_cfg = DbPoolConfig::http_from_env();
        let http_pool = http_pool_cfg
            .options()
            .connect(&database_url)
            .await
            .expect("HTTP proof journal database connection");
        let readiness_pool = http_pool.clone();
        let journal = PgProofJournal::connect_with_custody(http_pool, legacy_custody)
            .await
            .expect("outbox migrations and anchor replay verification");
        let journal = Arc::new(journal);
        let relay_ready = if !brokers.trim().is_empty() {
            let topic =
                std::env::var("KAFKA_TOPIC").unwrap_or_else(|_| "arkhe.ask.verified.v1".into());
            let broker_list: Vec<String> = brokers
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let flag = Arc::new(AtomicBool::new(false));
            let worker_pool_cfg = DbPoolConfig::worker_from_env();
            let worker_pool = worker_pool_cfg
                .options()
                .connect(&database_url)
                .await
                .expect("outbox worker database connection");
            let worker_journal = Arc::new(journal.with_pool(worker_pool));
            let backend = Arc::new(
                PgKafkaOutboxBackend::new(worker_journal, broker_list, topic)
                    .with_readiness_flag(Arc::clone(&flag)),
            );
            outbox_worker = Some(spawn_outbox_worker(backend, worker_config, shutdown_rx));
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-outbox-kafka",
                "proof journal enabled with optional Kafka relay"
            );
            Some(flag)
        } else {
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-direct",
                "durable PostgreSQL proof journal enabled (KAFKA_BROKERS absent; Kafka relay disabled)"
            );
            None
        };
        let readiness = arkhe_ask::ReadinessState::new(Some(readiness_pool), relay_ready);
        arkhe_ask::router_with_readiness_and_custody(
            store,
            llm,
            auth,
            Some(journal),
            custody_client,
            snapshot_trust,
            readiness,
        )
    } else {
        if legacy_custody.is_some() {
            panic!("production custody requires DATABASE_URL for durable PostgreSQL journaling");
        }
        if !brokers.trim().is_empty() {
            panic!("KAFKA_BROKERS requires DATABASE_URL for outbox journaling");
        }
        tracing::info!(
            service = "arkhe-ask",
            proof_journal = "disabled",
            "proof journal disabled (DATABASE_URL absent in dev mode)"
        );
        let readiness = arkhe_ask::ReadinessState::new(None, None);
        arkhe_ask::router_with_readiness_and_custody(
            store,
            llm,
            auth,
            None,
            custody_client,
            snapshot_trust,
            readiness,
        )
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {listen}: {e}"));
    tracing::info!(%listen, "arkhe-ask listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_ask::telemetry::shutdown_signal())
        .await
        .expect("server error");
    let _ = shutdown_tx.send(true);
    if let Some(worker) = outbox_worker {
        if tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .is_err()
        {
            tracing::warn!(
                service = "arkhe-ask",
                "proof outbox worker timed out while draining"
            );
        }
    }
    telemetry.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn reject_raw_rekor_key_env_fails_when_set() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("ARKHE_ASK_REKOR_SIGNING_KEY_HEX", "deadbeef");
        let res = reject_raw_rekor_key_env();
        std::env::remove_var("ARKHE_ASK_REKOR_SIGNING_KEY_HEX");
        assert!(res.is_err(), "raw Rekor key env var must be rejected");
        assert!(reject_raw_rekor_key_env().is_ok());
    }

    #[test]
    fn load_custody_client_fails_closed_in_production_mode_when_unset() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("ARKHE_CUSTODY_URL");
        std::env::remove_var("ARKHE_CUSTODY_TOKEN");

        let prod_err = load_custody_client("keycloak")
            .err()
            .expect("production mode must fail closed without ARKHE_CUSTODY_URL/TOKEN");
        assert!(prod_err.contains("ARKHE_CUSTODY_URL"));

        let dev_ok = load_custody_client("dev-header")
            .expect("dev-header mode allows omitting external arkhe-custody");
        assert!(dev_ok.is_none());

        std::env::set_var("ARKHE_CUSTODY_URL", "http://127.0.0.1:8090");
        std::env::set_var("ARKHE_CUSTODY_TOKEN", "prod-bearer-token");
        let prod_ok = load_custody_client("keycloak")
            .expect("production mode succeeds when ARKHE_CUSTODY_URL and TOKEN are set");
        assert!(prod_ok.is_some());
        std::env::remove_var("ARKHE_CUSTODY_URL");
        std::env::remove_var("ARKHE_CUSTODY_TOKEN");
    }
}
