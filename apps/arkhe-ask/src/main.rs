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

    let app = if let Some(client) = custody_client {
        tracing::info!(
            service = "arkhe-ask",
            custody = "arkhe-custody-http",
            "durable multi-rail custody enabled (independent of KAFKA_BROKERS)"
        );
        arkhe_ask::router_with_custody(store, llm, auth, Arc::new(client), snapshot_trust)
    } else {
        tracing::info!(
            service = "arkhe-ask",
            custody = "disabled",
            "arkhe-custody disabled (ARKHE_CUSTODY_URL absent)"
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
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
}
