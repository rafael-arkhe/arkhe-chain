//! arkhe-ask binary — env-selected wiring behind the real router.
//!
//! - LLM: `AZURE_OPENAI_ENDPOINT/_DEPLOYMENT/_API_KEY` select the real
//!   provider (reqwest, no SDK); anything missing falls back to the
//!   grounded echo (logged, never silent).
//! - Store: `DATABASE_URL` selects pgvector (sqlx) when an embedder is
//!   available; otherwise falls back to the in-memory corpus (logged).
//! - Identity defaults to Keycloak JWT; dev-header mode requires explicit opt-in.

use arkhe_ask::custody::{
    run_batch_sealer_worker, BatchSealer, BatchSealerConfig, CustodyReceiptStore,
    HttpOtsCalendarClient, OtsCalendarClient,
};
use arkhe_ask::events::AskCustodyConfig;
use arkhe_ask::pipeline::{ChunkStore, Embedder, LlmProvider, StoredChunk};
use arkhe_ask::providers::azure::AzureOpenAiProvider;
use arkhe_ask::providers::pgvector::PgVectorStore;
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use arkhe_chain::{
    ChainError, FileRekorWitnessStore, HttpRekorSubmitter, RekorEntrySigner, RekorInclusionWitness,
    RekorSubmitter, RekorWitnessStore,
};
use arkhe_supervisor::{BackoffPolicy, WorkerSupervisor};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

/// Remote HTTP KMS signer adapter for Rekor `hashedrekord` entries (zero raw keys in env).
struct HttpRekorKmsSigner {
    endpoint: String,
    bearer_token: String,
    key_id: String,
    public_key_pem_b64: String,
}

impl RekorEntrySigner for HttpRekorKmsSigner {
    fn sign_hashedrekord_digest(
        &self,
        artifact_sha256: &[u8; 32],
    ) -> Result<(String, String), ChainError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| ChainError::RpcUnavailable)?;
        let resp = client
            .post(&self.endpoint)
            .bearer_auth(&self.bearer_token)
            .json(&serde_json::json!({
                "key_id": self.key_id,
                "digest_b64": STANDARD.encode(artifact_sha256),
            }))
            .send()
            .map_err(|_| ChainError::RpcUnavailable)?;
        if !resp.status().is_success() {
            return Err(ChainError::RpcAuth);
        }
        #[derive(serde::Deserialize)]
        struct SignResp {
            signature_b64: String,
        }
        let body: SignResp = resp.json().map_err(|_| ChainError::RpcUnavailable)?;
        Ok((body.signature_b64, self.public_key_pem_b64.clone()))
    }
}

/// Async [`RekorSubmitter`] adapter backed by [`HttpRekorSubmitter`] + [`HttpRekorKmsSigner`].
struct KmsRekorSubmitter {
    submitter: HttpRekorSubmitter,
    signer: Arc<dyn RekorEntrySigner>,
    store: Option<Arc<dyn RekorWitnessStore>>,
}

impl RekorSubmitter for KmsRekorSubmitter {
    fn submit_digest<'a>(
        &'a self,
        digest: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<RekorInclusionWitness, ChainError>> + Send + 'a>> {
        let submitter = self.submitter.clone();
        let signer = Arc::clone(&self.signer);
        let store = self.store.clone();
        let digest = *digest;
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let witness = submitter.submit_hashedrekord(&digest, signer.as_ref())?;
                if let Some(store) = store {
                    store.persist(&digest, &witness)?;
                }
                Ok(witness)
            })
            .await
            .map_err(|_| ChainError::ExternalAnchorRekor("join"))?
        })
    }
}

fn require_non_empty_env(primary: &str, fallback: Option<&str>) -> String {
    if let Ok(val) = std::env::var(primary) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(fb) = fallback {
        if let Ok(val) = std::env::var(fb) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        panic!("{primary} (or {fb}) is required when ARKHE_ASK_REKOR_URL is set");
    }
    panic!("{primary} is required when ARKHE_ASK_REKOR_URL is set");
}

fn reject_raw_rekor_signing_key_env() {
    if std::env::var("ARKHE_ASK_REKOR_SIGNING_KEY_HEX")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        panic!(
            "ARKHE_ASK_REKOR_SIGNING_KEY_HEX is forbidden: raw private keys must not be read from env; configure KMS-backed Rekor signing instead"
        );
    }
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
    reject_raw_rekor_signing_key_env();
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
    let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let brokers = std::env::var("KAFKA_BROKERS").unwrap_or_default();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_config = arkhe_ask::events::OutboxWorkerConfig::from_env();
    let mut outbox_worker = None;
    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(30));
    let custody = AskCustodyConfig::from_env()
        .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
        .map(Arc::new);
    let app = if !database_url.trim().is_empty() {
        use arkhe_ask::events::{spawn_outbox_worker, PgKafkaOutboxBackend, PgProofJournal};
        use std::sync::atomic::AtomicBool;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&database_url)
            .await
            .expect("proof journal database connection");
        let readiness_pool = pool.clone();
        let mut journal = PgProofJournal::connect_with_custody(pool, custody.clone())
            .await
            .expect("outbox migrations and anchor replay verification");
        if let Ok(rekor_url) = std::env::var("ARKHE_ASK_REKOR_URL") {
            if !rekor_url.trim().is_empty() {
                let kms_endpoint =
                    require_non_empty_env("ARKHE_ASK_REKOR_KMS_URL", Some("ARKHE_ASK_KMS_URL"));
                let kms_token =
                    require_non_empty_env("ARKHE_ASK_REKOR_KMS_TOKEN", Some("ARKHE_KMS_TOKEN"));
                let kms_key_id = require_non_empty_env(
                    "ARKHE_ASK_REKOR_KMS_KEY_ID",
                    Some("ARKHE_ASK_KMS_KEY_ID"),
                );
                let public_key_pem_b64 = require_non_empty_env(
                    "ARKHE_ASK_REKOR_PUBKEY_PEM_B64",
                    Some("ARKHE_REKOR_PUBKEY_PEM_B64"),
                );
                let origin = std::env::var("ARKHE_ASK_REKOR_ORIGIN")
                    .unwrap_or_else(|_| arkhe_chain::DEFAULT_REKOR_ORIGIN.into());
                let mut http_submitter = HttpRekorSubmitter::new(rekor_url, origin);
                if let Ok(root_json) = std::env::var("ARKHE_ASK_REKOR_TRUSTED_ROOT_JSON") {
                    if !root_json.trim().is_empty() {
                        http_submitter = http_submitter.with_trusted_root_json(root_json);
                    }
                }
                let witness_store: Option<Arc<dyn RekorWitnessStore>> =
                    std::env::var("ARKHE_ASK_REKOR_WITNESS_DIR")
                        .ok()
                        .map(|d| d.trim().to_string())
                        .filter(|d| !d.is_empty())
                        .map(|d| {
                            Arc::new(FileRekorWitnessStore::new(d)) as Arc<dyn RekorWitnessStore>
                        });
                let signer: Arc<dyn RekorEntrySigner> = Arc::new(HttpRekorKmsSigner {
                    endpoint: kms_endpoint,
                    bearer_token: kms_token,
                    key_id: kms_key_id,
                    public_key_pem_b64,
                });
                journal = journal.with_rekor_submitter(Arc::new(KmsRekorSubmitter {
                    submitter: http_submitter,
                    signer,
                    store: witness_store,
                }));
            }
        }
        let journal = Arc::new(journal);
        let custody_store: Option<Arc<dyn CustodyReceiptStore>> = if let Some(custody_cfg) = custody
        {
            let sealer_config = BatchSealerConfig::from_env();
            let ots_client: Arc<dyn OtsCalendarClient> = Arc::new(
                HttpOtsCalendarClient::new(sealer_config.ots_calendars.clone())
                    .expect("valid OpenTimestamps calendar configuration"),
            );
            let sealer = Arc::new(BatchSealer::new(
                journal.clone(),
                custody_cfg,
                Some(ots_client),
                sealer_config.batch_max_size,
            ));
            supervisor.spawn("custody_batch_sealer", move |shutdown| async move {
                run_batch_sealer_worker(sealer, sealer_config, BackoffPolicy::default(), shutdown)
                    .await;
            });
            tracing::info!(
                service = "arkhe-ask",
                custody = "async-batch-sealer",
                "supervised custody batch sealer enabled with RFC 3161 + OpenTimestamps"
            );
            Some(journal.clone())
        } else {
            None
        };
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
            let backend = Arc::new(
                PgKafkaOutboxBackend::new(journal.clone(), broker_list, topic)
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
            custody_store,
            readiness,
        )
    } else {
        if custody.is_some() {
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
        let database_url = std::env::var("DATABASE_URL").unwrap_or_default();
        let pool = if !database_url.trim().is_empty() {
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect_lazy(&database_url)
                .ok()
        } else {
            None
        };
        let readiness = arkhe_ask::ReadinessState::new(pool, None);
        arkhe_ask::router_with_readiness(store, llm, auth, None, readiness)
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
    let supervisor_report = supervisor.drain().await;
    if !supervisor_report.is_clean() {
        tracing::warn!(
            service = "arkhe-ask",
            "supervised background workers did not drain cleanly"
        );
    }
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
