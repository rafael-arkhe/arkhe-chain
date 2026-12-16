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
#[cfg(any(test, feature = "dev-inmemory"))]
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use arkhe_chain::{
    ChainError, FileRekorWitnessStore, HttpRekorSubmitter, RekorEntrySigner, RekorInclusionWitness,
    RekorSubmitter, RekorWitnessStore,
};
use arkhe_supervisor::WorkerSupervisor;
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

#[cfg(any(test, feature = "dev-inmemory"))]
fn dev_corpus() -> Vec<StoredChunk> {
    vec![StoredChunk {
        tenant_id: "tenant-a".into(),
        id: "e1".into(),
        text: "Sydney is the capital of Australia.".into(),
    }]
}

type SelectedLlm = (Box<dyn LlmProvider>, Option<Arc<dyn Embedder>>);

fn select_llm(auth_mode: &str) -> Result<SelectedLlm, String> {
    match AzureOpenAiProvider::from_env() {
        Ok(provider) => {
            tracing::info!(provider = "azure-openai", "configured LLM provider");
            let embedder: Arc<dyn Embedder> = Arc::new(provider.clone());
            Ok((Box::new(provider), Some(embedder)))
        }
        #[cfg(any(test, feature = "dev-inmemory"))]
        Err(reason) if auth_mode == "dev-header" => {
            tracing::warn!(
                auth_mode,
                provider = "grounded-echo",
                %reason,
                "fallback para provedor echo de desenvolvimento (ARKHE_AUTH_MODE=dev-header)"
            );
            Ok((Box::new(EchoProvider), None))
        }
        #[cfg(not(any(test, feature = "dev-inmemory")))]
        Err(reason) if auth_mode == "dev-header" => {
            tracing::error!(
                auth_mode,
                %reason,
                "EchoProvider desabilitado em build de produção sem a feature 'dev-inmemory'"
            );
            Err(format!(
                "EchoProvider não está compilado em builds de produção ({reason}); configure \
                 AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_DEPLOYMENT e AZURE_OPENAI_API_KEY ou compile \
                 com '--features dev-inmemory' apenas para desenvolvimento local"
            ))
        }
        Err(reason) => {
            tracing::error!(
                auth_mode,
                %reason,
                "provedor Azure OpenAI obrigatório fora de ARKHE_AUTH_MODE=dev-header"
            );
            Err(format!(
                "modo de autenticação '{auth_mode}' exige configuração válida de AZURE_OPENAI_ENDPOINT, \
                 AZURE_OPENAI_DEPLOYMENT e AZURE_OPENAI_API_KEY ({reason}); defina \
                 ARKHE_AUTH_MODE=dev-header apenas para desenvolvimento local"
            ))
        }
    }
}

fn select_store(
    auth_mode: &str,
    embedder: Option<Arc<dyn Embedder>>,
) -> Result<Box<dyn ChunkStore>, String> {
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
            return Ok(Box::new(store));
        }
        mode => return Err(format!("valor desconhecido para ARKHE_RETRIEVER: {mode}")),
    }
    if database_url.trim().is_empty() {
        if auth_mode != "dev-header" {
            tracing::error!(
                auth_mode,
                "DATABASE_URL ausente fora de ARKHE_AUTH_MODE=dev-header; encerrando em modo fail-closed"
            );
            return Err(format!(
                "modo de autenticação '{auth_mode}' exige DATABASE_URL configurado para \
                 armazenamento durável pgvector; defina ARKHE_AUTH_MODE=dev-header apenas para \
                 desenvolvimento local"
            ));
        }
        #[cfg(any(test, feature = "dev-inmemory"))]
        {
            tracing::info!(store = "in-memory", "configured dev corpus store");
            return Ok(Box::new(InMemoryStore {
                chunks: dev_corpus(),
            }));
        }
        #[cfg(not(any(test, feature = "dev-inmemory")))]
        {
            tracing::error!(
                auth_mode,
                "InMemoryStore desabilitado em build de produção sem a feature 'dev-inmemory'"
            );
            return Err(
                "InMemoryStore não está compilado em builds de produção; configure DATABASE_URL \
                 ou compile com '--features dev-inmemory' apenas para desenvolvimento local"
                    .into(),
            );
        }
    }
    let Some(embedder) = embedder else {
        if auth_mode != "dev-header" {
            tracing::error!(
                auth_mode,
                "embedder AZURE_OPENAI_* ausente com DATABASE_URL fora de ARKHE_AUTH_MODE=dev-header"
            );
            return Err(format!(
                "modo de autenticação '{auth_mode}' exige embedder AZURE_OPENAI_* configurado \
                 junto com DATABASE_URL para indexação pgvector; defina ARKHE_AUTH_MODE=dev-header \
                 apenas para desenvolvimento local"
            ));
        }
        #[cfg(any(test, feature = "dev-inmemory"))]
        {
            // No embedder means no way to index or search vectors: fail loudly
            // into the dev store rather than silently mis-answering.
            tracing::warn!(
                store = "in-memory",
                "DATABASE_URL is set but no AZURE_OPENAI_* embedder; falling back to in-memory (pgvector needs embeddings)"
            );
            return Ok(Box::new(InMemoryStore {
                chunks: dev_corpus(),
            }));
        }
        #[cfg(not(any(test, feature = "dev-inmemory")))]
        {
            tracing::error!(
                auth_mode,
                "DATABASE_URL definido sem embedder AZURE_OPENAI_* e InMemoryStore desabilitado em produção"
            );
            return Err(
                "DATABASE_URL exige embedder AZURE_OPENAI_* em builds de produção \
                 (InMemoryStore requer '--features dev-inmemory' apenas em desenvolvimento local)"
                    .into(),
            );
        }
    };
    tracing::info!(store = "pgvector", "configured pgvector store");
    Ok(Box::new(PgVectorStore::lazy(database_url, embedder)))
}

#[tokio::main]
async fn main() {
    reject_raw_rekor_key_env().unwrap_or_else(|e| panic!("{e}"));
    let telemetry = arkhe_ask::telemetry::init()
        .await
        .expect("telemetry initialization");
    let listen = std::env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:3000".into());

    let auth_mode = std::env::var("ARKHE_AUTH_MODE").unwrap_or_else(|_| "keycloak".into());
    let (llm, embedder) =
        select_llm(&auth_mode).unwrap_or_else(|e| panic!("configuração de provedor LLM: {e}"));
    let store = select_store(&auth_mode, embedder)
        .unwrap_or_else(|e| panic!("configuração de armazenamento vetorial: {e}"));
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
    let worker_config = arkhe_ask::events::OutboxWorkerConfig::from_env();
    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(15));
    let legacy_custody = if custody_client.is_some() {
        None
    } else {
        AskCustodyConfig::from_env()
            .unwrap_or_else(|e| panic!("arkhe-ask custody configuration: {e}"))
            .map(Arc::new)
    };
    let app = if !database_url.trim().is_empty() {
        use arkhe_ask::custody::{
            run_batch_sealer_worker, BatchSealer, BatchSealerConfig, HttpOtsCalendarClient,
            OtsCalendarClient,
        };
        use arkhe_ask::events::{
            run_outbox_worker, DbPoolConfig, PgKafkaOutboxDriver, PgProofJournal,
        };
        use arkhe_supervisor::BackoffPolicy;
        use std::sync::atomic::AtomicBool;

        let http_pool_cfg = DbPoolConfig::http_from_env();
        let http_pool = http_pool_cfg
            .options()
            .connect(&database_url)
            .await
            .expect("HTTP proof journal database connection");
        let worker_pool_cfg = DbPoolConfig::worker_from_env();
        let worker_pool = worker_pool_cfg
            .options()
            .connect(&database_url)
            .await
            .expect("background worker proof journal database connection");

        let readiness_pool = http_pool.clone();
        let http_journal = PgProofJournal::connect_with_custody(http_pool, legacy_custody.clone())
            .await
            .expect("outbox migrations and anchor replay verification");
        let worker_journal = Arc::new(http_journal.with_pool(worker_pool));
        let http_journal = Arc::new(http_journal);

        let rekor_submitter: Option<Arc<dyn arkhe_chain::RekorSubmitter>> = if let Ok(rekor_url) =
            std::env::var("ARKHE_ASK_REKOR_URL")
        {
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
                        .filter(|dir| !dir.trim().is_empty())
                        .map(|dir| {
                            Arc::new(FileRekorWitnessStore::new(dir)) as Arc<dyn RekorWitnessStore>
                        });
                let submitter = KmsRekorSubmitter {
                    submitter: http_submitter,
                    signer: Arc::new(HttpRekorKmsSigner {
                        endpoint: kms_endpoint,
                        bearer_token: kms_token,
                        key_id: kms_key_id,
                        public_key_pem_b64,
                    }),
                    store: witness_store,
                };
                Some(Arc::new(submitter))
            } else {
                None
            }
        } else {
            None
        };

        if let Some(custody_cfg) = legacy_custody.clone() {
            let sealer_cfg = BatchSealerConfig::from_env();
            let ots_client: Option<Arc<dyn OtsCalendarClient>> =
                if !sealer_cfg.ots_calendars.is_empty() {
                    Some(Arc::new(
                        HttpOtsCalendarClient::new(sealer_cfg.ots_calendars.clone())
                            .expect("valid OpenTimestamps calendar URLs"),
                    ))
                } else {
                    None
                };
            let mut sealer = BatchSealer::new(
                worker_journal.clone(),
                custody_cfg,
                ots_client,
                sealer_cfg.batch_max_size,
            );
            if let Some(rekor) = rekor_submitter {
                sealer = sealer.with_rekor_submitter(rekor);
            }
            let sealer = Arc::new(sealer);
            supervisor.spawn("custody_batch_sealer", move |shutdown| async move {
                run_batch_sealer_worker(sealer, sealer_cfg, BackoffPolicy::default(), shutdown)
                    .await;
            });
            tracing::info!(
                service = "arkhe-ask",
                custody_sealing = "async-batch-sealer",
                "background custody batch sealer enabled on worker pool"
            );
        }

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
            let driver = PgKafkaOutboxDriver::new(worker_journal.clone(), broker_list, topic)
                .with_readiness_flag(Arc::clone(&flag));
            let poll_interval = worker_config.idle_poll;
            let backoff =
                BackoffPolicy::new(worker_config.initial_backoff, worker_config.max_backoff);
            supervisor.spawn("proof_outbox_relay", move |shutdown| async move {
                run_outbox_worker(driver, poll_interval, backoff, shutdown).await;
            });
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-outbox-kafka",
                http_pool_max = http_pool_cfg.max_connections,
                worker_pool_max = worker_pool_cfg.max_connections,
                "proof journal enabled with isolated pools, multi-partition Kafka relay, and poison-pill protection"
            );
            Some(flag)
        } else {
            tracing::info!(
                service = "arkhe-ask",
                proof_journal = "postgres-direct",
                http_pool_max = http_pool_cfg.max_connections,
                "durable PostgreSQL proof journal enabled (KAFKA_BROKERS absent; Kafka relay disabled)"
            );
            None
        };
        let readiness = arkhe_ask::ReadinessState::new(Some(readiness_pool), relay_ready);
        if custody_client.is_some() || snapshot_trust.is_some() {
            arkhe_ask::router_with_readiness_and_custody(
                store,
                llm,
                auth,
                Some(http_journal),
                custody_client,
                snapshot_trust,
                readiness,
            )
        } else {
            arkhe_ask::router_with_readiness_and_receipts(
                store,
                llm,
                auth,
                Some(http_journal.clone()),
                Some(http_journal),
                readiness,
            )
        }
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
        if custody_client.is_some() || snapshot_trust.is_some() {
            arkhe_ask::router_with_readiness_and_custody(
                store,
                llm,
                auth,
                None,
                custody_client,
                snapshot_trust,
                readiness,
            )
        } else {
            arkhe_ask::router_with_readiness(store, llm, auth, None, readiness)
        }
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {listen}: {e}"));
    tracing::info!(%listen, "arkhe-ask listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_ask::telemetry::shutdown_signal())
        .await
        .expect("server error");
    let report = supervisor.drain().await;
    if !report.is_clean() {
        tracing::warn!(
            service = "arkhe-ask",
            timed_out = ?report.timed_out,
            panicked = ?report.panicked,
            "background workers did not drain cleanly"
        );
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

    #[test]
    fn select_store_fails_closed_under_keycloak_mode() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("DATABASE_URL");
        std::env::remove_var("ARKHE_RETRIEVER");
        std::env::remove_var("AZURE_OPENAI_ENDPOINT");
        std::env::remove_var("AZURE_OPENAI_DEPLOYMENT");
        std::env::remove_var("AZURE_OPENAI_API_KEY");

        let store_err = select_store("keycloak", None)
            .err()
            .expect("keycloak mode must fail closed when DATABASE_URL is unset");
        assert!(
            store_err.contains("DATABASE_URL"),
            "unexpected error: {store_err}"
        );

        let llm_err = select_llm("keycloak")
            .err()
            .expect("keycloak mode must fail closed when AZURE_OPENAI_* is unset");
        assert!(
            llm_err.contains("AZURE_OPENAI_ENDPOINT"),
            "unexpected error: {llm_err}"
        );

        assert!(
            select_store("dev-header", None).is_ok(),
            "dev-header mode allows in-memory fallback in test builds"
        );
        assert!(
            select_llm("dev-header").is_ok(),
            "dev-header mode allows echo fallback in test builds"
        );
    }
}
