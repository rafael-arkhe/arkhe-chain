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
use arkhe_ask::providers::invariant::SnapshotCheckpointTrust;
use arkhe_ask::providers::local_serving::select_llm_from_env;
use arkhe_ask::providers::pgvector::{PgVectorSearchConfig, PgVectorStore};
use arkhe_ask::providers::InMemoryStore;
use arkhe_chain::{
    ChainError, FileRekorWitnessStore, HttpRekorSubmitter, RekorEntrySigner, RekorInclusionWitness,
    RekorSubmitter, RekorWitnessStore,
};
use arkhe_supervisor::WorkerSupervisor;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

/// Limite máximo de bytes aceito para respostas JSON do assinador HTTP KMS do Rekor.
const MAX_KMS_SIGN_RESPONSE_BYTES: usize = 64 * 1024;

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
        let allow_loopback = arkhe_ask::allow_loopback_upstreams_from_env();
        arkhe_ask::validate_outbound_url(&self.endpoint, allow_loopback)
            .map_err(|_| ChainError::RpcUnavailable)?;
        let client =
            arkhe_ask::build_blocking_egress_client(Duration::from_secs(10), allow_loopback, None)
                .map_err(|_| ChainError::RpcUnavailable)?;
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            client
                .post(&self.endpoint)
                .bearer_auth(&self.bearer_token)
                .json(&serde_json::json!({
                    "key_id": self.key_id,
                    "digest_b64": STANDARD.encode(artifact_sha256),
                })),
            |builder, name| {
                builder
                    .try_clone()
                    .and_then(|cloned| cloned.build().ok())
                    .is_some_and(|built| built.headers().contains_key(name))
            },
            |builder, name, value| builder.header(name, value),
        );
        let resp = req.send().map_err(|_| ChainError::RpcUnavailable)?;
        if !resp.status().is_success() {
            return Err(ChainError::RpcAuth);
        }
        if let Some(len) = resp.content_length() {
            if len > MAX_KMS_SIGN_RESPONSE_BYTES as u64 {
                return Err(ChainError::RpcUnavailable);
            }
        }
        #[derive(serde::Deserialize)]
        struct SignResp {
            signature_b64: String,
        }
        let mut raw = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(resp, MAX_KMS_SIGN_RESPONSE_BYTES as u64 + 1),
            &mut raw,
        )
        .map_err(|_| ChainError::RpcUnavailable)?;
        if raw.len() > MAX_KMS_SIGN_RESPONSE_BYTES {
            return Err(ChainError::RpcUnavailable);
        }
        let body: SignResp =
            serde_json::from_slice(&raw).map_err(|_| ChainError::RpcUnavailable)?;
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

fn dev_corpus() -> Vec<StoredChunk> {
    vec![StoredChunk {
        tenant_id: "tenant-a".into(),
        id: "e1".into(),
        text: "Sydney is the capital of Australia.".into(),
    }]
}

fn select_llm() -> (Box<dyn LlmProvider>, Option<Arc<dyn Embedder>>) {
    select_llm_from_env()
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
            use arkhe_ask::providers::invariant::{async_reranker_from_env, InvariantRetriever};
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
            let search_config = PgVectorSearchConfig::from_env()?;
            let reranker = async_reranker_from_env()?;
            let store = InvariantRetriever::new(
                PgVectorStore::lazy(database_url, embedder).with_search_config(search_config),
                corpus,
                1.2,
                0.75,
                60,
                32,
            )
            .expect("valid invariant snapshot")
            .with_reranker(reranker);
            tracing::info!(
                store = "hybrid-invariants",
                hnsw_ef_search = search_config.ef_search(),
                hnsw_iterative_scan = search_config.iterative_scan().as_sql_value(),
                "configured BM25 + pgvector + RRF + calibrated/HTTP reranker retriever"
            );
            return Ok(Box::new(store));
        }
        mode => panic!("unknown ARKHE_RETRIEVER: {mode}"),
    }
    if database_url.trim().is_empty() {
        if auth_mode != "dev-header" {
            tracing::error!(
                service = "arkhe-ask",
                auth_mode = %auth_mode,
                reason = "DATABASE_URL ausente",
                "fail-closed: fallback para InMemoryStore bloqueado fora de ARKHE_AUTH_MODE=dev-header"
            );
            return Err(
                "modo de produção (ARKHE_AUTH_MODE != dev-header) exige DATABASE_URL configurado; \
                 fallback para InMemoryStore bloqueado em modo fail-closed \
                 (defina ARKHE_AUTH_MODE=dev-header apenas para desenvolvimento local)"
                    .into(),
            );
        }
        tracing::info!(store = "in-memory", "configured dev corpus store");
        return Ok(Box::new(InMemoryStore {
            chunks: dev_corpus(),
        }));
    }
    let Some(embedder) = embedder else {
        if auth_mode != "dev-header" {
            tracing::error!(
                service = "arkhe-ask",
                auth_mode = %auth_mode,
                reason = "credenciais AZURE_OPENAI_* ausentes",
                "fail-closed: fallback para InMemoryStore bloqueado sem embedder AZURE_OPENAI_* fora de ARKHE_AUTH_MODE=dev-header"
            );
            return Err(
                "modo de produção (ARKHE_AUTH_MODE != dev-header) exige credenciais AZURE_OPENAI_* \
                 para o armazenamento pgvector; fallback para InMemoryStore bloqueado em modo \
                 fail-closed (defina ARKHE_AUTH_MODE=dev-header apenas para desenvolvimento local)"
                    .into(),
            );
        }
        // No embedder means no way to index or search vectors: fail loudly
        // into the dev store rather than silently mis-answering.
        tracing::warn!(
            store = "in-memory",
            "DATABASE_URL is set but no AZURE_OPENAI_* embedder; falling back to in-memory (pgvector needs embeddings)"
        );
        return Ok(Box::new(InMemoryStore {
            chunks: dev_corpus(),
        }));
    };
    let search_config = PgVectorSearchConfig::from_env()?;
    tracing::info!(
        store = "pgvector",
        hnsw_ef_search = search_config.ef_search(),
        hnsw_iterative_scan = search_config.iterative_scan().as_sql_value(),
        "configured pgvector store"
    );
    Ok(Box::new(
        PgVectorStore::lazy(database_url, embedder).with_search_config(search_config),
    ))
}

#[tokio::main]
async fn main() {
    reject_raw_rekor_key_env().unwrap_or_else(|e| panic!("{e}"));
    let telemetry = arkhe_ask::telemetry::init()
        .await
        .expect("telemetry initialization");
    let listen = std::env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:3000".into());

    let auth_mode = std::env::var("ARKHE_AUTH_MODE").unwrap_or_else(|_| "keycloak".into());
    let (llm, embedder) = select_llm();
    let store = select_store(&auth_mode, embedder).unwrap_or_else(|e| {
        tracing::error!(
            service = "arkhe-ask",
            auth_mode = %auth_mode,
            error = %e,
            "fail-closed: inicialização abortada por configuração inválida de armazenamento"
        );
        panic!("configuração de armazenamento arkhe-ask (fail-closed): {e}");
    });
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
    let quarantine_purge_config =
        arkhe_ask::events::QuarantinePurgeConfig::from_env().unwrap_or_else(|e| {
            tracing::error!(
                service = "arkhe-ask",
                worker = "kafka_quarantine_purger",
                error = %e,
                "fail-closed: inicialização abortada por configuração inválida de expurgo da quarentena Kafka"
            );
            panic!("configuração do worker kafka_quarantine_purger (fail-closed): {e}");
        });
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
            run_batch_sealer_worker, run_ots_upgrader_worker, BatchSealer, BatchSealerConfig,
            HttpOtsCalendarClient, OtsCalendarClient,
        };
        use arkhe_ask::events::{
            run_outbox_worker, run_quarantine_purge_loop, DbPoolConfig, PgKafkaOutboxDriver,
            PgProofJournal,
        };
        use arkhe_supervisor::BackoffPolicy;
        use std::sync::atomic::AtomicBool;

        let http_pool_cfg = DbPoolConfig::http_from_env();
        let http_pool = http_pool_cfg
            .connect(&database_url)
            .await
            .expect("HTTP proof journal database connection");
        let worker_pool_cfg = DbPoolConfig::worker_from_env();
        let worker_pool = worker_pool_cfg
            .connect(&database_url)
            .await
            .expect("background worker proof journal database connection");

        let readiness_pool = http_pool.clone();
        let http_journal = PgProofJournal::connect_with_custody(http_pool, legacy_custody.clone())
            .await
            .expect("outbox migrations and anchor replay verification");
        let worker_journal = Arc::new(http_journal.with_pool(worker_pool));
        if auth_mode != "dev-header" {
            http_journal
                .rls_pool()
                .reject_privileged_role()
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            worker_journal
                .rls_pool()
                .reject_privileged_role()
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        }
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
                let mut http_submitter = HttpRekorSubmitter::new(rekor_url, origin)
                    .expect("falha ao inicializar cliente HTTP Rekor (URL inválida)");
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
                        HttpOtsCalendarClient::new_with_policy(
                            sealer_cfg.ots_calendars.clone(),
                            arkhe_ask::allow_loopback_upstreams_from_env(),
                        )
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
            )
            .with_ots_concurrency(sealer_cfg.ots_concurrency)
            .with_ots_upgrade_timeout(sealer_cfg.ots_upgrade_timeout);
            if let Some(rekor) = rekor_submitter {
                sealer = sealer.with_rekor_submitter(rekor);
            }
            let sealer = Arc::new(sealer);
            let ots_upgrader = Arc::new(sealer.ots_upgrader());
            let ots_upgrade_interval = sealer_cfg.ots_upgrade_interval;
            supervisor.spawn("custody_batch_sealer", move |shutdown| async move {
                run_batch_sealer_worker(sealer, sealer_cfg, BackoffPolicy::default(), shutdown)
                    .await;
            });
            supervisor.spawn("custody_ots_upgrader", move |shutdown| async move {
                run_ots_upgrader_worker(
                    ots_upgrader,
                    ots_upgrade_interval,
                    BackoffPolicy::default(),
                    shutdown,
                )
                .await;
            });
            tracing::info!(
                service = "arkhe-ask",
                custody_sealing = "async-batch-sealer",
                ots_upgrading = "async-ots-upgrader",
                "background custody batch sealer and OTS upgrader enabled on worker pool"
            );
        }

        let purger_journal = Arc::clone(&worker_journal);
        supervisor.spawn("kafka_quarantine_purger", move |shutdown| async move {
            run_quarantine_purge_loop(purger_journal, quarantine_purge_config, shutdown).await;
        });
        tracing::info!(
            service = "arkhe-ask",
            worker = "kafka_quarantine_purger",
            purge_interval_secs = quarantine_purge_config.interval().as_secs(),
            "worker periódico de expurgo da quarentena Kafka habilitado no pool de workers"
        );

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
                .with_readiness_flag(Arc::clone(&flag))
                .with_lag_sample_interval(worker_config.lag_sample_interval);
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

        std::env::set_var("ARKHE_CUSTODY_URL", "https://custody.arkhe.example");
        std::env::set_var("ARKHE_CUSTODY_TOKEN", "prod-bearer-token");
        let prod_ok = load_custody_client("keycloak")
            .expect("production mode succeeds when ARKHE_CUSTODY_URL and TOKEN are set");
        assert!(prod_ok.is_some());
        std::env::remove_var("ARKHE_CUSTODY_URL");
        std::env::remove_var("ARKHE_CUSTODY_TOKEN");
    }

    #[test]
    fn select_store_rejects_in_memory_under_keycloak() {
        let _guard = ENV_LOCK.lock().unwrap();
        let prev_db = std::env::var("DATABASE_URL").ok();
        let prev_retriever = std::env::var("ARKHE_RETRIEVER").ok();

        std::env::remove_var("DATABASE_URL");
        std::env::remove_var("ARKHE_RETRIEVER");

        let err_missing_db = select_store("keycloak", None)
            .err()
            .expect("keycloak mode must reject in-memory fallback when DATABASE_URL is absent");
        assert!(
            err_missing_db.contains("DATABASE_URL"),
            "erro esperado mencionando DATABASE_URL, obtido: {err_missing_db}"
        );

        std::env::set_var(
            "DATABASE_URL",
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe",
        );
        let err_missing_embedder = select_store("keycloak", None)
            .err()
            .expect("keycloak mode must reject in-memory fallback when embedder is None");
        assert!(
            err_missing_embedder.contains("AZURE_OPENAI"),
            "erro esperado mencionando AZURE_OPENAI, obtido: {err_missing_embedder}"
        );

        std::env::remove_var("DATABASE_URL");
        assert!(
            select_store("dev-header", None).is_ok(),
            "dev-header mode must still allow local in-memory dev corpus"
        );

        match prev_db {
            Some(v) => std::env::set_var("DATABASE_URL", v),
            None => std::env::remove_var("DATABASE_URL"),
        }
        match prev_retriever {
            Some(v) => std::env::set_var("ARKHE_RETRIEVER", v),
            None => std::env::remove_var("ARKHE_RETRIEVER"),
        }
    }

    #[test]
    fn in_memory_store_unreachable_under_keycloak_startup() {
        let _guard = ENV_LOCK.lock().unwrap();
        let prev_db = std::env::var("DATABASE_URL").ok();
        let prev_retriever = std::env::var("ARKHE_RETRIEVER").ok();
        std::env::remove_var("ARKHE_RETRIEVER");

        for db_value in [
            None,
            Some(""),
            Some("   "),
            Some("postgres://arkhe:arkhe@127.0.0.1:5432/arkhe"),
        ] {
            match db_value {
                Some(v) => std::env::set_var("DATABASE_URL", v),
                None => std::env::remove_var("DATABASE_URL"),
            }
            let err = select_store("keycloak", None)
                .err()
                .expect("InMemoryStore must be unreachable when auth_mode == \"keycloak\"");
            assert!(
                err.contains("fail-closed") && err.contains("InMemoryStore"),
                "mensagem pt-BR fail-closed esperada, obtido: {err}"
            );
        }

        match prev_db {
            Some(v) => std::env::set_var("DATABASE_URL", v),
            None => std::env::remove_var("DATABASE_URL"),
        }
        match prev_retriever {
            Some(v) => std::env::set_var("ARKHE_RETRIEVER", v),
            None => std::env::remove_var("ARKHE_RETRIEVER"),
        }
    }

    #[test]
    fn quarantine_purge_config_from_env_fails_closed_on_non_positive_interval() {
        let _guard = ENV_LOCK.lock().unwrap();
        let prev = std::env::var(arkhe_ask::events::ENV_QUARANTINE_PURGE_INTERVAL_SECS).ok();

        std::env::remove_var(arkhe_ask::events::ENV_QUARANTINE_PURGE_INTERVAL_SECS);
        let default_cfg = arkhe_ask::events::QuarantinePurgeConfig::from_env()
            .expect("variável ausente deve adotar intervalo padrão de 300s");
        assert_eq!(default_cfg.interval(), Duration::from_secs(300));

        for bad in ["0", "-10", "invalido"] {
            std::env::set_var(arkhe_ask::events::ENV_QUARANTINE_PURGE_INTERVAL_SECS, bad);
            let err = arkhe_ask::events::QuarantinePurgeConfig::from_env()
                .expect_err("valor não positivo ou inválido deve falhar fechado");
            assert!(
                err.contains("FAIL_CLOSED:"),
                "erro esperado com FAIL_CLOSED:, obtido: {err}"
            );
        }

        match prev {
            Some(v) => std::env::set_var(arkhe_ask::events::ENV_QUARANTINE_PURGE_INTERVAL_SECS, v),
            None => std::env::remove_var(arkhe_ask::events::ENV_QUARANTINE_PURGE_INTERVAL_SECS),
        }
    }

    #[test]
    fn http_rekor_kms_signer_propagates_w3c_trace_headers() {
        use opentelemetry::{global, trace::TracerProvider as _};
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
        use std::collections::HashMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use tracing_subscriber::layer::SubscriberExt;

        let _guard = ENV_LOCK.lock().unwrap();
        let prev_loopback = std::env::var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS").ok();
        std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", "1");

        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter)
            .build();
        let subscriber = tracing_subscriber::registry().with(
            tracing_opentelemetry::layer().with_tracer(provider.tracer("ask-rekor-kms-test")),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"signature_b64":"U0lH"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            raw_req
        });

        let expected_trace_id = "fedcba9876543210fedcba9876543210";
        let expected_tracestate = "arkhe=ask-rekor-kms";
        let signer = HttpRekorKmsSigner {
            endpoint: format!("http://{addr}/v1/sign"),
            bearer_token: "rekor-kms-token".into(),
            key_id: "rekor-key-1".into(),
            public_key_pem_b64: "UEVN".into(),
        };

        let sign_res = tracing::subscriber::with_default(subscriber, || {
            let mut incoming = HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
            let span = tracing::info_span!("arkhe_ask.rekor.kms.sign");
            arkhe_telemetry::restore_parent(&span, &incoming);
            let _entered = span.enter();

            signer.sign_hashedrekord_digest(&[0x55; 32])
        });

        match prev_loopback {
            Some(v) => std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", v),
            None => std::env::remove_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS"),
        }

        let (sig, pub_pem) = sign_res.expect("HttpRekorKmsSigner deve assinar com sucesso");
        assert_eq!(sig, "U0lH");
        assert_eq!(pub_pem, "UEVN");

        let raw_request = server.join().unwrap().to_ascii_lowercase();
        assert!(
            raw_request.contains(&format!("traceparent: 00-{expected_trace_id}-")),
            "HttpRekorKmsSigner deve propagar traceparent W3C, obtido:\n{raw_request}"
        );
        assert!(
            raw_request.contains(&format!("tracestate: {expected_tracestate}")),
            "HttpRekorKmsSigner deve propagar tracestate W3C, obtido:\n{raw_request}"
        );

        provider.shutdown().unwrap();
    }

    #[test]
    fn rekor_kms_signer_rejects_oversized_response_fail_closed() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let _guard = ENV_LOCK.lock().unwrap();
        let prev_loopback = std::env::var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS").ok();
        std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", "1");

        let valid_json = r#"{"signature_b64":"U0lH"}"#;
        let oversized_body = format!(
            "{}{valid_json}",
            " ".repeat(MAX_KMS_SIGN_RESPONSE_BYTES + 1)
        );

        for (label, use_content_length) in [("content-length", true), ("stream-close", false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let payload = oversized_body.clone().into_bytes();

            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                if use_content_length {
                    let resp_head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    if stream.write_all(resp_head.as_bytes()).is_ok() {
                        let _ = stream.write_all(&payload);
                    }
                } else {
                    let resp_head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                    if stream.write_all(resp_head.as_bytes()).is_ok() {
                        let _ = stream.write_all(&payload);
                    }
                }
            });

            let signer = HttpRekorKmsSigner {
                endpoint: format!("http://{addr}/v1/sign"),
                bearer_token: "rekor-kms-token".into(),
                key_id: "rekor-key-1".into(),
                public_key_pem_b64: "UEVN".into(),
            };

            let err = signer.sign_hashedrekord_digest(&[0x55; 32]).expect_err(
                "HttpRekorKmsSigner deve rejeitar resposta acima de MAX_KMS_SIGN_RESPONSE_BYTES",
            );
            assert!(
                matches!(err, ChainError::RpcUnavailable),
                "HttpRekorKmsSigner ({label}) deve retornar ChainError::RpcUnavailable, obtido: {err:?}"
            );

            let _ = server.join();
        }

        match prev_loopback {
            Some(v) => std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", v),
            None => std::env::remove_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS"),
        }
    }
}
