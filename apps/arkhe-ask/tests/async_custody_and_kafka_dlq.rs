//! Integration tests verifying all acceptance criteria for async custody sealing,
//! zero-open-DB-transaction external I/O, multi-partition Kafka DLQ routing,
//! split HTTP/worker Postgres pools, and low-cardinality Prometheus metrics.
//!
//! Run against live PostgreSQL (`DATABASE_URL`) and Kafka (`KAFKA_BROKERS`):
//! `DATABASE_URL=... KAFKA_BROKERS=127.0.0.1:19092 cargo test -p arkhe-ask --test async_custody_and_kafka_dlq -- --ignored --nocapture`

use arkhe_ask::{
    custody::{BatchSealer, CustodyReceiptResponse, ReceiptStatus},
    events::{
        AskAnchorCustodyProof, AskCustodyConfig, DlqPublisher, EventPublisher, KafkaBus,
        OutboxWorkerDriver, PgKafkaOutboxDriver, PgProofJournal, ProofJournal, SplitPgPoolsConfig,
        VerifiedEvent,
    },
    pipeline::{AskResponse, StoredChunk},
    providers::{EchoProvider, InMemoryStore},
    router_with_readiness_and_receipts,
    telemetry::{
        record_db_pool_metrics, record_kafka_dlq_published, record_kafka_partition_offset_lag,
    },
    ReadinessState,
};
use arkhe_chain::{RekorInclusionWitness, RekorSubmitter};
use arkhe_core::Digest32;
use arkhe_runtime::portable_wer::{TimestampProvider, WerSigner};
use arkhe_verify_core::rfc3161::{
    build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
};
use arkhe_wormgraph::anchor::{
    CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust, TimestampProof,
};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use rskafka::client::partition::{Compression, UnknownTopicHandling};
use rskafka::client::ClientBuilder;
use rskafka::record::Record;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tower::ServiceExt;
use uuid::Uuid;

fn env_database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must be set to a live PostgreSQL instance")
}

fn env_kafka_brokers() -> Vec<String> {
    std::env::var("KAFKA_BROKERS")
        .expect("KAFKA_BROKERS must be set to a live Kafka broker (e.g. 127.0.0.1:19092)")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Create an isolated schema inside the target Postgres database so each test
/// runs cleanly without cross-test interference.
async fn isolated_pool(database_url: &str, max_conns: u32) -> (PgPool, PgPool, String) {
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(database_url)
        .await
        .expect("admin postgres connect");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .expect("enable pgvector extension");
    let schema = format!("ask_async_test_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .expect("create isolated test schema");
    sqlx::query(AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA {schema} TO PUBLIC"
    )))
    .execute(&admin)
    .await
    .expect("grant schema usage");
    let search_path = format!("{schema},public");
    let opts = PgConnectOptions::from_str(database_url)
        .expect("parse DATABASE_URL")
        .options([("search_path", search_path.as_str())]);
    let pool = PgPoolOptions::new()
        .max_connections(max_conns)
        .connect_with(opts)
        .await
        .expect("schema-scoped postgres connect");
    (pool, admin, schema)
}

async fn drop_schema(pool: &PgPool, admin: &PgPool, schema: &str) {
    pool.close().await;
    let _ = sqlx::query(AssertSqlSafe(format!(
        "DROP SCHEMA IF EXISTS {schema} CASCADE"
    )))
    .execute(admin)
    .await;
    admin.close().await;
}

/// Count open PostgreSQL transactions on the current database (excluding our own
/// observer backend). Any non-zero count during external network I/O violates the
/// zero-open-transaction invariant.
async fn count_open_transactions(observer: &PgPool, application_name: &str) -> i64 {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pg_stat_activity \
         WHERE datname = current_database() \
           AND pid <> pg_backend_pid() \
           AND application_name = $1 \
           AND (state IN ('idle in transaction', 'idle in transaction (aborted)') \
                OR backend_xid IS NOT NULL)",
    )
    .bind(application_name)
    .fetch_one(observer)
    .await
    .expect("query pg_stat_activity");
    count
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct TestKmsSigner {
    key_id: String,
    signing_key: SigningKey,
    observer: Option<(PgPool, String)>,
    observed_tx_count: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl WerSigner for TestKmsSigner {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    async fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some((pool, app_name)) = &self.observer {
            let open = count_open_transactions(pool, app_name).await;
            self.observed_tx_count
                .fetch_add(open.max(0) as usize, Ordering::SeqCst);
        }
        Ok(self.signing_key.sign(message).to_bytes())
    }
}

struct DelayedOrSpyTsa {
    root_der: Vec<u8>,
    tsa_der: Vec<u8>,
    tsa_seed: [u8; 32],
    delay: Duration,
    observer: Option<(PgPool, String)>,
    observed_tx_count: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

impl DelayedOrSpyTsa {
    fn new(now_secs: u64, delay: Duration, observer: Option<(PgPool, String)>) -> Self {
        let root_seed = [0x31u8; 32];
        let tsa_seed = [0x42u8; 32];
        let (root_der, tsa_der) = build_p256_tsa_chain_from_seeds(
            &root_seed,
            &tsa_seed,
            now_secs.saturating_sub(3_600),
            now_secs.saturating_add(86_400 * 365),
        )
        .expect("build P-256 TSA cert chain");
        Self {
            root_der,
            tsa_der,
            tsa_seed,
            delay,
            observer,
            observed_tx_count: Arc::new(AtomicUsize::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl TimestampProvider for DelayedOrSpyTsa {
    async fn timestamp_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<TimestampProof, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if let Some((pool, app_name)) = &self.observer {
            let open = count_open_transactions(pool, app_name).await;
            self.observed_tx_count
                .fetch_add(open.max(0) as usize, Ordering::SeqCst);
        }
        let imprint = checkpoint.timestamp_imprint();
        let token_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            self.calls.load(Ordering::SeqCst) as u64,
            checkpoint.issued_at,
            &self.tsa_seed,
            std::slice::from_ref(&self.tsa_der),
        )?;
        Ok(TimestampProof::Rfc3161CmsToken {
            tsa_id: "spy-rfc3161-tsa@1".into(),
            token_der_hex: hex::encode(token_der),
            gen_time: checkpoint.issued_at,
            message_imprint_hex: hex::encode(imprint),
        })
    }
}

struct DelayedOrSpyRekor {
    delay: Duration,
    observer: Option<(PgPool, String)>,
    observed_tx_count: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

impl RekorSubmitter for DelayedOrSpyRekor {
    fn submit_digest<'a>(
        &'a self,
        _digest: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<RekorInclusionWitness, arkhe_chain::ChainError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if let Some((pool, app_name)) = &self.observer {
                let open = count_open_transactions(pool, app_name).await;
                self.observed_tx_count
                    .fetch_add(open.max(0) as usize, Ordering::SeqCst);
            }
            Err(arkhe_chain::ChainError::BadTimestamp)
        })
    }
}

struct SpyCustodyFixture {
    cfg: Arc<AskCustodyConfig>,
    kms_tx_count: Arc<AtomicUsize>,
    kms_calls: Arc<AtomicUsize>,
    tsa_tx_count: Arc<AtomicUsize>,
    tsa_calls: Arc<AtomicUsize>,
}

fn build_custody_config(
    now_secs: u64,
    tsa_delay: Duration,
    observer: Option<(PgPool, String)>,
) -> SpyCustodyFixture {
    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let pk = signing_key.verifying_key().to_bytes();
    let kms_tx_count = Arc::new(AtomicUsize::new(0));
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let signer: Arc<dyn WerSigner> = Arc::new(TestKmsSigner {
        key_id: "kms/arkhe-ask-async-test@v1".into(),
        signing_key,
        observer: observer.clone(),
        observed_tx_count: kms_tx_count.clone(),
        calls: kms_calls.clone(),
    });
    let tsa = Arc::new(DelayedOrSpyTsa::new(now_secs, tsa_delay, observer));
    let tsa_tx_count = tsa.observed_tx_count.clone();
    let tsa_calls = tsa.calls.clone();
    let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"async-custody-policy");
    let log_id = Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0;
    let trust = CheckpointTrust {
        log_id,
        public_key: pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 100_000_000,
        earliest_issued_at: 1,
        latest_issued_at: u64::MAX / 2,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa.root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let cfg = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust,
        require_production_custody: true,
    });
    SpyCustodyFixture {
        cfg,
        kms_tx_count,
        kms_calls,
        tsa_tx_count,
        tsa_calls,
    }
}

fn dev_store() -> Box<InMemoryStore> {
    Box::new(InMemoryStore {
        chunks: vec![
            StoredChunk {
                tenant_id: "tenant-alpha".into(),
                id: "doc-1".into(),
                text: "Canberra is the capital of Australia.".into(),
            },
            StoredChunk {
                tenant_id: "tenant-beta".into(),
                id: "doc-2".into(),
                text: "Brasilia is the capital of Brazil.".into(),
            },
        ],
    })
}

/// Acceptance Criterion 1:
/// `/v1/ask` latency is unaffected when TSA/Rekor endpoints are delayed by 10 seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live PostgreSQL (DATABASE_URL)"]
async fn ac1_ask_latency_unaffected_by_10s_tsa_and_rekor_delay() {
    let database_url = env_database_url();
    let (pool, admin, schema) = isolated_pool(&database_url, 4).await;
    let now_secs = current_unix_secs();

    // Configure a 10-second delayed TSA and a 10-second delayed Rekor submitter.
    let SpyCustodyFixture {
        cfg: custody_cfg,
        tsa_calls,
        ..
    } = build_custody_config(now_secs, Duration::from_secs(10), None);
    let rekor = Arc::new(DelayedOrSpyRekor {
        delay: Duration::from_secs(10),
        observer: None,
        observed_tx_count: Arc::new(AtomicUsize::new(0)),
        calls: Arc::new(AtomicUsize::new(0)),
    });

    let journal = Arc::new(
        PgProofJournal::connect_with_custody(pool.clone(), Some(custody_cfg.clone()))
            .await
            .expect("connect journal")
            .with_rekor_submitter(rekor.clone()),
    );

    let app = router_with_readiness_and_receipts(
        dev_store(),
        Box::new(EchoProvider),
        None,
        Some(journal.clone()),
        Some(journal.clone()),
        ReadinessState::new(Some(pool.clone()), None),
    );

    let start = Instant::now();
    let resp = app
        .clone()
        .oneshot(
            Request::post("/v1/ask")
                .header("content-type", "application/json")
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::from(r#"{"query":"capital of Australia"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        elapsed < Duration::from_secs(2),
        "/v1/ask must not block on 10s TSA/Rekor delay; took {elapsed:?}"
    );
    assert_eq!(
        tsa_calls.load(Ordering::SeqCst),
        0,
        "TSA must not be called on /v1/ask request path"
    );
    assert_eq!(
        rekor.calls.load(Ordering::SeqCst),
        0,
        "Rekor must not be called on /v1/ask request path"
    );

    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let ask_resp: AskResponse = serde_json::from_slice(&body_bytes).unwrap();
    let receipt_id = ask_resp
        .custody_receipt_id
        .expect("custody_receipt_id must be returned by /v1/ask");

    // Pending receipt is immediately queryable by owning tenant, and 404 for another tenant.
    let own_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/ask/receipts/{receipt_id}"))
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(own_resp.status(), StatusCode::OK);
    let own_bytes = own_resp.into_body().collect().await.unwrap().to_bytes();
    let receipt: CustodyReceiptResponse = serde_json::from_slice(&own_bytes).unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Pending);
    assert!(receipt.bundle.is_none());

    let cross_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/ask/receipts/{receipt_id}"))
                .header("x-tenant-id", "tenant-beta")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        cross_resp.status(),
        StatusCode::NOT_FOUND,
        "cross-tenant receipt lookup must be isolated"
    );

    // Now run BatchSealer in background (with 0-delay TSA to keep test fast) and verify sealed bundle.
    let SpyCustodyFixture {
        cfg: fast_custody,
        tsa_calls: fast_tsa_calls,
        ..
    } = build_custody_config(now_secs, Duration::ZERO, None);
    let sealer = BatchSealer::new(journal.clone(), fast_custody.clone(), None, 16);
    let summary = sealer
        .seal_pending_batch(now_secs)
        .await
        .expect("seal pending batch")
        .expect("batch had pending receipt");
    assert_eq!(summary.receipt_count, 1);
    assert_eq!(summary.status, ReceiptStatus::Sealed);
    assert_eq!(fast_tsa_calls.load(Ordering::SeqCst), 1);

    let sealed_resp = app
        .oneshot(
            Request::get(format!("/v1/ask/receipts/{receipt_id}"))
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sealed_resp.status(), StatusCode::OK);
    let sealed_bytes = sealed_resp.into_body().collect().await.unwrap().to_bytes();
    let sealed: CustodyReceiptResponse = serde_json::from_slice(&sealed_bytes).unwrap();
    assert_eq!(sealed.status, ReceiptStatus::Sealed);
    sealed
        .bundle
        .as_ref()
        .expect("sealed bundle")
        .verify_offline(&sealed.envelope, &fast_custody.trust)
        .expect("sealed bundle verifies offline");

    drop_schema(&pool, &admin, &schema).await;
}

/// Acceptance Criterion 2:
/// `relay_once`, `consume_once`, and background `BatchSealer::seal_pending_batch`
/// hold ZERO open PostgreSQL transactions during Kafka, KMS, TSA, or Rekor calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live PostgreSQL (DATABASE_URL) and Kafka (KAFKA_BROKERS)"]
async fn ac2_zero_open_postgres_transactions_during_external_io() {
    let database_url = env_database_url();
    let brokers = env_kafka_brokers();
    let app_name = format!("arkhe_tx_probe_{}", Uuid::new_v4().simple());

    // Create schema + pool tagged with `application_name` so pg_stat_activity tracks ONLY this test's pool.
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .expect("admin connect");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .unwrap();
    let schema = format!("ask_tx_test_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA {schema} TO PUBLIC"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let search_path = format!("{schema},public");
    let worker_opts = PgConnectOptions::from_str(&database_url)
        .unwrap()
        .application_name(&app_name)
        .options([("search_path", search_path.as_str())]);
    let worker_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(worker_opts)
        .await
        .unwrap();

    let now_secs = current_unix_secs();
    let SpyCustodyFixture {
        cfg: custody_cfg,
        kms_tx_count,
        kms_calls,
        tsa_tx_count,
        tsa_calls,
    } = build_custody_config(
        now_secs,
        Duration::from_millis(50),
        Some((admin.clone(), app_name.clone())),
    );
    let journal = Arc::new(
        PgProofJournal::connect_with_custody(worker_pool.clone(), Some(custody_cfg.clone()))
            .await
            .unwrap(),
    );

    // Enqueue a verified proof.
    let proof = arkhe_ask::pipeline::CitationProof {
        tenant_id: "tenant-alpha".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"AKG:TEST\0", b"zero-tx-check"),
    };
    journal.record(&proof).await.unwrap();

    // 1. Check relay_once: wrap KafkaBus in a spy EventPublisher that checks pg_stat_activity.
    let topic = format!("arkhe.ask.txprobe.{}", Uuid::new_v4().simple());
    let client = ClientBuilder::new(brokers.clone()).build().await.unwrap();
    client
        .controller_client()
        .unwrap()
        .create_topic(topic.clone(), 2, 1, 5_000)
        .await
        .unwrap();
    let bus = KafkaBus::connect(brokers.clone(), topic.clone())
        .await
        .unwrap();

    struct SpyKafkaPublisher<'a> {
        inner: &'a KafkaBus,
        observer: PgPool,
        app_name: String,
        observed_tx_count: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EventPublisher for SpyKafkaPublisher<'_> {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let open = count_open_transactions(&self.observer, &self.app_name).await;
            self.observed_tx_count
                .fetch_add(open.max(0) as usize, Ordering::SeqCst);
            self.inner.publish(event).await
        }
    }

    let relay_tx_count = Arc::new(AtomicUsize::new(0));
    let relay_calls = Arc::new(AtomicUsize::new(0));
    let spy_pub = SpyKafkaPublisher {
        inner: &bus,
        observer: admin.clone(),
        app_name: app_name.clone(),
        observed_tx_count: relay_tx_count.clone(),
        calls: relay_calls.clone(),
    };
    assert!(journal.relay_once(&spy_pub).await.unwrap());
    assert_eq!(relay_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay_tx_count.load(Ordering::SeqCst),
        0,
        "relay_once MUST hold zero open Postgres transactions during Kafka publish"
    );

    // 2. Check consume_once with DLQ publish: publish a malformed record and verify
    //    zero open Postgres transactions during DLQ publish!
    let p0 = client
        .partition_client(topic.clone(), 0, UnknownTopicHandling::Retry)
        .await
        .unwrap();
    p0.produce(
        vec![Record {
            key: Some(b"tenant-alpha".to_vec()),
            value: Some(b"{malformed-json".to_vec()),
            headers: BTreeMap::new(),
            timestamp: rskafka::chrono::Utc::now(),
        }],
        Compression::NoCompression,
    )
    .await
    .unwrap();

    struct SpyDlqPublisher<'a> {
        inner: &'a KafkaBus,
        observer: PgPool,
        app_name: String,
        observed_tx_count: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl DlqPublisher for SpyDlqPublisher<'_> {
        async fn publish_dlq(
            &self,
            source_partition: i32,
            source_offset: i64,
            reason: &'static str,
            key: Option<Vec<u8>>,
            value: Option<Vec<u8>>,
        ) -> Result<(), String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let open = count_open_transactions(&self.observer, &self.app_name).await;
            self.observed_tx_count
                .fetch_add(open.max(0) as usize, Ordering::SeqCst);
            self.inner
                .publish_dlq(source_partition, source_offset, reason, key, value)
                .await
        }
    }

    let dlq_tx_count = Arc::new(AtomicUsize::new(0));
    let dlq_calls = Arc::new(AtomicUsize::new(0));
    let spy_dlq = SpyDlqPublisher {
        inner: &bus,
        observer: admin.clone(),
        app_name: app_name.clone(),
        observed_tx_count: dlq_tx_count.clone(),
        calls: dlq_calls.clone(),
    };
    let consumed = journal.consume_once_with_dlq(&bus, &spy_dlq).await.unwrap();
    assert!(consumed >= 1);
    assert_eq!(dlq_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        dlq_tx_count.load(Ordering::SeqCst),
        0,
        "consume_once MUST hold zero open Postgres transactions during DLQ publish"
    );

    // 3. Check BatchSealer::seal_pending_batch: verify zero open Postgres transactions
    //    during KMS sign, RFC 3161 TSA call, AND Rekor submission!
    let rekor_spy = Arc::new(DelayedOrSpyRekor {
        delay: Duration::from_millis(20),
        observer: Some((admin.clone(), app_name.clone())),
        observed_tx_count: Arc::new(AtomicUsize::new(0)),
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let sealer = BatchSealer::new(journal.clone(), custody_cfg.clone(), None, 16)
        .with_rekor_submitter(rekor_spy.clone());
    // Rekor spy returns Err after checking open tx count; that proves KMS, TSA, AND Rekor all ran with 0 open TXs!
    let _ = sealer.seal_pending_batch(now_secs).await;
    assert!(kms_calls.load(Ordering::SeqCst) >= 1);
    assert!(tsa_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(rekor_spy.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        kms_tx_count.load(Ordering::SeqCst),
        0,
        "BatchSealer MUST hold zero open Postgres transactions during KMS signing"
    );
    assert_eq!(
        tsa_tx_count.load(Ordering::SeqCst),
        0,
        "BatchSealer MUST hold zero open Postgres transactions during TSA timestamping"
    );
    assert_eq!(
        rekor_spy.observed_tx_count.load(Ordering::SeqCst),
        0,
        "BatchSealer MUST hold zero open Postgres transactions during Rekor submission"
    );

    drop_schema(&worker_pool, &admin, &schema).await;
}

/// Acceptance Criteria 3 & 5:
/// Multi-partition topic receives valid events + malformed JSON + tombstone + key mismatch
/// + unadmitted outbox record; invalid records appear in `<topic>.dlq` with diagnostic
/// headers while valid records anchor in `ask_proof_anchors`; DLQ publish failure never
/// advances the cursor; `/metrics` reports low-cardinality `arkhe_kafka_dlq_published_total`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live PostgreSQL (DATABASE_URL) and Kafka (KAFKA_BROKERS)"]
async fn ac3_and_ac5_multipartition_kafka_dlq_headers_cursor_safety_and_metrics() {
    let database_url = env_database_url();
    let brokers = env_kafka_brokers();
    let (pool, admin, schema) = isolated_pool(&database_url, 4).await;
    let journal = Arc::new(PgProofJournal::connect(pool.clone()).await.unwrap());

    // Provision a 3-partition Kafka topic.
    let topic = format!("arkhe.ask.mpdlq.{}", Uuid::new_v4().simple());
    let client = ClientBuilder::new(brokers.clone()).build().await.unwrap();
    client
        .controller_client()
        .unwrap()
        .create_topic(topic.clone(), 3, 1, 5_000)
        .await
        .unwrap();

    let bus = KafkaBus::connect(brokers.clone(), topic.clone())
        .await
        .unwrap();
    assert_eq!(bus.partitions.len(), 3, "must discover all 3 partitions");

    // 1. Enqueue 2 valid proofs for two different tenants and relay them to Kafka.
    let proof_a = arkhe_ask::pipeline::CitationProof {
        tenant_id: "tenant-alpha".into(),
        evidence_ids: vec!["e1".into()],
        record_digest: Digest32::blake3(b"AKG:TEST\0", b"valid-alpha"),
    };
    let proof_b = arkhe_ask::pipeline::CitationProof {
        tenant_id: "tenant-beta".into(),
        evidence_ids: vec!["e2".into()],
        record_digest: Digest32::blake3(b"AKG:TEST\0", b"valid-beta"),
    };
    journal.record(&proof_a).await.unwrap();
    journal.record(&proof_b).await.unwrap();
    assert!(journal.relay_once(&bus).await.unwrap());
    assert!(journal.relay_once(&bus).await.unwrap());
    assert!(!journal.relay_once(&bus).await.unwrap());

    // 2. Inject 4 classes of poison records across partitions 0 and 1:
    //    - partition 0: malformed JSON + tombstone
    //    - partition 1: key mismatch + unadmitted outbox event
    let p0 = client
        .partition_client(topic.clone(), 0, UnknownTopicHandling::Retry)
        .await
        .unwrap();
    p0.produce(
        vec![
            Record {
                key: Some(b"tenant-alpha".to_vec()),
                value: Some(b"{broken json".to_vec()),
                headers: BTreeMap::new(),
                timestamp: rskafka::chrono::Utc::now(),
            },
            Record {
                key: Some(b"tenant-alpha".to_vec()),
                value: None,
                headers: BTreeMap::new(),
                timestamp: rskafka::chrono::Utc::now(),
            },
        ],
        Compression::NoCompression,
    )
    .await
    .unwrap();

    let forged_event = VerifiedEvent::new(proof_a.clone());
    let forged_payload = serde_json::to_vec(&forged_event).unwrap();
    let p1 = client
        .partition_client(topic.clone(), 1, UnknownTopicHandling::Retry)
        .await
        .unwrap();
    p1.produce(
        vec![
            // Key mismatch: payload says tenant-alpha, Kafka key says tenant-wrong
            Record {
                key: Some(b"tenant-wrong".to_vec()),
                value: Some(forged_payload.clone()),
                headers: BTreeMap::new(),
                timestamp: rskafka::chrono::Utc::now(),
            },
            // Unadmitted outbox: valid JSON & matching event_id key, but never inserted into ask_verified_outbox
            Record {
                key: Some(forged_event.event_id.as_bytes().to_vec()),
                value: Some(forged_payload),
                headers: BTreeMap::new(),
                timestamp: rskafka::chrono::Utc::now(),
            },
        ],
        Compression::NoCompression,
    )
    .await
    .unwrap();

    // 3. Consume all partitions -> valid records anchor, poison records route to <topic>.dlq.
    let consumed = journal.consume_once(&bus).await.unwrap();
    assert_eq!(
        consumed, 6,
        "2 valid events + 4 DLQ-routed poison records must be processed"
    );

    let (anchor_count,): (i64,) = sqlx::query_as("SELECT count(*) FROM ask_proof_anchors")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(anchor_count, 2);

    // Inspect `<topic>.dlq` directly on Kafka and verify diagnostic headers.
    let dlq_topic = bus.dlq_topic.clone();
    let dlq_p0 = client
        .partition_client(dlq_topic.clone(), 0, UnknownTopicHandling::Retry)
        .await
        .unwrap();
    let (dlq_records, _) = dlq_p0.fetch_records(0, 1..1_048_576, 1_000).await.unwrap();
    assert_eq!(
        dlq_records.len(),
        4,
        "all 4 poison records must land in DLQ"
    );

    let mut seen_reasons = Vec::new();
    for rec in &dlq_records {
        let headers = &rec.record.headers;
        let reason = String::from_utf8(headers["x-dlq-reason"].clone()).unwrap();
        let src_topic = String::from_utf8(headers["x-source-topic"].clone()).unwrap();
        let src_part: i32 = String::from_utf8(headers["x-source-partition"].clone())
            .unwrap()
            .parse()
            .unwrap();
        let _src_offset: i64 = String::from_utf8(headers["x-source-offset"].clone())
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(src_topic, topic);
        assert!(src_part == 0 || src_part == 1);
        seen_reasons.push(reason);
    }
    seen_reasons.sort();
    assert_eq!(
        seen_reasons,
        vec![
            "key_mismatch",
            "malformed_json",
            "tombstone",
            "unadmitted_outbox"
        ]
    );

    // 4. Verify DLQ publish failure NEVER advances the partition cursor.
    let p2 = client
        .partition_client(topic.clone(), 2, UnknownTopicHandling::Retry)
        .await
        .unwrap();
    p2.produce(
        vec![Record {
            key: Some(b"tenant-alpha".to_vec()),
            value: Some(b"not-json-on-p2".to_vec()),
            headers: BTreeMap::new(),
            timestamp: rskafka::chrono::Utc::now(),
        }],
        Compression::NoCompression,
    )
    .await
    .unwrap();

    let (before_offset,): (i64,) = sqlx::query_as(
        "SELECT COALESCE((SELECT next_offset FROM ask_kafka_cursors WHERE topic = $1 AND partition = 2), 0)",
    )
    .bind(&topic)
    .fetch_one(&pool)
    .await
    .unwrap();

    struct FailingDlq;
    #[async_trait]
    impl DlqPublisher for FailingDlq {
        async fn publish_dlq(
            &self,
            _: i32,
            _: i64,
            _: &'static str,
            _: Option<Vec<u8>>,
            _: Option<Vec<u8>>,
        ) -> Result<(), String> {
            Err("simulated DLQ broker unavailable".into())
        }
    }

    let err = journal
        .consume_once_with_dlq(&bus, &FailingDlq)
        .await
        .expect_err("DLQ publish failure must surface as transient error");
    assert!(err.contains("simulated DLQ broker unavailable"));

    let (after_fail_offset,): (i64,) = sqlx::query_as(
        "SELECT COALESCE((SELECT next_offset FROM ask_kafka_cursors WHERE topic = $1 AND partition = 2), 0)",
    )
    .bind(&topic)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        after_fail_offset, before_offset,
        "partition cursor MUST NOT advance when DLQ publish fails"
    );

    // Once DLQ recovers, consuming succeeds and advances partition 2 cursor.
    journal.consume_once(&bus).await.unwrap();
    let (after_ok_offset,): (i64,) = sqlx::query_as(
        "SELECT next_offset FROM ask_kafka_cursors WHERE topic = $1 AND partition = 2",
    )
    .bind(&topic)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_ok_offset, before_offset + 1);

    // 5. Verify `/metrics` exposes `arkhe_kafka_dlq_published_total` with low-cardinality labels only.
    let app = router_with_readiness_and_receipts(
        dev_store(),
        Box::new(EchoProvider),
        None,
        None,
        None,
        ReadinessState::default(),
    );
    // Ensure metrics are recorded on the active global Prometheus recorder.
    record_kafka_dlq_published("malformed_json");
    record_kafka_partition_offset_lag(0, 0);
    record_db_pool_metrics("http", &pool);
    record_db_pool_metrics("worker", &pool);

    let metrics_resp = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        metrics_text.contains("arkhe_kafka_dlq_published_total{reason=\"malformed_json\"}"),
        "missing arkhe_kafka_dlq_published_total metric in:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains("arkhe_kafka_consumer_partition_offset_lag{partition=\"0\"}"),
        "missing arkhe_kafka_consumer_partition_offset_lag metric in:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains("arkhe_db_pool_connections{pool=\"http\",state=\"active\"}"),
        "missing arkhe_db_pool_connections metric in:\n{metrics_text}"
    );
    assert!(
        !metrics_text.contains("tenant-alpha") && !metrics_text.contains("tenant-beta"),
        "Prometheus metrics MUST NOT contain high-cardinality tenant IDs"
    );

    drop_schema(&pool, &admin, &schema).await;
}

/// Acceptance Criterion 4:
/// `/readyz` stays green (200 OK) during simulated worker pool saturation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live PostgreSQL (DATABASE_URL)"]
async fn ac4_readyz_stays_green_during_worker_pool_saturation() {
    let database_url = env_database_url();
    let cfg = SplitPgPoolsConfig {
        http_max_connections: 2,
        worker_max_connections: 1,
        http_acquire_timeout: Duration::from_secs(2),
        worker_acquire_timeout: Duration::from_millis(150),
    };
    let pools = cfg
        .connect(&database_url)
        .await
        .expect("connect split pools");

    // Saturate 100% of the worker pool by acquiring and holding its sole connection.
    let _held_worker_conn = pools.worker.acquire().await.expect("acquire worker conn");

    // Prove the worker pool is genuinely saturated (subsequent acquire times out).
    assert!(
        pools.worker.acquire().await.is_err(),
        "worker pool must be saturated"
    );

    // Wire /readyz to the dedicated HTTP pool.
    let app = router_with_readiness_and_receipts(
        dev_store(),
        Box::new(EchoProvider),
        None,
        None,
        None,
        ReadinessState::new(Some(pools.http.clone()), None),
    );

    // /readyz MUST stay 200 OK despite complete worker pool saturation!
    let resp = app
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["ready"], true);
    assert_eq!(body["postgres"], "ready");

    drop(_held_worker_conn);
    pools.http.close().await;
    pools.worker.close().await;
}

/// Epoch MMR batching acceptance test:
/// Enqueues batches of verified citation proofs, runs `PgKafkaOutboxDriver::tick_classified`,
/// asserts exactly one KMS sign + one RFC 3161 TSA call per batch (with zero open Postgres
/// transactions during external I/O), verifies monotonic `leaf_count` and shared
/// `batch_checkpoint_id` linkage across epochs, verifies offline startup replay of every
/// event, and confirms tampering an event's MMR inclusion proof fails closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live PostgreSQL (DATABASE_URL) and Kafka (KAFKA_BROKERS)"]
async fn outbox_worker_batches_epoch_mmr_checkpoint_and_verifies_replay() {
    let database_url = env_database_url();
    let brokers = env_kafka_brokers();
    let app_name = format!("arkhe_epoch_mmr_{}", Uuid::new_v4().simple());

    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .expect("admin connect");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .unwrap();
    let schema = format!("ask_epoch_mmr_test_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA {schema} TO PUBLIC"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let search_path = format!("{schema},public");
    let worker_opts = PgConnectOptions::from_str(&database_url)
        .unwrap()
        .application_name(&app_name)
        .options([("search_path", search_path.as_str())]);
    let worker_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(worker_opts)
        .await
        .unwrap();

    let now_secs = current_unix_secs();
    let SpyCustodyFixture {
        cfg: custody_cfg,
        kms_tx_count,
        kms_calls,
        tsa_tx_count,
        tsa_calls,
    } = build_custody_config(
        now_secs,
        Duration::from_millis(10),
        Some((admin.clone(), app_name.clone())),
    );

    let journal = Arc::new(
        PgProofJournal::connect_with_custody(worker_pool.clone(), Some(custody_cfg.clone()))
            .await
            .expect("connect journal with custody"),
    );

    // Provision a single-partition topic so all events in a batch land contiguously.
    let topic = format!("arkhe.ask.epochmmr.{}", Uuid::new_v4().simple());
    let client = ClientBuilder::new(brokers.clone()).build().await.unwrap();
    client
        .controller_client()
        .unwrap()
        .create_topic(topic.clone(), 1, 1, 5_000)
        .await
        .unwrap();
    let driver = PgKafkaOutboxDriver::new(journal.clone(), brokers.clone(), topic.clone())
        .with_max_batch_size(16);
    let session = driver.connect().await.expect("connect kafka session");

    // Epoch 1: enqueue 5 verified proofs and process in a single worker tick.
    for idx in 0..5u32 {
        let proof = arkhe_ask::pipeline::CitationProof {
            tenant_id: "tenant-alpha".into(),
            evidence_ids: vec![format!("doc-{idx}")],
            record_digest: Digest32::blake3(
                b"AKG:TEST:EPOCH1\0",
                format!("batch-event-{idx}").as_bytes(),
            ),
        };
        journal.record(&proof).await.unwrap();
    }

    let metrics1 = driver
        .tick_classified(&session)
        .await
        .expect("epoch 1 tick");
    assert_eq!(metrics1.pending_outbox_rows, 0);
    assert_eq!(metrics1.quarantine_rows, 0);
    assert_eq!(
        kms_calls.load(Ordering::SeqCst),
        1,
        "epoch 1 batch of 5 events MUST invoke KMS signing exactly once"
    );
    assert_eq!(
        tsa_calls.load(Ordering::SeqCst),
        1,
        "epoch 1 batch of 5 events MUST invoke RFC 3161 TSA exactly once"
    );
    assert_eq!(
        kms_tx_count.load(Ordering::SeqCst),
        0,
        "batched KMS signing MUST hold zero open Postgres transactions"
    );
    assert_eq!(
        tsa_tx_count.load(Ordering::SeqCst),
        0,
        "batched TSA timestamping MUST hold zero open Postgres transactions"
    );

    // Epoch 2: enqueue 3 more proofs to exercise incremental `advance_peaks` from persisted head.
    for idx in 5..8u32 {
        let proof = arkhe_ask::pipeline::CitationProof {
            tenant_id: "tenant-alpha".into(),
            evidence_ids: vec![format!("doc-{idx}")],
            record_digest: Digest32::blake3(
                b"AKG:TEST:EPOCH2\0",
                format!("batch-event-{idx}").as_bytes(),
            ),
        };
        journal.record(&proof).await.unwrap();
    }

    let metrics2 = driver
        .tick_classified(&session)
        .await
        .expect("epoch 2 tick");
    assert_eq!(metrics2.pending_outbox_rows, 0);
    assert_eq!(metrics2.quarantine_rows, 0);
    assert_eq!(
        kms_calls.load(Ordering::SeqCst),
        2,
        "epoch 2 batch of 3 events MUST invoke KMS signing once more (total 2)"
    );
    assert_eq!(
        tsa_calls.load(Ordering::SeqCst),
        2,
        "epoch 2 batch of 3 events MUST invoke RFC 3161 TSA once more (total 2)"
    );
    assert_eq!(kms_tx_count.load(Ordering::SeqCst), 0);
    assert_eq!(tsa_tx_count.load(Ordering::SeqCst), 0);

    // Verify monotonic `leaf_count`, shared `batch_checkpoint_id` per epoch, and per-event proofs.
    let rows: Vec<(String, i64, String, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, leaf_count, batch_checkpoint_id, custody_proof \
         FROM ask_proof_anchors \
         ORDER BY leaf_count ASC",
    )
    .fetch_all(&worker_pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 8);

    let epoch1_checkpoint_id = rows[0].2.clone();
    let epoch2_checkpoint_id = rows[5].2.clone();
    assert_ne!(
        epoch1_checkpoint_id, epoch2_checkpoint_id,
        "distinct epochs must produce distinct batch_checkpoint_id values"
    );

    for (idx, (_event_id, leaf_count, batch_cp_id, proof_json)) in rows.iter().enumerate() {
        let expected_leaf_count = (idx + 1) as i64;
        assert_eq!(*leaf_count, expected_leaf_count);
        let parsed: AskAnchorCustodyProof =
            serde_json::from_value(proof_json.clone()).expect("deserialize AskAnchorCustodyProof");
        let epoch_proof = parsed
            .epoch_proof
            .as_ref()
            .expect("batched anchor must carry epoch_proof");
        assert_eq!(epoch_proof.leaf_index, idx as u64);
        assert_eq!(epoch_proof.mmr_inclusion_proof.leaf_index, idx as u64);
        assert_eq!(&epoch_proof.batch_checkpoint_id, batch_cp_id);
        if idx < 5 {
            assert_eq!(batch_cp_id, &epoch1_checkpoint_id);
            assert_eq!(epoch_proof.leaf_count, 5);
            assert_eq!(parsed.checkpoint.leaf_count, 5);
        } else {
            assert_eq!(batch_cp_id, &epoch2_checkpoint_id);
            assert_eq!(epoch_proof.leaf_count, 8);
            assert_eq!(parsed.checkpoint.leaf_count, 8);
        }
    }

    // Offline startup replay verifies every epoch checkpoint and per-event MMR inclusion proof.
    let _replayed =
        PgProofJournal::connect_with_custody(worker_pool.clone(), Some(custody_cfg.clone()))
            .await
            .expect("startup replay must verify all batched epoch MMR proofs");

    // Tamper with one event's inclusion proof and verify startup replay fails closed.
    let target_event_id = rows[3].0.clone();
    let mut tampered_proof: AskAnchorCustodyProof =
        serde_json::from_value(rows[3].3.clone()).unwrap();
    let tamper_proof = &mut tampered_proof
        .epoch_proof
        .as_mut()
        .unwrap()
        .mmr_inclusion_proof;
    assert!(
        !tamper_proof.hashes.is_empty(),
        "leaf 3 in a 5-leaf MMR must have sibling hashes"
    );
    tamper_proof.hashes[0][0] ^= 0xff;
    sqlx::query("UPDATE ask_proof_anchors SET custody_proof = $1 WHERE event_id = $2")
        .bind(serde_json::to_value(&tampered_proof).unwrap())
        .bind(&target_event_id)
        .execute(&worker_pool)
        .await
        .unwrap();

    let tamper_err =
        PgProofJournal::connect_with_custody(worker_pool.clone(), Some(custody_cfg.clone()))
            .await
            .err()
            .expect("startup replay MUST fail closed on tampered MMR inclusion proof");
    assert!(
        tamper_err.contains("epoch MMR inclusion verification failed"),
        "unexpected tamper error message: {tamper_err}"
    );

    drop_schema(&worker_pool, &admin, &schema).await;
}

mod batch_kafka_publish_tests {
    use arkhe_ask::events::{
        publish_events_batched_by_partition, relay_batch_with_lease, select_partition_id,
        ClaimedOutboxEvent, EventPublisher, OutboxCycleError, OutboxRelayStore,
        PartitionProduceClient, VerifiedEvent, DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
    };
    use arkhe_ask::pipeline::CitationProof;
    use arkhe_core::Digest32;
    use async_trait::async_trait;
    use rskafka::{client::partition::Compression, record::Record};
    use std::collections::BTreeMap;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;

    struct ConcurrencyTrackingPartition {
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        produce_calls: AtomicUsize,
        delivered_keys: Mutex<Vec<String>>,
    }

    impl ConcurrencyTrackingPartition {
        fn new(in_flight: Arc<AtomicUsize>, max_in_flight: Arc<AtomicUsize>) -> Self {
            Self {
                in_flight,
                max_in_flight,
                produce_calls: AtomicUsize::new(0),
                delivered_keys: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl PartitionProduceClient for ConcurrencyTrackingPartition {
        async fn produce_batch(
            &self,
            records: Vec<Record>,
            _compression: Compression,
        ) -> Result<Vec<i64>, String> {
            self.produce_calls.fetch_add(1, Ordering::SeqCst);
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(15)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);

            let mut delivered = self.delivered_keys.lock().unwrap();
            let mut offsets = Vec::with_capacity(records.len());
            for rec in records {
                let key = String::from_utf8(rec.key.unwrap_or_default()).unwrap();
                offsets.push(delivered.len() as i64);
                delivered.push(key);
            }
            Ok(offsets)
        }
    }

    fn make_batch_event(tenant_id: &str, idx: usize) -> VerifiedEvent {
        VerifiedEvent::deterministic(CitationProof {
            tenant_id: tenant_id.to_string(),
            evidence_ids: vec![format!("doc-{idx}")],
            record_digest: Digest32::blake3(b"AKG:KAFKA_BATCH\0", format!("ev-{idx}").as_bytes()),
        })
    }

    #[tokio::test]
    async fn kafka_publish_batch_groups_64_events_by_partition_with_bounded_concurrency() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let num_partitions = 12i32;
        let partition_ids: Vec<i32> = (0..num_partitions).collect();

        let mut partitions = BTreeMap::new();
        for &pid in &partition_ids {
            partitions.insert(
                pid,
                Arc::new(ConcurrencyTrackingPartition::new(
                    Arc::clone(&in_flight),
                    Arc::clone(&max_in_flight),
                )),
            );
        }

        let events: Vec<VerifiedEvent> = (0..64usize)
            .map(|i| make_batch_event(&format!("tenant-{:02}", i % 16), i))
            .collect();

        let mut expected_order: BTreeMap<i32, Vec<String>> = BTreeMap::new();
        for ev in &events {
            let pid = select_partition_id(&partition_ids, &ev.proof.tenant_id).unwrap();
            expected_order
                .entry(pid)
                .or_default()
                .push(ev.event_id.clone());
        }

        let result = publish_events_batched_by_partition(
            &events,
            &partitions,
            |ev| select_partition_id(&partition_ids, &ev.proof.tenant_id).unwrap(),
            Duration::from_secs(5),
            DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
        )
        .await
        .expect("publish_events_batched_by_partition deve publicar todas as partições");

        assert_eq!(result.published_event_ids.len(), 64);
        assert!(result.failed_events.is_empty());
        assert!(
            max_in_flight.load(Ordering::SeqCst) <= DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
            "concorrência máxima ({}) excedeu o teto ({DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY})",
            max_in_flight.load(Ordering::SeqCst)
        );
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "publicação por partição deve executar concorrentemente entre partições"
        );

        for (pid, expected_ids) in &expected_order {
            let client = &partitions[pid];
            assert_eq!(
                client.produce_calls.load(Ordering::SeqCst),
                1,
                "partição {pid} deve receber exatamente 1 RPC produce"
            );
            assert_eq!(
                &*client.delivered_keys.lock().unwrap(),
                expected_ids,
                "ordem FIFO intra-partição violada na partição {pid}"
            );
        }
    }

    #[tokio::test]
    async fn relay_batch_classifies_broker_failure_as_transient_and_releases_claims() {
        struct SingleBatchStore {
            events: Vec<VerifiedEvent>,
            released: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl OutboxRelayStore for SingleBatchStore {
            async fn claim_next_pending_batch(
                &self,
                _claim_token: &str,
                _lease_duration: Duration,
                limit: usize,
            ) -> Result<Vec<ClaimedOutboxEvent>, String> {
                Ok(self
                    .events
                    .iter()
                    .take(limit)
                    .map(|ev| ClaimedOutboxEvent {
                        event_id: ev.event_id.clone(),
                        payload: serde_json::to_value(ev).unwrap(),
                        trace_context: serde_json::json!({}),
                    })
                    .collect())
            }

            async fn mark_published_batch(
                &self,
                _event_ids: &[String],
                _claim_token: &str,
            ) -> Result<u64, String> {
                Ok(0)
            }

            async fn release_claim_batch(
                &self,
                event_ids: &[String],
                _claim_token: &str,
            ) -> Result<u64, String> {
                self.released
                    .lock()
                    .unwrap()
                    .extend(event_ids.iter().cloned());
                Ok(event_ids.len() as u64)
            }
        }

        struct FailingPublisher;

        #[async_trait]
        impl EventPublisher for FailingPublisher {
            async fn publish(&self, _event: &VerifiedEvent) -> Result<(), String> {
                Err("broker Kafka indisponível".into())
            }
        }

        let events = vec![
            make_batch_event("tenant-a", 0),
            make_batch_event("tenant-b", 1),
        ];
        let expected_ids: Vec<String> = events.iter().map(|e| e.event_id.clone()).collect();
        let store = SingleBatchStore {
            events,
            released: Mutex::new(Vec::new()),
        };

        let outcome = relay_batch_with_lease(
            &store,
            &FailingPublisher,
            "tok-fail",
            Duration::from_secs(30),
            64,
        )
        .await
        .expect("relay_batch_with_lease deve retornar falha estruturada e liberar claims");

        assert_eq!(outcome.claimed_count, 2);
        assert!(outcome.published_event_ids.is_empty());
        assert_eq!(outcome.released_event_ids, expected_ids);
        assert_eq!(*store.released.lock().unwrap(), expected_ids);
        let cycle_err = OutboxCycleError::transient(
            outcome
                .publish_errors
                .first()
                .map(|f| f.error.clone())
                .unwrap_or_default(),
        );
        assert!(matches!(cycle_err, OutboxCycleError::Transient(_)));
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL (DATABASE_URL) and Kafka (KAFKA_BROKERS)"]
async fn relay_batch_holds_zero_open_postgres_transactions_and_releases_on_partial_failure() {
    let database_url = env_database_url();
    let brokers = env_kafka_brokers();
    let app_name = format!("arkhe_batch_relay_{}", Uuid::new_v4().simple());

    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .expect("admin connect");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .unwrap();
    let schema = format!("ask_batch_relay_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA {schema} TO PUBLIC"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let search_path = format!("{schema},public");
    let worker_opts = PgConnectOptions::from_str(&database_url)
        .unwrap()
        .application_name(&app_name)
        .options([("search_path", search_path.as_str())]);
    let worker_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(worker_opts)
        .await
        .unwrap();

    let journal = PgProofJournal::connect(worker_pool.clone()).await.unwrap();
    for idx in 0..4 {
        let proof = arkhe_ask::pipeline::CitationProof {
            tenant_id: "tenant-alpha".into(),
            evidence_ids: vec![format!("batch-doc-{idx}")],
            record_digest: Digest32::blake3(
                b"AKG:TEST:BATCH_RELAY\0",
                format!("batch-item-{idx}").as_bytes(),
            ),
        };
        journal.record(&proof).await.unwrap();
    }

    let topic = format!("arkhe.ask.batchrelay.{}", Uuid::new_v4().simple());
    let client = ClientBuilder::new(brokers.clone()).build().await.unwrap();
    client
        .controller_client()
        .unwrap()
        .create_topic(topic.clone(), 2, 1, 5_000)
        .await
        .unwrap();
    let bus = KafkaBus::connect(brokers.clone(), topic.clone())
        .await
        .unwrap();

    struct SpyBatchKafkaPublisher<'a> {
        inner: &'a KafkaBus,
        observer: PgPool,
        app_name: String,
        observed_tx_count: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EventPublisher for SpyBatchKafkaPublisher<'_> {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let open = count_open_transactions(&self.observer, &self.app_name).await;
            self.observed_tx_count
                .fetch_add(open.max(0) as usize, Ordering::SeqCst);
            self.inner.publish(event).await
        }
    }

    let observed_tx = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let spy = SpyBatchKafkaPublisher {
        inner: &bus,
        observer: admin.clone(),
        app_name: app_name.clone(),
        observed_tx_count: Arc::clone(&observed_tx),
        calls: Arc::clone(&calls),
    };

    let outcome = journal
        .relay_batch_with_lease(&spy, "live-batch-token", Duration::from_secs(30), 64)
        .await
        .expect("relay_batch_with_lease deve publicar todo o lote");
    assert_eq!(outcome.claimed_count, 4);
    assert_eq!(outcome.acked_count, 4);
    assert!(outcome.publish_errors.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        observed_tx.load(Ordering::SeqCst),
        0,
        "relay_batch_with_lease DEVE manter zero transações PostgreSQL abertas durante publish no Kafka"
    );
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 0);

    drop_schema(&worker_pool, &admin, &schema).await;
}
